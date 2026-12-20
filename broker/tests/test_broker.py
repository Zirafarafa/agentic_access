from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.parse

from werkzeug.security import generate_password_hash

BROKER_DIR = Path(__file__).resolve().parents[1]
if str(BROKER_DIR) not in sys.path:
    sys.path.insert(0, str(BROKER_DIR))

import app as broker_app  # noqa: E402

ADMIN = ("alice-admin", "admin-pass-1")
AGENT = ("bob-agent", "bob-bearer-token-1")
AGENT2 = ("carol-agent", "carol-bearer-token-2")


class BrokerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "approvals.db"
        self.db_url = f"sqlite:///{self.db_path}"
        broker_app.app.config["DATABASE_URL"] = self.db_url
        broker_app.dispose_engine(self.db_url)
        broker_app.init_db(self.db_url)
        broker_app.upsert_user(ADMIN[0], "admins", password_hash=generate_password_hash(ADMIN[1]))
        broker_app.upsert_user(AGENT[0], "agents", api_token_hash=broker_app._token_hash(AGENT[1]))
        broker_app.upsert_user(AGENT2[0], "agents", api_token_hash=broker_app._token_hash(AGENT2[1]))
        self.client = broker_app.app.test_client()
        self.admin_client = broker_app.app.test_client()
        login = self.admin_client.post("/login", data={"username": ADMIN[0], "password": ADMIN[1]})
        self.assertEqual(login.status_code, 303)

    def tearDown(self) -> None:
        broker_app.dispose_engine(self.db_url)
        broker_app.app.config.pop("DATABASE_URL", None)
        self.tmpdir.cleanup()

    def req(
        self,
        method: str,
        path: str,
        payload: object = None,
        *,
        auth: tuple[str, str] | None = None,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        client = self.admin_client if auth == ADMIN else self.client
        hdrs = dict(headers or {})
        if auth is not None and auth != ADMIN:
            hdrs["Authorization"] = f"Bearer {auth[1]}"
        kwargs: dict[str, object] = {"headers": hdrs}
        if payload is not None:
            kwargs["json"] = payload
        elif data is not None:
            kwargs["data"] = data
        resp = client.open(path, method=method, **kwargs)
        return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.get_data()

    def req_json(
        self,
        method: str,
        path: str,
        payload: object = None,
        *,
        auth: tuple[str, str] | None = None,
    ) -> tuple[int, dict[str, str], object]:
        st, hdrs, raw = self.req(method, path, payload, auth=auth, headers={"Accept": "application/json"})
        return st, hdrs, json.loads(raw.decode("utf-8")) if raw else None

    def _submit(
        self,
        *,
        host: str = "host-a",
        user: str = "root",
        argv: list[str] | None = None,
        reason: str = "routine check",
        working_dir: str | None = None,
        files: list[dict[str, str]] | None = None,
        auth: tuple[str, str] = AGENT,
    ) -> dict[str, object]:
        body: dict[str, object] = {
            "host": host,
            "user": user,
            "argv": argv or ["id"],
            "reason": reason,
        }
        if working_dir is not None:
            body["working_dir"] = working_dir
        if files is not None:
            body["files"] = files
        st, _, data = self.req_json("POST", "/v1/requests", body, auth=auth)
        self.assertEqual(st, 201, data)
        assert isinstance(data, dict)
        return data

    @contextmanager
    def _loki_server(self) -> Iterator[tuple[str, list[tuple[str, dict[str, object]]]]]:
        received: list[tuple[str, dict[str, object]]] = []

        class _LokiHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append((self.headers.get("Content-Type", ""), body))
                self.send_response(204)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _LokiHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}/loki/api/v1/push", received
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_auth_rbac_and_request_validation(self) -> None:
        fake_tok = "A" * 43
        for method, path in (
            ("GET", "/"),
            ("GET", "/history"),
            ("GET", "/requests/1"),
            ("GET", "/v1/requests"),
            ("POST", "/v1/requests"),
            ("GET", "/v1/requests/1"),
            ("GET", f"/v1/tokens/{fake_tok}"),
            ("POST", f"/v1/tokens/{fake_tok}/withdraw"),
            ("POST", "/v1/requests/1/approve"),
            ("POST", "/v1/requests/1/deny"),
            ("POST", "/v1/requests/1/cancel"),
        ):
            with self.subTest(unauth=(method, path)):
                st, hdrs, _ = self.req(method, path)
                self.assertEqual(st, 401)
                self.assertNotIn("www-authenticate", hdrs)

        # HTTP Basic Auth headers are rejected without a Basic challenge header.
        for path in ("/", "/v1/requests"):
            st, hdrs, _ = self.req(
                "GET",
                path,
                headers={"Authorization": "Basic YWxpY2UtYWRtaW46YWRtaW4tcGFzcy0x", "Accept": "text/html"},
            )
            self.assertEqual(st, 401)
            self.assertNotIn("www-authenticate", hdrs)

        for bad_payload in (
            {"host": "", "user": "root", "argv": ["id"], "reason": "ok"},
            {"host": "bad host", "user": "root", "argv": ["id"], "reason": "ok"},
            {"host": "host-a", "user": "", "argv": ["id"], "reason": "ok"},
            {"host": "host-a", "user": "bad user", "argv": ["id"], "reason": "ok"},
            {"host": "host-a", "user": "root", "argv": [], "reason": "ok"},
            {"host": "host-a", "user": "root", "argv": ["  "], "reason": "ok"},
            {"host": "host-a", "user": "root", "argv": [123], "reason": "ok"},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": ""},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "   "},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "working_dir": "relative/path"},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "working_dir": "/tmp/../etc"},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "working_dir": "/tmp\x00bad"},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "files": "not-a-list"},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "files": [{"name": "../etc/passwd", "content": "x"}]},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "files": [{"name": "/abs/file", "content": "x"}]},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "files": [{"name": "a\\b", "content": "x"}]},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "files": [{"name": "bad\nname", "content": "x"}]},
            {"host": "host-a", "user": "root", "argv": ["id"], "reason": "ok", "files": [{"name": "bin.dat", "content": "abc\x00def"}]},
            {
                "host": "host-a",
                "user": "root",
                "argv": ["id"],
                "reason": "ok",
                "files": [{"name": "a.txt", "content": "1"}, {"name": "a.txt", "content": "2"}],
            },
        ):
            with self.subTest(bad_request=bad_payload):
                st, _, _ = self.req_json("POST", "/v1/requests", bad_payload, auth=AGENT)
                self.assertEqual(st, 400)

        # Oversized payload (> 2 MiB) returns 413.
        st, _, _ = self.req_json(
            "POST",
            "/v1/requests",
            {
                "host": "host-a",
                "user": "root",
                "argv": ["cat"],
                "reason": "big",
                "files": [{"name": "big.txt", "content": "x" * (2 * 1024 * 1024 + 1024)}],
            },
            auth=AGENT,
        )
        self.assertEqual(st, 413)

        req1 = self._submit(host="host-a", user="deploy", working_dir="/srv/app", reason="run check")
        token1 = str(req1["token"])
        self.assertRegex(token1, r"^[A-Za-z0-9_-]{32,64}$")
        self.assertEqual(req1["status"], "pending")
        self.assertEqual(req1["pending_expires_at"], int(req1["created_at"]) + broker_app.PENDING_TTL_SECONDS)
        self.assertIsNone(req1["approved_expires_at"])

        # Token queries work for any authenticated agent/admin holding the token;
        # UUID request lookup & listing are admins-only.
        for caller in (AGENT, AGENT2, ADMIN):
            st, _, polled = self.req_json("GET", f"/v1/tokens/{token1}", auth=caller)
            self.assertEqual(st, 200)
            assert isinstance(polled, dict)
            self.assertNotIn("token", polled)
            self.assertEqual((polled["user"], polled["working_dir"]), ("deploy", "/srv/app"))

        self.assertRegex(str(req1["id"]), r"^[0-9a-f]{32}$")
        self.assertEqual(self.req_json("GET", f"/v1/requests/{req1['id']}", auth=ADMIN)[0], 200)
        for agent_path in ("/", "/history", f"/requests/{req1['id']}", "/v1/requests", f"/v1/requests/{req1['id']}"):
            self.assertEqual(self.req("GET", agent_path, auth=AGENT)[0], 403)
            self.assertEqual(self.req("GET", agent_path, auth=AGENT2)[0], 403)

        self.assertEqual(self.req_json("GET", "/v1/tokens/bad", auth=AGENT)[0], 400)
        self.assertEqual(self.req_json("GET", f"/v1/tokens/{'Z' * 43}", auth=AGENT)[0], 404)

        req2 = self._submit(host="host-b", argv=["uptime"], reason="check load")

        for action in ("approve", "deny", "cancel"):
            with self.subTest(agent_forbidden=action):
                st, _, _ = self.req_json("POST", f"/v1/requests/{req1['id']}/{action}", {"reason": "x"}, auth=AGENT)
                self.assertEqual(st, 403)

        # Deny requires non-empty reason.
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req2['id']}/deny", auth=ADMIN)[0], 400)
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req2['id']}/deny", {"reason": "   "}, auth=ADMIN)[0], 400)

        missing_uuid = "0" * 32
        for method, path in (
            ("GET", "/v1/requests/9999"),
            ("GET", f"/v1/requests/{missing_uuid}"),
            ("POST", f"/v1/requests/{missing_uuid}/approve"),
            ("POST", f"/v1/requests/{missing_uuid}/deny"),
            ("POST", f"/v1/requests/{missing_uuid}/cancel"),
            ("POST", f"/v1/tokens/{'Z' * 43}/withdraw"),
        ):
            with self.subTest(missing=(method, path)):
                st, _, _ = self.req_json(method, path, {"reason": "missing"}, auth=ADMIN)
                self.assertEqual(st, 404)

        st, _, decided1 = self.req_json("POST", f"/v1/requests/{req1['id']}/approve", auth=ADMIN)
        self.assertEqual(st, 200)
        assert isinstance(decided1, dict)
        self.assertEqual(decided1["status"], "approved")
        self.assertNotIn("token", decided1)
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req1['id']}/approve", auth=ADMIN)[0], 409)
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req1['id']}/deny", {"reason": "late"}, auth=ADMIN)[0], 409)

        st, _, decided2 = self.req_json(
            "POST", f"/v1/requests/{req2['id']}/deny", {"reason": "too broad"}, auth=ADMIN
        )
        self.assertEqual(st, 200)
        assert isinstance(decided2, dict)
        self.assertEqual((decided2["status"], decided2["decision_reason"]), ("denied", "too broad"))
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req2['id']}/approve", auth=ADMIN)[0], 409)

    def test_withdraw_cancel_and_lazy_two_stage_expiry(self) -> None:
        # Agent withdraw: non-owner agent gets 403; owner succeeds; cannot be approved/consumed after.
        req_w = self._submit(reason="withdraw test")
        tok_w = str(req_w["token"])
        self.assertEqual(self.req_json("POST", f"/v1/tokens/{tok_w}/withdraw", auth=AGENT2)[0], 403)
        st, _, withdrawn = self.req_json("POST", f"/v1/tokens/{tok_w}/withdraw", auth=AGENT)
        self.assertEqual(st, 200)
        assert isinstance(withdrawn, dict)
        self.assertEqual(withdrawn["status"], "withdrawn")
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req_w['id']}/approve", auth=ADMIN)[0], 409)
        self.assertEqual(self.req_json("POST", f"/v1/tokens/{tok_w}/withdraw", auth=AGENT)[0], 409)
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": tok_w, "host": "host-a"})[0], 403)

        # Admin cancel of unused approved token: pending -> 409, approved -> cancelled, replay -> 403.
        req_c = self._submit(reason="cancel test")
        tok_c = str(req_c["token"])
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req_c['id']}/cancel", auth=ADMIN)[0], 409)
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req_c['id']}/approve", auth=ADMIN)[0], 200)
        st, _, cancelled = self.req_json(
            "POST", f"/v1/requests/{req_c['id']}/cancel", {"reason": "no longer needed"}, auth=ADMIN
        )
        self.assertEqual(st, 200)
        assert isinstance(cancelled, dict)
        self.assertEqual((cancelled["status"], cancelled["decision_reason"]), ("cancelled", "no longer needed"))
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": tok_c, "host": "host-a"})[0], 403)

        # Lazy 2h pending expiry.
        req_p_exp = self._submit(reason="pending expiry")
        tok_p_exp = str(req_p_exp["token"])
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("UPDATE commands SET pending_expires_at = ? WHERE request_uuid = ?", (int(time.time()) - 1, req_p_exp["id"]))
            conn.commit()
        _, _, p_polled = self.req_json("GET", f"/v1/tokens/{tok_p_exp}", auth=AGENT)
        assert isinstance(p_polled, dict)
        self.assertEqual(p_polled["status"], "expired")
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req_p_exp['id']}/approve", auth=ADMIN)[0], 409)
        self.assertEqual(self.req_json("POST", f"/v1/tokens/{tok_p_exp}/withdraw", auth=AGENT)[0], 409)
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": tok_p_exp, "host": "host-a"})[0], 403)

        # Approved near the 2h mark still gets the full 30m approval window, then expires lazily.
        req_a_exp = self._submit(reason="approval window")
        tok_a_exp = str(req_a_exp["token"])
        now = int(time.time())
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("UPDATE commands SET pending_expires_at = ? WHERE request_uuid = ?", (now + 60, req_a_exp["id"]))
            conn.commit()
        st, _, approved = self.req_json("POST", f"/v1/requests/{req_a_exp['id']}/approve", auth=ADMIN)
        self.assertEqual(st, 200)
        assert isinstance(approved, dict)
        self.assertGreater(int(approved["approved_expires_at"]), int(approved["pending_expires_at"]))

        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("UPDATE commands SET approved_expires_at = ? WHERE request_uuid = ?", (int(time.time()) - 1, req_a_exp["id"]))
            conn.commit()
        _, _, a_polled = self.req_json("GET", f"/v1/tokens/{tok_a_exp}", auth=AGENT)
        assert isinstance(a_polled, dict)
        self.assertEqual(a_polled["status"], "expired")
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": tok_a_exp, "host": "host-a"})[0], 403)
        self.assertEqual(self.req_json("POST", f"/v1/requests/{req_a_exp['id']}/cancel", auth=ADMIN)[0], 409)

    def test_consume_attachments_concurrency_and_denial_audit(self) -> None:
        for bad in ({"token": "short", "host": "host-a"}, {"token": "A" * 43, "host": ""}):
            with self.subTest(bad_consume=bad):
                st, _, _ = self.req_json("POST", "/v1/consume", bad)
                self.assertEqual(st, 400)

        files = [
            {"name": "fix.diff", "content": "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n"},
            {"name": "nested/notes.txt", "content": "utf-8 check: ✓\n"},
        ]
        created = self._submit(
            host="host-a",
            user="deploy",
            working_dir="/srv/app",
            argv=["patch", "-p1", "-i", "$TMPDIR/fix.diff"],
            reason="apply patch",
            files=files,
        )
        req_id = created["id"]
        token = str(created["token"])

        stdout_buf = io.StringIO()
        with redirect_stdout(stdout_buf):
            # Pending token rejected and logged, yet stays pending for future approval.
            self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "host-a"})[0], 403)
            self.assertEqual(self.req_json("POST", "/v1/consume", {"token": "Z" * 43, "host": "host-a"})[0], 403)

            _, _, still_pending = self.req_json("GET", f"/v1/tokens/{token}", auth=AGENT)
            assert isinstance(still_pending, dict)
            self.assertEqual(still_pending["status"], "pending")

            self.assertEqual(self.req_json("POST", f"/v1/requests/{req_id}/approve", auth=ADMIN)[0], 200)

            # Wrong host fails and logs host_mismatch without consuming valid token.
            self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "other"})[0], 403)

        events = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(
            [(e["action"], e["command_id"], e.get("reason")) for e in events],
            [
                ("consume_denied", req_id, "pending"),
                ("consume_denied", None, "unknown_token"),
                ("approve", req_id, None),
                ("consume_denied", req_id, "host_mismatch"),
            ],
        )

        # Admin list API hides token and reports file_count; agents are forbidden (403).
        self.assertEqual(self.req_json("GET", "/v1/requests", auth=AGENT)[0], 403)
        _, _, listed = self.req_json("GET", "/v1/requests", auth=ADMIN)
        assert isinstance(listed, list)
        self.assertNotIn("token", listed[0])
        self.assertEqual(listed[0]["file_count"], 2)
        self.assertNotIn("files", listed[0])

        # Concurrent consume allows exactly one 200 with full execution payload.
        barrier = threading.Barrier(8)

        def call(_: int) -> tuple[int, object]:
            with broker_app.app.test_client() as client:
                barrier.wait(timeout=5)
                resp = client.post("/v1/consume", json={"token": token, "host": "host-a"})
                return resp.status_code, resp.get_json()

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(call, range(8)))

        expected_payload = {
            "argv": ["patch", "-p1", "-i", "$TMPDIR/fix.diff"],
            "user": "deploy",
            "working_dir": "/srv/app",
            "files": files,
        }
        self.assertEqual([r for r in results if r[0] == 200], [(200, expected_payload)])
        self.assertEqual(sum(1 for st, _ in results if st == 403), 7)

        # Replay fails and status reflects consumed.
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "host-a"})[0], 403)
        _, _, after = self.req_json("GET", f"/v1/tokens/{token}", auth=AGENT)
        assert isinstance(after, dict)
        self.assertEqual(after["status"], "consumed")
        self.assertEqual(after["files"], files)

    def test_dashboard_html_xss_rbac_and_no_token_leak(self) -> None:
        req1 = self._submit(
            host="host-a",
            user="root",
            argv=["systemctl", "status", "$TMPDIR/unit.service"],
            reason="<script>alert(1)</script>",
            auth=AGENT,
        )
        req1_id = str(req1["id"])
        token1 = str(req1["token"])

        req2 = self._submit(host="host-b", reason="approved check")
        token2 = str(req2["token"])
        self.req_json("POST", f"/v1/requests/{req2['id']}/approve", auth=ADMIN)
        _, _, listed = self.req_json("GET", "/v1/requests", auth=ADMIN)

        # Pending tab shows only pending requests indexed by UUID, highlights $TMPDIR safely, and hides tokens.
        st, _, raw_admin = self.req("GET", "/", auth=ADMIN)
        admin_html = raw_admin.decode("utf-8")
        self.assertEqual(st, 200)
        self.assertIn(f"/v1/requests/{req1_id}/approve", admin_html)
        self.assertIn(f"/requests/{req1_id}", admin_html)
        self.assertIn('<span class="tmpdir-mark">$TMPDIR</span>', admin_html)
        self.assertNotIn("approved check", admin_html)
        self.assertNotIn(f"/v1/requests/{req2['id']}/cancel", admin_html)
        self.assertNotIn("<script>alert(1)</script>", admin_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", admin_html)
        self.assertNotIn(token1[:8], admin_html)
        self.assertNotIn(token2[:8], admin_html)
        self.assertNotIn("token_prefix", json.dumps(listed))

        self.assertEqual(self.req("GET", "/", auth=AGENT)[0], 403)

        # Detail view on pending & approved requests checks UUID validation, RBAC, and cancel strip.
        st, _, raw_detail1 = self.req("GET", f"/requests/{req1_id}", auth=ADMIN)
        detail1 = raw_detail1.decode("utf-8")
        self.assertEqual(st, 200)
        self.assertIn(f"/v1/requests/{req1_id}/approve", detail1)
        self.assertIn(f"/v1/requests/{req1_id}/deny", detail1)
        self.assertNotIn("<script>alert(1)</script>", detail1)

        _, _, raw_detail2_admin = self.req("GET", f"/requests/{req2['id']}?from=history", auth=ADMIN)
        detail2_admin = raw_detail2_admin.decode("utf-8")
        self.assertIn('href="/history"', detail2_admin)
        self.assertIn(f"/v1/requests/{req2['id']}/cancel", detail2_admin)
        self.assertNotIn(token2[:8], detail2_admin)

        self.assertEqual(self.req("GET", f"/requests/{req2['id']}", auth=AGENT)[0], 403)
        self.assertEqual(self.req("GET", "/requests/1", auth=ADMIN)[0], 404)
        self.assertEqual(self.req("GET", f"/requests/{'0' * 32}", auth=ADMIN)[0], 404)

    def test_history_filtering_detail_diff_and_next_redirect(self) -> None:
        diff_content = (
            "--- a/etc/conf\n"
            "+++ b/etc/conf\n"
            "@@ -10,2 +10,2 @@\n"
            "-old_val=1\n"
            "+new_val=<script>xss</script>\n"
            " unchanged=true\n"
        )
        req_patch = self._submit(
            host="node-a",
            user="deploy",
            working_dir="/srv/app",
            argv=["patch", "-p1", "-i", "$TMPDIR/change.diff"],
            reason="apply config patch",
            files=[
                {"name": "change.diff", "content": diff_content},
                {"name": "notes.txt", "content": "<b>raw text</b>\nline 2\n"},
            ],
            auth=AGENT,
        )
        tok_patch = str(req_patch["token"])

        req_denied = self._submit(
            host="node-b",
            user="root",
            argv=["rm", "-rf", "/var/tmp/x"],
            reason="cleanup tmp",
            auth=AGENT2,
        )

        # Form approve honors safe relative next=/requests/<id>, rejects external next.
        st, hdrs, _ = self.req(
            "POST",
            f"/v1/requests/{req_patch['id']}/approve",
            data=urllib.parse.urlencode({"next": f"/requests/{req_patch['id']}"}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html"},
            auth=ADMIN,
        )
        self.assertEqual((st, hdrs.get("location")), (303, f"/requests/{req_patch['id']}"))

        st, hdrs, _ = self.req(
            "POST",
            f"/v1/requests/{req_denied['id']}/deny",
            data=urllib.parse.urlencode({"reason": "nope", "next": "https://evil.example/phish"}).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html"},
            auth=ADMIN,
        )
        self.assertEqual((st, hdrs.get("location")), (303, "/"))

        # Complete first request so history holds both completed (node-a/deploy/bob) and denied (node-b/root/carol).
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": tok_patch, "host": "node-a"})[0], 200)
        self.assertEqual(
            self.req_json("POST", "/v1/complete", {"token": tok_patch, "host": "node-a", "exit_code": 0, "duration_ms": 88})[0],
            200,
        )

        # Detail view renders line-numbered diff and verbatim escaped text attachment.
        st, _, raw_detail = self.req("GET", f"/requests/{req_patch['id']}?from=history", auth=ADMIN)
        detail_html = raw_detail.decode("utf-8")
        self.assertEqual(st, 200)
        self.assertIn("change.diff", detail_html)
        self.assertIn("notes.txt", detail_html)
        self.assertIn('diff-row-del', detail_html)
        self.assertIn('diff-row-add', detail_html)
        self.assertIn('<td class="diff-ln">10</td>', detail_html)
        self.assertIn("&lt;script&gt;xss&lt;/script&gt;", detail_html)
        self.assertIn("&lt;b&gt;raw text&lt;/b&gt;", detail_html)
        self.assertNotIn("<script>xss</script>", detail_html)
        self.assertIn("rc=0 (88ms)", detail_html)
        self.assertIn('action="/logout"', detail_html)
        self.assertNotIn(tok_patch, detail_html)

        # History column filters work individually, combined, and escape LIKE wildcards in q.
        self.assertEqual(self.req("GET", "/history", auth=AGENT)[0], 403)
        st, _, raw_hist_all = self.req("GET", "/history", auth=ADMIN)
        hist_all = raw_hist_all.decode("utf-8")
        self.assertEqual(st, 200)
        self.assertIn('action="/logout"', hist_all)
        self.assertIn(f"/requests/{req_patch['id']}", hist_all)
        self.assertIn(f"/requests/{req_denied['id']}", hist_all)

        _, _, raw_filtered = self.req(
            "GET",
            "/history?status=completed&host=node-a&user=deploy&requester=bob-agent&q=change.diff",
            auth=ADMIN,
        )
        filtered = raw_filtered.decode("utf-8")
        self.assertIn(f"/requests/{req_patch['id']}", filtered)
        self.assertNotIn(f"/requests/{req_denied['id']}", filtered)

        _, _, raw_wild = self.req("GET", "/history?q=%25", auth=ADMIN)
        self.assertIn("No matching requests.", raw_wild.decode("utf-8"))

    def test_cli_add_user_and_audit_log(self) -> None:
        env = dict(os.environ, DATABASE_URL=self.db_url)
        gen_agent = subprocess.run(
            [sys.executable, "-B", str(BROKER_DIR / "app.py"), "add-user", "cli-agent", "agents"],
            input="",
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(gen_agent.returncode, 0, gen_agent.stderr)
        self.assertIn("Bearer token (save now, shown once): ", gen_agent.stdout)
        cli_token = gen_agent.stdout.split("Bearer token (save now, shown once): ", 1)[1].strip()
        self.assertEqual(
            self.req_json("GET", f"/v1/tokens/{'Z' * 43}", auth=("cli-agent", cli_token))[0],
            404,
        )

        res = subprocess.run(
            [sys.executable, "-B", str(BROKER_DIR / "app.py"), "add-user", "cli-admin", "admins"],
            input="second-pw\n",
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(broker_app.authenticate_user("cli-admin", "second-pw"), broker_app.User("cli-admin", "admins"))
        self.assertIsNone(broker_app.authenticate_user("cli-agent", "anything"))

        with closing(sqlite3.connect(self.db_path)) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")

        with self._loki_server() as (loki_url, received):
            with patch.dict(os.environ, {"LOKI_URL": loki_url}), redirect_stdout(io.StringIO()):
                self._submit(reason="loki check")

        self.assertEqual(len(received), 1)
        content_type, loki_payload = received[0]
        self.assertEqual(content_type, "application/json")
        streams = loki_payload["streams"]
        assert isinstance(streams, list) and len(streams) == 1
        self.assertEqual(streams[0]["stream"], {"app": "mpa"})
        values = streams[0]["values"]
        assert isinstance(values, list) and len(values) == 1
        self.assertEqual(json.loads(values[0][1])["action"], "request")

        stderr_buf = io.StringIO()
        with patch.dict(os.environ, {"LOKI_URL": loki_url}), redirect_stdout(io.StringIO()), redirect_stderr(stderr_buf):
            self._submit(reason="loki warn")
        self.assertIn("Loki", stderr_buf.getvalue())

    def test_complete_validation_persistence_audit_and_concurrency(self) -> None:
        for bad in (
            {"token": "short", "host": "host-a", "exit_code": 0, "duration_ms": 1},
            {"token": "A" * 43, "host": "", "exit_code": 0, "duration_ms": 1},
            {"token": "A" * 43, "host": "host-a", "exit_code": -1, "duration_ms": 1},
            {"token": "A" * 43, "host": "host-a", "exit_code": 256, "duration_ms": 1},
            {"token": "A" * 43, "host": "host-a", "exit_code": True, "duration_ms": 1},
            {"token": "A" * 43, "host": "host-a", "exit_code": "0", "duration_ms": 1},
            {"token": "A" * 43, "host": "host-a", "exit_code": 0, "duration_ms": -1},
            {"token": "A" * 43, "host": "host-a", "exit_code": 0, "duration_ms": True},
            {"token": "A" * 43, "host": "host-a", "exit_code": 0, "duration_ms": 2**31},
        ):
            with self.subTest(bad_complete=bad):
                self.assertEqual(self.req_json("POST", "/v1/complete", bad)[0], 400)

        created = self._submit(reason="complete check")
        cmd_id = created["id"]
        token = str(created["token"])
        self.assertEqual(self.req_json("POST", f"/v1/requests/{cmd_id}/approve", auth=ADMIN)[0], 200)

        # Unconsumed or unknown token -> 403.
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": token, "host": "host-a", "exit_code": 0, "duration_ms": 1})[0], 403)
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": "Z" * 43, "host": "host-a", "exit_code": 0, "duration_ms": 1})[0], 403)

        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "host-a"})[0], 200)
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": token, "host": "other", "exit_code": 0, "duration_ms": 1})[0], 403)

        stdout_buf = io.StringIO()
        with redirect_stdout(stdout_buf):
            st, _, body = self.req_json("POST", "/v1/complete", {"token": token, "host": "host-a", "exit_code": 137, "duration_ms": 425})
        self.assertEqual((st, body), (200, {"id": cmd_id}))
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": token, "host": "host-a", "exit_code": 0, "duration_ms": 1})[0], 403)

        audit_evt = json.loads(stdout_buf.getvalue().splitlines()[0])
        self.assertEqual((audit_evt["action"], audit_evt["command_id"], audit_evt["exit_code"], audit_evt["duration_ms"]), ("complete", cmd_id, 137, 425))

        _, _, after = self.req_json("GET", f"/v1/tokens/{token}", auth=AGENT)
        assert isinstance(after, dict)
        self.assertEqual((after["status"], after["exit_code"], after["duration_ms"]), ("completed", 137, 425))

        # Concurrent /v1/complete allows exactly one 200.
        race_req = self._submit(reason="complete race")
        race_token = str(race_req["token"])
        self.assertEqual(self.req_json("POST", f"/v1/requests/{race_req['id']}/approve", auth=ADMIN)[0], 200)
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": race_token, "host": "host-a"})[0], 200)
        barrier = threading.Barrier(8)

        def complete_race(_: int) -> int:
            with broker_app.app.test_client() as client:
                barrier.wait(timeout=5)
                return client.post("/v1/complete", json={"token": race_token, "host": "host-a", "exit_code": 2, "duration_ms": 15}).status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(complete_race, range(8)))
        self.assertEqual((statuses.count(200), statuses.count(403)), (1, 7))

    def test_csrf_origin_and_content_type(self) -> None:
        for hdrs in (
            {"Sec-Fetch-Site": "cross-site"},
            {"Origin": "https://evil.example"},
            {
                "Origin": "https://spoofed.example",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "spoofed.example",
            },
        ):
            with self.subTest(blocked=hdrs):
                st, _, _ = self.req(
                    "POST",
                    "/v1/requests",
                    {"host": "host-a", "user": "root", "argv": ["id"], "reason": "csrf"},
                    auth=AGENT,
                    headers=hdrs,
                )
                self.assertEqual(st, 403)

        st_form, _, _ = self.req(
            "POST",
            "/v1/requests",
            data=b"host=host-a&user=root&argv=id&reason=form",
            auth=AGENT,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st_form, 415)

        with patch.dict(broker_app.app.config, {"SESSION_COOKIE_SECURE": True}):
            st_http, _, _ = self.req(
                "POST",
                "/v1/requests",
                {"host": "host-a", "user": "root", "argv": ["id"], "reason": "csrf"},
                auth=AGENT,
                headers={
                    "Host": "broker.example.test",
                    "Origin": "http://broker.example.test",
                },
            )
            self.assertEqual(st_http, 403)

            st, _, raw = self.req(
                "POST",
                "/v1/requests",
                {"host": "host-a", "user": "root", "argv": ["id"], "reason": "csrf"},
                auth=AGENT,
                headers={
                    "Host": "broker.example.test",
                    "Sec-Fetch-Site": "same-origin",
                    "Origin": "https://broker.example.test",
                },
            )
            self.assertEqual(st, 201)
            cmd_id = json.loads(raw.decode("utf-8"))["id"]

        st, _, _ = self.req(
            "POST",
            f"/v1/requests/{cmd_id}/approve",
            auth=ADMIN,
            headers={"Sec-Fetch-Site": "same-origin", "Accept": "application/json"},
        )
        self.assertEqual(st, 200)

    def test_session_login_logout_cookie_and_uuid_isolation(self) -> None:
        req = self._submit(reason="cookie flow")
        req_id = str(req["id"])
        tok = str(req["token"])

        # Browser HTML requests redirect to /login?next=... without prompting Basic Auth; API requests get 401 JSON.
        for path in ("/", "/history", f"/requests/{req_id}"):
            st, hdrs, _ = self.req("GET", path, headers={"Accept": "text/html"})
            self.assertEqual(st, 302)
            self.assertEqual(hdrs.get("location"), f"/login?next={urllib.parse.quote(path)}")

        st, _, _ = self.req("GET", "/v1/requests", headers={"Accept": "application/json"})
        self.assertEqual(st, 401)

        # Login form rejects bad passwords (401) and non-admin agents (403).
        st, _, raw_login = self.req("GET", "/login")
        self.assertEqual(st, 200)
        self.assertIn('action="/login"', raw_login.decode("utf-8"))

        self.assertEqual(
            self.req(
                "POST",
                "/login",
                data=urllib.parse.urlencode({"username": ADMIN[0], "password": "wrong"}).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )[0],
            401,
        )
        self.assertEqual(
            self.req(
                "POST",
                "/login",
                data=urllib.parse.urlencode({"username": AGENT[0], "password": AGENT[1]}).encode(),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )[0],
            401,
        )

        # Admin login sets HttpOnly, SameSite=Lax (and Secure when enabled) cookie and grants UI + decision access.
        with patch.dict(broker_app.app.config, {"SECRET_KEY": "persistent-test-secret", "SESSION_COOKIE_SECURE": True}):
            login_resp = self.client.post(
                "/login",
                data={"username": ADMIN[0], "password": ADMIN[1], "next": f"/requests/{req_id}"},
            )
            self.assertEqual(login_resp.status_code, 303)
            self.assertEqual(login_resp.headers["Location"], f"/requests/{req_id}")
            set_cookie = login_resp.headers.get("Set-Cookie", "")
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Lax", set_cookie)
            self.assertIn("Secure", set_cookie)

            detail_resp = self.client.get(f"/requests/{req_id}")
            detail_html = detail_resp.get_data(as_text=True)
            self.assertEqual(detail_resp.status_code, 200)
            self.assertIn('action="/logout"', detail_html)
            self.assertNotIn(tok, detail_html)

            app_resp = self.client.post(
                f"/v1/requests/{req_id}/approve",
                data={"next": f"/requests/{req_id}"},
                headers={"Accept": "text/html"},
            )
            self.assertEqual((app_resp.status_code, app_resp.headers["Location"]), (303, f"/requests/{req_id}"))

            # Logout clears the session cookie cleanly.
            out_resp = self.client.post("/logout")
            self.assertEqual((out_resp.status_code, out_resp.headers["Location"]), (303, "/login"))
            after_out = self.client.get("/", headers={"Accept": "text/html"})
            self.assertEqual((after_out.status_code, after_out.headers["Location"]), (302, "/login?next=/"))


if __name__ == "__main__":
    unittest.main()
