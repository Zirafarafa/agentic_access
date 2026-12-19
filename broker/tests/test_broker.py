from __future__ import annotations

import base64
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
AGENT = ("bob-agent", "agent-pass-1")


class BrokerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "approvals.db"
        self.db_url = f"sqlite:///{self.db_path}"
        broker_app.app.config["DATABASE_URL"] = self.db_url
        broker_app.dispose_engine(self.db_url)
        broker_app.init_db(self.db_url)
        broker_app.upsert_user(ADMIN[0], generate_password_hash(ADMIN[1]), "admins")
        broker_app.upsert_user(AGENT[0], generate_password_hash(AGENT[1]), "agents")
        self.client = broker_app.app.test_client()

    def tearDown(self) -> None:
        broker_app.dispose_engine(self.db_url)
        broker_app.app.config.pop("DATABASE_URL", None)
        self.tmpdir.cleanup()

    @staticmethod
    def _auth_hdr(auth: tuple[str, str] | None) -> dict[str, str]:
        if auth is None:
            return {}
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode("ascii")
        return {"Authorization": f"Basic {token}"}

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
        hdrs = {**self._auth_hdr(auth), **(headers or {})}
        kwargs: dict[str, object] = {"headers": hdrs}
        if payload is not None:
            kwargs["json"] = payload
        elif data is not None:
            kwargs["data"] = data
        resp = self.client.open(path, method=method, **kwargs)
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

    def test_auth_rbac_and_validation(self) -> None:
        for method, path in (
            ("GET", "/"),
            ("GET", "/v1/requests"),
            ("POST", "/v1/requests"),
            ("GET", "/v1/requests/1"),
            ("POST", "/v1/requests/1/approve"),
            ("POST", "/v1/requests/1/deny"),
        ):
            with self.subTest(unauth=(method, path)):
                st, hdrs, _ = self.req(method, path)
                self.assertEqual(st, 401)
                self.assertIn("Basic", hdrs.get("www-authenticate", ""))

        for payload in (
            {"host": "", "argv": ["id"]},
            {"host": "bad host", "argv": ["id"]},
            {"host": "host-a", "argv": []},
            {"host": "host-a", "argv": ["  "]},
            {"host": "host-a", "argv": [123]},
        ):
            with self.subTest(bad_request=payload):
                st, _, _ = self.req_json("POST", "/v1/requests", payload, auth=AGENT)
                self.assertEqual(st, 400)

        st, _, req1 = self.req_json("POST", "/v1/requests", {"host": "host-a", "argv": ["id"]}, auth=AGENT)
        self.assertEqual(st, 201)
        assert isinstance(req1, dict)
        req1_id = req1["id"]

        _, _, req2 = self.req_json("POST", "/v1/requests", {"host": "host-b", "argv": ["uptime"]}, auth=AGENT)
        assert isinstance(req2, dict)
        req2_id = req2["id"]

        for action in ("approve", "deny"):
            with self.subTest(agent_action=action):
                st, _, _ = self.req_json("POST", f"/v1/requests/{req1_id}/{action}", auth=AGENT)
                self.assertEqual(st, 403)

        for method, path in (
            ("GET", "/v1/requests/9999"),
            ("POST", "/v1/requests/9999/approve"),
            ("POST", "/v1/requests/9999/deny"),
        ):
            with self.subTest(missing=(method, path)):
                st, _, _ = self.req_json(method, path, auth=ADMIN)
                self.assertEqual(st, 404)

        for cmd_id, first, second, body in (
            (req1_id, "approve", "approve", None),
            (req2_id, "deny", "approve", {"reason": "too broad"}),
        ):
            st, _, decided = self.req_json("POST", f"/v1/requests/{cmd_id}/{first}", body, auth=ADMIN)
            self.assertEqual(st, 200)
            assert isinstance(decided, dict)
            self.assertNotIn("token", decided)
            if first == "deny":
                self.assertEqual(decided["decision_reason"], "too broad")
            st, _, _ = self.req_json("POST", f"/v1/requests/{cmd_id}/{second}", auth=ADMIN)
            self.assertEqual(st, 409)

        st, _, _ = self.req_json("POST", f"/v1/requests/{req1_id}/deny", auth=ADMIN)
        self.assertEqual(st, 409)

    def test_consume_invariants_and_concurrency(self) -> None:
        for bad in ({"token": "short", "host": "host-a"}, {"token": "A" * 43, "host": ""}):
            with self.subTest(bad_consume=bad):
                st, _, _ = self.req_json("POST", "/v1/consume", bad)
                self.assertEqual(st, 400)

        _, _, created = self.req_json(
            "POST", "/v1/requests", {"host": "host-a", "argv": ["systemctl", "restart", "caddy"]}, auth=AGENT
        )
        assert isinstance(created, dict)
        req_id = created["id"]
        _, _, pending = self.req_json("GET", f"/v1/requests/{req_id}", auth=AGENT)
        assert isinstance(pending, dict)
        self.assertNotIn("token", pending)

        self.req_json("POST", f"/v1/requests/{req_id}/approve", auth=ADMIN)
        _, _, detail = self.req_json("GET", f"/v1/requests/{req_id}", auth=AGENT)
        assert isinstance(detail, dict)
        token = detail["token"]
        self.assertRegex(token, r"^[A-Za-z0-9_-]{32,64}$")
        _, _, listed = self.req_json("GET", "/v1/requests", auth=AGENT)
        assert isinstance(listed, list)
        self.assertNotIn("token", listed[0])

        # Wrong host fails with 403 and does not consume token.
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "other"})[0], 403)

        # Concurrent consume allows exactly one 200 with exact argv, rest 403.
        barrier = threading.Barrier(8)

        def call(_: int) -> tuple[int, object]:
            with broker_app.app.test_client() as client:
                barrier.wait(timeout=5)
                resp = client.post("/v1/consume", json={"token": token, "host": "host-a"})
                return resp.status_code, resp.get_json()

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(call, range(8)))

        self.assertEqual([r for r in results if r[0] == 200], [(200, {"argv": ["systemctl", "restart", "caddy"]})])
        self.assertEqual(sum(1 for st, _ in results if st == 403), 7)

        # Replay fails and GET /v1/requests/{id} hides token once used.
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "host-a"})[0], 403)
        _, _, after = self.req_json("GET", f"/v1/requests/{req_id}", auth=AGENT)
        assert isinstance(after, dict)
        self.assertNotIn("token", after)

        # Expired token fails with 403 and hides token.
        _, _, exp_req = self.req_json("POST", "/v1/requests", {"host": "host-a", "argv": ["id"]}, auth=AGENT)
        assert isinstance(exp_req, dict)
        exp_id = exp_req["id"]
        self.req_json("POST", f"/v1/requests/{exp_id}/approve", auth=ADMIN)
        _, _, exp_detail = self.req_json("GET", f"/v1/requests/{exp_id}", auth=AGENT)
        assert isinstance(exp_detail, dict)
        exp_token = exp_detail["token"]
        with closing(sqlite3.connect(self.db_path)) as conn:
            conn.execute("UPDATE commands SET expires_at = ? WHERE id = ?", (int(time.time()) - 1, exp_id))
            conn.commit()
        _, _, expired = self.req_json("GET", f"/v1/requests/{exp_id}", auth=AGENT)
        assert isinstance(expired, dict)
        self.assertNotIn("token", expired)
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": exp_token, "host": "host-a"})[0], 403)

    def test_dashboard_html_xss_rbac_and_no_token_leak(self) -> None:
        form = urllib.parse.urlencode(
            {"host": "host-a", "argv": "systemctl status 'docker'", "reason": "<script>alert(1)</script>"}
        ).encode("utf-8")
        st, hdrs, _ = self.req(
            "POST",
            "/v1/requests",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html"},
            auth=AGENT,
        )
        self.assertEqual((st, hdrs.get("location")), (303, "/"))

        _, _, req2 = self.req_json("POST", "/v1/requests", {"host": "host-b", "argv": ["id"]}, auth=AGENT)
        assert isinstance(req2, dict)
        self.req_json("POST", f"/v1/requests/{req2['id']}/approve", auth=ADMIN)
        _, _, req2_detail = self.req_json("GET", f"/v1/requests/{req2['id']}", auth=AGENT)
        assert isinstance(req2_detail, dict)
        token = req2_detail["token"]

        st, _, raw_admin = self.req("GET", "/", auth=ADMIN)
        admin_html = raw_admin.decode("utf-8")
        self.assertEqual(st, 200)
        self.assertIn("/v1/requests/1/approve", admin_html)
        self.assertIn("/v1/requests/1/deny", admin_html)
        self.assertNotIn("<script>alert(1)</script>", admin_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", admin_html)
        self.assertNotIn(token, admin_html)

        _, _, raw_agent = self.req("GET", "/", auth=AGENT)
        agent_html = raw_agent.decode("utf-8")
        self.assertNotIn("/approve", agent_html)
        self.assertNotIn("/deny", agent_html)
        self.assertNotIn(token, agent_html)

    def test_cli_add_user_and_audit_log(self) -> None:
        env = dict(os.environ, DATABASE_URL=self.db_url)
        for grp, pw in (("agents", "first-pw"), ("admins", "second-pw")):
            res = subprocess.run(
                [sys.executable, "-B", str(BROKER_DIR / "app.py"), "add-user", "cli-user", grp],
                input=f"{pw}\n",
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

        self.assertIsNone(broker_app.authenticate_user("cli-user", "first-pw"))
        user = broker_app.authenticate_user("cli-user", "second-pw")
        self.assertEqual(user, broker_app.User("cli-user", "admins"))

        with closing(sqlite3.connect(self.db_path)) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")

        stdout_buf = io.StringIO()
        with redirect_stdout(stdout_buf):
            _, _, req = self.req_json(
                "POST", "/v1/requests", {"host": "host-a", "argv": ["id"]}, auth=("cli-user", "second-pw")
            )
            assert isinstance(req, dict)
            self.req_json("POST", f"/v1/requests/{req['id']}/approve", auth=ADMIN)
            _, _, req_detail = self.req_json("GET", f"/v1/requests/{req['id']}", auth=AGENT)
            assert isinstance(req_detail, dict)
            token = req_detail["token"]
            self.req_json("POST", "/v1/consume", {"token": token, "host": "other"})
            self.req_json("POST", "/v1/consume", {"token": token, "host": "host-a"})
            self.req_json("GET", "/v1/requests", auth=(ADMIN[0], "bad"))

        events = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual([e["action"] for e in events], ["request", "approve", "consume_denied", "consume", "auth_failed"])

        with self._loki_server() as (loki_url, received):
            with patch.dict(os.environ, {"LOKI_URL": loki_url}), redirect_stdout(io.StringIO()):
                st, _, _ = self.req_json("POST", "/v1/requests", {"host": "host-a", "argv": ["uptime"]}, auth=AGENT)
                self.assertEqual(st, 201)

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
            st, _, _ = self.req_json("POST", "/v1/requests", {"host": "host-a", "argv": ["uptime"]}, auth=AGENT)
        self.assertEqual(st, 201)
        self.assertIn("Loki", stderr_buf.getvalue())

    def test_complete_validation_persistence_audit_and_outcome_html(self) -> None:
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

        _, _, created = self.req_json("POST", "/v1/requests", {"host": "host-a", "argv": ["id"]}, auth=AGENT)
        assert isinstance(created, dict)
        cmd_id = created["id"]
        self.req_json("POST", f"/v1/requests/{cmd_id}/approve", auth=ADMIN)
        _, _, detail = self.req_json("GET", f"/v1/requests/{cmd_id}", auth=AGENT)
        assert isinstance(detail, dict)
        token = detail["token"]

        # Unconsumed or unknown token -> 403.
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": token, "host": "host-a", "exit_code": 0, "duration_ms": 1})[0], 403)
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": "Z" * 43, "host": "host-a", "exit_code": 0, "duration_ms": 1})[0], 403)

        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": token, "host": "host-a"})[0], 200)
        # Wrong host -> 403.
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": token, "host": "other", "exit_code": 0, "duration_ms": 1})[0], 403)

        stdout_buf = io.StringIO()
        with redirect_stdout(stdout_buf):
            st, _, body = self.req_json("POST", "/v1/complete", {"token": token, "host": "host-a", "exit_code": 137, "duration_ms": 425})
        self.assertEqual((st, body), (200, {"id": cmd_id}))

        # Replay -> 403.
        self.assertEqual(self.req_json("POST", "/v1/complete", {"token": token, "host": "host-a", "exit_code": 0, "duration_ms": 1})[0], 403)

        audit_evt = json.loads(stdout_buf.getvalue().splitlines()[0])
        self.assertEqual((audit_evt["action"], audit_evt["command_id"], audit_evt["exit_code"], audit_evt["duration_ms"]), ("complete", cmd_id, 137, 425))

        _, _, after = self.req_json("GET", f"/v1/requests/{cmd_id}", auth=AGENT)
        assert isinstance(after, dict)
        self.assertEqual((after["status"], after["exit_code"], after["duration_ms"]), ("approved", 137, 425))

        # Concurrent /v1/complete allows exactly one 200.
        _, _, race_req = self.req_json("POST", "/v1/requests", {"host": "host-a", "argv": ["id"]}, auth=AGENT)
        assert isinstance(race_req, dict)
        race_id = race_req["id"]
        self.req_json("POST", f"/v1/requests/{race_id}/approve", auth=ADMIN)
        _, _, race_detail = self.req_json("GET", f"/v1/requests/{race_id}", auth=AGENT)
        assert isinstance(race_detail, dict)
        race_token = race_detail["token"]
        self.assertEqual(self.req_json("POST", "/v1/consume", {"token": race_token, "host": "host-a"})[0], 200)
        barrier = threading.Barrier(8)

        def complete_race(_: int) -> int:
            with broker_app.app.test_client() as client:
                barrier.wait(timeout=5)
                return client.post("/v1/complete", json={"token": race_token, "host": "host-a", "exit_code": 2, "duration_ms": 15}).status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            statuses = list(pool.map(complete_race, range(8)))
        self.assertEqual((statuses.count(200), statuses.count(403)), (1, 7))

    def test_csrf_and_proxy_fix(self) -> None:
        for hdrs in (
            {"Sec-Fetch-Site": "cross-site"},
            {"Origin": "https://evil.example"},
        ):
            with self.subTest(blocked=hdrs):
                st, _, _ = self.req("POST", "/v1/requests", {"host": "host-a", "argv": ["id"]}, auth=AGENT, headers=hdrs)
                self.assertEqual(st, 403)

        st, _, raw = self.req(
            "POST",
            "/v1/requests",
            {"host": "host-a", "argv": ["id"]},
            auth=AGENT,
            headers={
                "Sec-Fetch-Site": "same-origin",
                "Origin": "https://broker.example.test",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "broker.example.test",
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


if __name__ == "__main__":
    unittest.main()
