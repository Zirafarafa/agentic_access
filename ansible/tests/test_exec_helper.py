from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import socket
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from jinja2 import Template

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_PATH = REPO_ROOT / "ansible" / "roles" / "agent_access" / "templates" / "exec-elevated-command.py.j2"
TOKEN = "A" * 43


def _load_helper(broker_url: str) -> types.ModuleType:
    source = Template(TEMPLATE_PATH.read_text(encoding="utf-8")).render(agent_access_mpa_url=broker_url)
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as tmp:
        tmp.write(source)
        tmp_path = Path(tmp.name)
    try:
        spec = importlib.util.spec_from_file_location("exec_elevated_command", tmp_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        tmp_path.unlink(missing_ok=True)


class ExecHelperTest(unittest.TestCase):
    @contextmanager
    def _broker_stub(
        self,
        consume_status: int,
        consume_body: object,
    ) -> Iterator[tuple[str, list[tuple[str, dict[str, object]]]]]:
        calls: list[tuple[str, dict[str, object]]] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                calls.append((self.path, payload))
                if self.path == "/v1/consume":
                    self.send_response(consume_status)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(consume_body).encode("utf-8"))
                elif self.path == "/v1/complete":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"id": 1}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_address[1]}", calls
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_stage_default_tmpdir_cleanup_and_complete(self) -> None:
        cur_pw = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory() as work_parent:
            out_marker = Path(work_parent) / "observed.json"
            script = (
                "import json, os, sys; "
                f"open({str(out_marker)!r}, 'w').write(json.dumps({{"
                "'cwd': os.getcwd(), 'tmpdir': os.environ['TMPDIR'], 'arg': sys.argv[1], "
                "'file': open(sys.argv[1]).read(), 'user': os.environ['USER'], 'home': os.environ['HOME']"
                "})); "
                "print('live-ok')"
            )
            consume_body = {
                "argv": [sys.executable, "-c", script, "$TMPDIR/nested/notes.txt"],
                "user": cur_pw.pw_name,
                "working_dir": None,
                "files": [{"name": "nested/notes.txt", "content": "hello utf8 ✓\n"}],
            }
            with self._broker_stub(200, consume_body) as (url, calls):
                mod = _load_helper(url)
                rc = mod.main(["exec-elevated-command", TOKEN])

            self.assertEqual(rc, 0)
            observed = json.loads(out_marker.read_text(encoding="utf-8"))
            self.assertEqual(observed["cwd"], observed["tmpdir"])
            self.assertEqual(observed["arg"], f"{observed['tmpdir']}/nested/notes.txt")
            self.assertEqual(observed["file"], "hello utf8 ✓\n")
            self.assertEqual((observed["user"], observed["home"]), (cur_pw.pw_name, cur_pw.pw_dir))
            self.assertFalse(Path(observed["tmpdir"]).exists())

            short_host = socket.gethostname().split(".")[0]
            self.assertEqual(calls[0], ("/v1/consume", {"token": TOKEN, "host": short_host}))
            self.assertEqual(calls[1][0], "/v1/complete")
            self.assertEqual((calls[1][1]["exit_code"], calls[1][1]["host"]), (0, short_host))

    def test_custom_working_dir_and_missing_working_dir(self) -> None:
        cur_pw = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory() as target_dir:
            cwd_file = Path(target_dir) / "cwd.txt"
            consume_body = {
                "argv": [
                    sys.executable,
                    "-c",
                    f"import os, sys; open({str(cwd_file)!r}, 'w').write(os.getcwd() + '|' + open(sys.argv[1]).read())",
                    "$TMPDIR/fix.diff",
                ],
                "user": cur_pw.pw_name,
                "working_dir": target_dir,
                "files": [{"name": "fix.diff", "content": "+patch\n"}],
            }
            with self._broker_stub(200, consume_body) as (url, calls):
                mod = _load_helper(url)
                rc = mod.main(["exec-elevated-command", TOKEN])
            self.assertEqual(rc, 0)
            self.assertEqual(cwd_file.read_text(encoding="utf-8"), f"{target_dir}|+patch\n")
            self.assertEqual(calls[1][1]["exit_code"], 0)

        # Non-existent custom working_dir fails cleanly without running subprocess, cleans up tmpdir, and reports rc=1.
        missing_dir = os.path.join(tempfile.gettempdir(), "mpa-definitely-missing-dir")
        consume_missing = {
            "argv": ["true"],
            "user": cur_pw.pw_name,
            "working_dir": missing_dir,
            "files": [{"name": "a.txt", "content": "x"}],
        }
        with self._broker_stub(200, consume_missing) as (url, calls):
            mod = _load_helper(url)
            stderr_buf = io.StringIO()
            with patch.object(mod.subprocess, "run") as mock_run, redirect_stderr(stderr_buf):
                rc = mod.main(["exec-elevated-command", TOKEN])
            mock_run.assert_not_called()
        self.assertEqual(rc, 1)
        self.assertIn("working directory does not exist", stderr_buf.getvalue())
        self.assertEqual(calls[1][0], "/v1/complete")
        self.assertEqual(calls[1][1]["exit_code"], 1)

    def test_non_root_user_switch_permissions_and_failure_cleanup(self) -> None:
        fake_pw = pwd.struct_passwd(("deploy", "x", 2001, 2002, "", "/home/deploy", "/bin/bash"))
        consume_body = {
            "argv": ["patch", "-p1", "-i", "$TMPDIR/sub/p.diff"],
            "user": "deploy",
            "working_dir": None,
            "files": [{"name": "sub/p.diff", "content": "+ok\n"}],
        }
        with self._broker_stub(200, consume_body) as (url, calls):
            mod = _load_helper(url)
            chowned: list[tuple[str, int, int]] = []
            seen_tmpdir: list[Path] = []

            def fake_chown(path: Path | str, uid: int, gid: int) -> None:
                chowned.append((str(path), uid, gid))

            def fake_run(cmd_argv: list[str], **kwargs: object) -> object:
                seen_tmpdir.append(Path(str(kwargs["cwd"])))
                self.assertTrue((Path(str(kwargs["cwd"])) / "sub" / "p.diff").is_file())
                self.assertEqual(cmd_argv[-1], f"{kwargs['cwd']}/sub/p.diff")
                self.assertEqual((kwargs["user"], kwargs["group"], kwargs["extra_groups"]), (2001, 2002, [2002, 27]))
                env = kwargs["env"]
                assert isinstance(env, dict)
                self.assertEqual((env["USER"], env["LOGNAME"], env["HOME"], env["TMPDIR"]), ("deploy", "deploy", "/home/deploy", str(kwargs["cwd"])))
                return types.SimpleNamespace(returncode=7)

            with (
                patch.object(mod.pwd, "getpwnam", return_value=fake_pw),
                patch.object(mod.os, "getgrouplist", return_value=[2002, 27]),
                patch.object(mod.os, "chown", side_effect=fake_chown),
                patch.object(mod.subprocess, "run", side_effect=fake_run),
            ):
                rc = mod.main(["exec-elevated-command", TOKEN])

        self.assertEqual(rc, 7)
        self.assertEqual(len(seen_tmpdir), 1)
        self.assertFalse(seen_tmpdir[0].exists())
        self.assertEqual(len(chowned), 3)  # tmpdir, sub/, sub/p.diff
        self.assertTrue(all((u, g) == (2001, 2002) for _, u, g in chowned))
        self.assertEqual(calls[1][1]["exit_code"], 7)

    def test_validation_and_unknown_user_still_reports_complete(self) -> None:
        for bad_consume in (
            {"argv": ["id"], "user": "", "working_dir": None, "files": []},
            {"argv": ["id"], "user": "root", "working_dir": "relative", "files": []},
            {"argv": ["id"], "user": "root", "working_dir": None, "files": [{"name": "../etc/passwd", "content": "x"}]},
            {"argv": ["id"], "user": "root", "working_dir": None, "files": [{"name": "bin", "content": "a\x00b"}]},
            {
                "argv": ["id"],
                "user": "root",
                "working_dir": None,
                "files": [{"name": "a.txt", "content": "1"}, {"name": "a.txt", "content": "2"}],
            },
        ):
            with self.subTest(bad=bad_consume):
                with self._broker_stub(200, bad_consume) as (url, calls):
                    mod = _load_helper(url)
                    with redirect_stderr(io.StringIO()):
                        rc = mod.main(["exec-elevated-command", TOKEN])
                self.assertEqual(rc, 1)
                self.assertEqual([p for p, _ in calls], ["/v1/consume"])

        # Unknown user after consume reports exit_code=1 to /v1/complete.
        with self._broker_stub(200, {"argv": ["id"], "user": "no-such-user-mpa-test", "working_dir": None, "files": []}) as (url, calls):
            mod = _load_helper(url)
            with redirect_stderr(io.StringIO()):
                rc = mod.main(["exec-elevated-command", TOKEN])
        self.assertEqual(rc, 1)
        self.assertEqual([(p, body.get("exit_code")) for p, body in calls], [("/v1/consume", None), ("/v1/complete", 1)])


if __name__ == "__main__":
    unittest.main()
