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

from jinja2 import Template

TEMPLATE_PATH = Path(__file__).resolve().parents[1] / "roles" / "agent_access" / "templates" / "exec-elevated-command.py.j2"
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
    def _broker_stub(self, consume_body: object) -> Iterator[tuple[str, list[tuple[str, dict[str, object]]]]]:
        calls: list[tuple[str, dict[str, object]]] = []

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                calls.append((self.path, json.loads(self.rfile.read(length).decode("utf-8"))))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                body = consume_body if self.path == "/v1/consume" else {"id": 1}
                self.wfile.write(json.dumps(body).encode("utf-8"))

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
            )
            consume_body = {
                "argv": [sys.executable, "-c", script, "$TMPDIR/nested/notes.txt"],
                "user": cur_pw.pw_name,
                "working_dir": None,
                "files": [{"name": "nested/notes.txt", "content": "hello utf8 ✓\n"}],
            }
            with self._broker_stub(consume_body) as (url, calls):
                rc = _load_helper(url).main(["exec-elevated-command", TOKEN])

            self.assertEqual(rc, 0)
            observed = json.loads(out_marker.read_text(encoding="utf-8"))
        self.assertEqual(observed["cwd"], observed["tmpdir"])
        self.assertEqual(observed["arg"], f"{observed['tmpdir']}/nested/notes.txt")
        self.assertEqual(observed["file"], "hello utf8 ✓\n")
        self.assertEqual((observed["user"], observed["home"]), (cur_pw.pw_name, cur_pw.pw_dir))
        self.assertFalse(Path(observed["tmpdir"]).exists())

        short_host = socket.gethostname().split(".")[0]
        self.assertEqual(calls[0], ("/v1/consume", {"token": TOKEN, "host": short_host}))
        self.assertEqual((calls[1][0], calls[1][1]["exit_code"], calls[1][1]["host"]), ("/v1/complete", 0, short_host))

    def test_custom_working_dir_and_failure_reporting(self) -> None:
        cur_pw = pwd.getpwuid(os.getuid())
        with tempfile.TemporaryDirectory() as target_dir:
            cwd_file = Path(target_dir) / "cwd.txt"
            consume_ok = {
                "argv": [sys.executable, "-c", f"import os; open({str(cwd_file)!r}, 'w').write(os.getcwd())"],
                "user": cur_pw.pw_name,
                "working_dir": target_dir,
                "files": [],
            }
            with self._broker_stub(consume_ok) as (url, calls):
                rc = _load_helper(url).main(["exec-elevated-command", TOKEN])
            self.assertEqual(rc, 0)
            self.assertEqual(cwd_file.read_text(encoding="utf-8"), target_dir)
            self.assertEqual(calls[1][1]["exit_code"], 0)

        for label, bad_payload in (
            ("missing_working_dir", {"argv": ["true"], "user": cur_pw.pw_name, "working_dir": "/tmp/mpa-missing-dir", "files": []}),
            ("unknown_user", {"argv": ["true"], "user": "no-such-user-mpa-test", "working_dir": None, "files": []}),
            ("path_escape", {"argv": ["true"], "user": cur_pw.pw_name, "working_dir": None, "files": [{"name": "../escape", "content": "x"}]}),
        ):
            with self.subTest(case=label):
                with self._broker_stub(bad_payload) as (url, calls), redirect_stderr(io.StringIO()):
                    rc = _load_helper(url).main(["exec-elevated-command", TOKEN])
                self.assertEqual(rc, 1)
                self.assertEqual([(p, body.get("exit_code")) for p, body in calls], [("/v1/consume", None), ("/v1/complete", 1)])


if __name__ == "__main__":
    unittest.main()
