#!/usr/bin/env python3
"""Central single-use approval broker for agent-elevated-exec."""

import argparse
from collections.abc import Sequence
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import sys
import threading
import time
from typing import Any, NamedTuple
import urllib.error
import urllib.request

from flask import Flask, Response, jsonify, redirect, render_template_string, request
from flask_httpauth import HTTPBasicAuth
from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    case,
    create_engine,
    event,
    insert,
    select,
    update,
)
from sqlalchemy.engine import Engine, RowMapping, make_url
from werkzeug.exceptions import BadRequest
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
DEFAULT_DATABASE_URL = "sqlite:////data/approvals.db"
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", 600))

metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("username", String(255), primary_key=True),
    Column("password_hash", Text, nullable=False),
    Column("grp", String(16), nullable=False),
    CheckConstraint("grp IN ('admins', 'agents')", name="ck_users_grp"),
)

commands = Table(
    "commands",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("host", String(255), nullable=False),
    Column("argv_json", Text, nullable=False),
    Column("reason", Text, nullable=False, default=""),
    Column("requested_by", String(255), ForeignKey("users.username"), nullable=False),
    Column("created_at", Integer, nullable=False),
    Column("status", String(16), nullable=False),
    Column("decided_by", String(255), ForeignKey("users.username"), nullable=True),
    Column("decided_at", Integer, nullable=True),
    Column("decision_reason", Text, nullable=True),
    Column("token_hash", String(64), nullable=True, unique=True),
    Column("token_once", String(128), nullable=True),
    Column("expires_at", Integer, nullable=True),
    Column("used_at", Integer, nullable=True),
    Column("exit_code", Integer, nullable=True),
    Column("duration_ms", Integer, nullable=True),
    CheckConstraint("status IN ('pending', 'approved', 'denied')", name="ck_commands_status"),
)

_COMMAND_COLUMNS = (
    commands.c.id,
    commands.c.host,
    commands.c.argv_json,
    commands.c.reason,
    commands.c.requested_by,
    commands.c.created_at,
    commands.c.status,
    commands.c.decided_by,
    commands.c.decided_at,
    commands.c.decision_reason,
    commands.c.expires_at,
    commands.c.used_at,
    commands.c.exit_code,
    commands.c.duration_ms,
)

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Elevated Exec Broker</title>
<style>
*,*::before,*::after{box-sizing:border-box}
body{font-family:system-ui,sans-serif;margin:1rem;background:#f8f9fa;color:#1a1a1a;line-height:1.4}
h1{font-size:1.35rem;margin:0 0 .35rem}
h2{font-size:1.1rem;margin:1.25rem 0 .6rem}
form.submit{background:#fff;border:1px solid #ddd;border-radius:6px;padding:.75rem;margin-bottom:1rem;display:flex;flex-wrap:wrap;gap:.6rem;align-items:end}
form.submit label{display:flex;flex-direction:column;font-size:.85rem;gap:.2rem;flex:1 1 12rem}
input,button{padding:.5rem .65rem;border:1px solid #bbb;border-radius:4px;font-size:.95rem}
button{cursor:pointer;font-weight:600}
button.approve{background:#1e7e34;border-color:#1e7e34;color:#fff}
button.deny{background:#c82333;border-color:#c82333;color:#fff}
.pending-list{display:grid;gap:.75rem}
.card{background:#fff9db;border:1px solid #e6d37a;border-left:4px solid #d39e00;border-radius:6px;padding:.85rem}
.card-head{display:flex;justify-content:space-between;gap:.5rem;font-size:.85rem;color:#555;margin-bottom:.4rem;flex-wrap:wrap}
.card-cmd{background:#fff;border:1px solid #e9ecef;border-radius:4px;padding:.5rem .6rem;margin:.4rem 0;overflow-wrap:anywhere}
.card-meta{font-size:.88rem;margin:.25rem 0}
.card-actions{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.75rem;align-items:stretch}
.card-actions form{display:flex;gap:.4rem;flex-wrap:wrap}
.card-actions form.deny-form{flex:1 1 16rem}
.card-actions form.deny-form input{flex:1 1 10rem;min-width:0}
table{width:100%;border-collapse:collapse;background:#fff;font-size:.88rem}
th,td{border:1px solid #ddd;padding:.45rem .55rem;text-align:left;vertical-align:top}
th{background:#f1f3f5}
tr.status-approved{background:#f3faf4}
tr.status-denied{background:#fdf3f4}
code{word-break:break-word}
.empty{background:#fff;border:1px solid #ddd;border-radius:6px;padding:.75rem;color:#555}
@media (max-width:760px){
  body{margin:.65rem}
  form.submit{flex-direction:column;align-items:stretch}
  form.submit label{flex:none}
  .card-actions{flex-direction:column}
  .card-actions form,.card-actions button{width:100%}
  .card-actions form.deny-form{flex-direction:column}
  table,thead,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  table{background:transparent}
  tbody tr{background:#fff;border:1px solid #ddd;border-radius:6px;margin-bottom:.75rem;padding:.4rem .6rem}
  tbody td{border:none;border-bottom:1px solid #eee;padding:.35rem 0;display:flex;gap:.5rem;justify-content:space-between;overflow-wrap:anywhere}
  tbody td:last-child{border-bottom:none}
  tbody td::before{content:attr(data-label);font-weight:600;color:#555;flex:0 0 6.5rem}
}
</style>
</head>
<body>
<h1>Elevated Exec Approval Broker</h1>
<p>Signed in as <strong>{{ user.username }}</strong> ({{ user.grp }})</p>
<form class="submit" method="post" action="/v1/requests">
  <label>Host<input type="text" name="host" required></label>
  <label>Argv<input type="text" name="argv" required></label>
  <label>Reason<input type="text" name="reason"></label>
  <button type="submit">Submit Request</button>
</form>
{% set pending_cmds = commands | selectattr("status", "equalto", "pending") | list %}
{% set history_cmds = commands | rejectattr("status", "equalto", "pending") | list %}
<h2>Pending Requests ({{ pending_cmds | length }})</h2>
{% if pending_cmds %}
<div class="pending-list">
  {% for cmd in pending_cmds %}
  <div class="card">
    <div class="card-head">
      <span><strong>#{{ cmd.id }}</strong> on <code>{{ cmd.host }}</code></span>
      <span>by {{ cmd.requested_by }} · {{ cmd.created_at | fmt_ts }}</span>
    </div>
    <div class="card-cmd"><code>{{ cmd.argv_json }}</code></div>
    {% if cmd.reason %}<div class="card-meta"><strong>Reason:</strong> {{ cmd.reason }}</div>{% endif %}
    {% if user.grp == 'admins' %}
    <div class="card-actions">
      <form method="post" action="/v1/requests/{{ cmd.id }}/approve"><button type="submit" class="approve">Approve</button></form>
      <form class="deny-form" method="post" action="/v1/requests/{{ cmd.id }}/deny"><input type="text" name="reason" placeholder="Deny reason (optional)"><button type="submit" class="deny">Deny</button></form>
    </div>
    {% endif %}
  </div>
  {% endfor %}
</div>
{% else %}
<p class="empty">No pending requests.</p>
{% endif %}
<h2>History ({{ history_cmds | length }})</h2>
{% if history_cmds %}
<table>
  <thead>
    <tr>
      <th>ID</th><th>Status</th><th>Host</th><th>Argv</th><th>Reason</th>
      <th>Requested By</th><th>Created</th><th>Decided</th><th>Expires At</th><th>Used At</th><th>Outcome</th>
    </tr>
  </thead>
  <tbody>
    {% for cmd in history_cmds %}
    <tr class="status-{{ cmd.status }}">
      <td data-label="ID">{{ cmd.id }}</td>
      <td data-label="Status">{{ cmd.status }}</td>
      <td data-label="Host"><code>{{ cmd.host }}</code></td>
      <td data-label="Argv"><code>{{ cmd.argv_json }}</code></td>
      <td data-label="Reason">{{ cmd.reason }}</td>
      <td data-label="Requested By">{{ cmd.requested_by }}</td>
      <td data-label="Created">{{ cmd.created_at | fmt_ts }}</td>
      <td data-label="Decided">{{ (cmd.decided_by ~ ' @ ' ~ (cmd.decided_at | fmt_ts)) if cmd.decided_by else '-' }}{% if cmd.decision_reason %} — {{ cmd.decision_reason }}{% endif %}</td>
      <td data-label="Expires At">{{ cmd.expires_at | fmt_ts }}</td>
      <td data-label="Used At">{{ cmd.used_at | fmt_ts }}</td>
      <td data-label="Outcome">{{ ('exit ' ~ cmd.exit_code ~ ' · ' ~ cmd.duration_ms ~ 'ms') if (cmd.exit_code is not none and cmd.duration_ms is not none) else '—' }}</td>
    </tr>
    {% endfor %}
  </tbody>
</table>
{% else %}
<p class="empty">No historical requests yet.</p>
{% endif %}
<script>
setInterval(() => {
  const active = document.activeElement;
  if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) return;
  for (const el of document.querySelectorAll('input')) {
    if (el.value !== '') return;
  }
  location.reload();
}, 10000);
</script>
</body>
</html>"""

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 65536
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

auth = HTTPBasicAuth(realm="Agent Elevated Exec")
_engine_lock = threading.Lock()
_init_lock = threading.Lock()
_engines: dict[str, Engine] = {}
_initialized_urls: set[str] = set()


class User(NamedTuple):
    username: str
    grp: str


@app.template_filter("fmt_ts")
def _fmt_ts(ts: int | None) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _get_database_url(database_url: str | None = None) -> str:
    return database_url or app.config.get("DATABASE_URL") or os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL)


def _create_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        parsed = make_url(url)
        if parsed.database and parsed.database != ":memory:" and not parsed.database.startswith("file:"):
            Path(parsed.database).parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(
            url,
            pool_pre_ping=True,
            connect_args={"timeout": 30.0, "check_same_thread": False},
        )

        @event.listens_for(engine, "connect")
        def _on_sqlite_connect(dbapi_conn: Any, _connection_record: Any) -> None:
            dbapi_conn.isolation_level = None
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA busy_timeout = 5000")
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA journal_mode = WAL")
            cursor.close()

        @event.listens_for(engine, "begin")
        def _on_sqlite_begin(conn: Any) -> None:
            conn.exec_driver_sql("BEGIN IMMEDIATE")

        return engine

    return create_engine(url, pool_pre_ping=True)


def _get_engine(database_url: str | None = None) -> Engine:
    url = _get_database_url(database_url)
    with _engine_lock:
        engine = _engines.get(url)
        if engine is None:
            engine = _create_engine(url)
            _engines[url] = engine
        return engine


def dispose_engine(database_url: str | None = None) -> None:
    """Dispose and evict the cached engine for a database URL."""
    url = _get_database_url(database_url)
    with _engine_lock:
        engine = _engines.pop(url, None)
        _initialized_urls.discard(url)
    if engine is not None:
        engine.dispose()


def init_db(database_url: str | None = None) -> None:
    """Create database schema."""
    url = _get_database_url(database_url)
    engine = _get_engine(url)
    with _init_lock:
        metadata.create_all(engine)
        _initialized_urls.add(url)


def upsert_user(username: str, password_hash: str, grp: str, database_url: str | None = None) -> None:
    """Create or update a user in the users table."""
    if not username:
        raise ValueError("invalid username")
    if grp not in ("admins", "agents"):
        raise ValueError("group must be 'admins' or 'agents'")
    engine = _get_engine(database_url)
    with engine.begin() as conn:
        existing = conn.execute(select(users.c.username).where(users.c.username == username)).first()
        if existing is None:
            conn.execute(insert(users).values(username=username, password_hash=password_hash, grp=grp))
        else:
            conn.execute(
                update(users)
                .where(users.c.username == username)
                .values(password_hash=password_hash, grp=grp)
            )


def authenticate_user(username: str, password: str) -> User | None:
    """Verify username and password against stored hash."""
    with _get_engine().connect() as conn:
        row = conn.execute(
            select(users.c.username, users.c.password_hash, users.c.grp).where(users.c.username == username)
        ).first()
    if row is None or not check_password_hash(row.password_hash, password):
        return None
    return User(username=row.username, grp=row.grp)


def _audit(actor: str, action: str, command_id: int | None, **detail: Any) -> None:
    line = json.dumps(
        {"ts": int(time.time()), "actor": actor, "action": action, "command_id": command_id, **detail}
    )
    print(line, flush=True)
    loki_url = os.environ.get("LOKI_URL", "").strip()
    if not loki_url:
        return
    payload = json.dumps(
        {"streams": [{"stream": {"app": "mpa"}, "values": [[str(time.time_ns()), line]]}]}
    ).encode("utf-8")
    req = urllib.request.Request(
        loki_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2):
            pass
    except (urllib.error.URLError, OSError) as exc:
        print(f"warning: failed to push audit log to Loki: {exc}", file=sys.stderr)


@auth.verify_password
def _verify_auth(username: str, password: str) -> User | None:
    auth_header = request.headers.get("Authorization")
    if auth_header is None:
        return None

    ip = request.remote_addr or "unknown"
    scheme = auth_header.split(None, 1)[0].lower() if auth_header.strip() else ""
    if scheme != "basic" or request.authorization is None:
        actor, reason = "anonymous", "invalid_auth_header"
    elif not username:
        actor, reason = "anonymous", "missing_username"
    else:
        user = authenticate_user(username, password)
        if user is not None:
            return user
        actor, reason = username, "bad_credentials"

    _audit(actor, "auth_failed", None, ip=ip, reason=reason)
    return None


@auth.get_user_roles
def _get_user_roles(user: User) -> str:
    return user.grp


@auth.error_handler
def _auth_error(status: int) -> tuple[Response, int] | tuple[Response, int, dict[str, str]]:
    if status == 403:
        return jsonify(error="admin privileges required"), 403
    msg = "invalid credentials" if "Authorization" in request.headers else "authentication required"
    return jsonify(error=msg), 401, {"WWW-Authenticate": auth.authenticate_header()}


def _serialize(row: RowMapping, now: int | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": row["id"],
        "host": row["host"],
        "argv": json.loads(row["argv_json"]),
        "reason": row["reason"],
        "requested_by": row["requested_by"],
        "created_at": row["created_at"],
        "status": row["status"],
        "decided_by": row["decided_by"],
        "decided_at": row["decided_at"],
        "decision_reason": row["decision_reason"],
        "expires_at": row["expires_at"],
        "used_at": row["used_at"],
        "exit_code": row["exit_code"],
        "duration_ms": row["duration_ms"],
    }
    if (
        now is not None
        and "token_once" in row
        and row["status"] == "approved"
        and row["used_at"] is None
        and row["expires_at"] is not None
        and row["expires_at"] > now
        and row["token_once"] is not None
    ):
        item["token"] = row["token_once"]
    return item


def _prefers_html() -> bool:
    return request.accept_mimetypes["text/html"] > request.accept_mimetypes["application/json"]


def _valid_host(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    host = raw.strip()
    return host if host and not any(c.isspace() for c in host) else None


def _parse_json_object() -> tuple[dict[str, Any] | None, tuple[Response, int] | None]:
    try:
        payload = request.get_json(force=True)
    except BadRequest:
        return None, (jsonify(error="invalid JSON body"), 400)
    if not isinstance(payload, dict):
        return None, (jsonify(error="JSON body must be an object"), 400)
    return payload, None


def _list_command_rows() -> Sequence[RowMapping]:
    stmt = (
        select(*_COMMAND_COLUMNS)
        .order_by(case((commands.c.status == "pending", 0), else_=1), commands.c.id.desc())
        .limit(100)
    )
    with _get_engine().connect() as conn:
        return conn.execute(stmt).mappings().all()


@app.before_request
def _ensure_db() -> None:
    url = _get_database_url()
    if url not in _initialized_urls:
        init_db(url)


@app.before_request
def _csrf_check() -> tuple[Response, int] | None:
    # CSRF check for browser POSTs on authenticated routes (API callers without these headers are unaffected)
    if request.method == "POST" and request.endpoint not in (None, "consume_token", "complete_command"):
        sec_fetch_site = request.headers.get("Sec-Fetch-Site")
        if sec_fetch_site is not None and sec_fetch_site not in ("same-origin", "none"):
            return jsonify(error="cross-site request blocked"), 403
        origin = request.headers.get("Origin")
        if origin is not None and origin.rstrip("/") != request.host_url.rstrip("/"):
            return jsonify(error="cross-origin request blocked"), 403
    return None


@app.get("/")
@auth.login_required
def dashboard() -> str:
    return render_template_string(DASHBOARD_HTML, user=auth.current_user(), commands=_list_command_rows())


@app.get("/v1/requests")
@auth.login_required
def list_requests() -> Response:
    return jsonify([_serialize(row) for row in _list_command_rows()])


@app.get("/v1/requests/<int:cmd_id>")
@auth.login_required
def get_request(cmd_id: int) -> tuple[Response, int] | Response:
    with _get_engine().connect() as conn:
        row = (
            conn.execute(select(*_COMMAND_COLUMNS, commands.c.token_once).where(commands.c.id == cmd_id))
            .mappings()
            .first()
        )
    if row is None:
        return jsonify(error="request not found"), 404
    return jsonify(_serialize(row, now=int(time.time())))


@app.post("/v1/requests")
@auth.login_required
def create_request() -> tuple[Response, int] | Response:
    if request.mimetype == "application/x-www-form-urlencoded":
        raw_host = request.form.get("host", "")
        raw_argv_str = request.form.get("argv", "")
        raw_reason: Any = request.form.get("reason", "")
        try:
            raw_argv = json.loads(raw_argv_str) if raw_argv_str.lstrip().startswith("[") else shlex.split(raw_argv_str)
        except (json.JSONDecodeError, ValueError):
            return jsonify(error="invalid argv field"), 400
    elif request.mimetype in ("application/json", ""):
        payload, err = _parse_json_object()
        if err is not None:
            return err
        assert payload is not None
        raw_host = payload.get("host")
        raw_argv = payload.get("argv")
        raw_reason = payload.get("reason")
    else:
        return jsonify(error="unsupported content type"), 415

    host = _valid_host(raw_host)
    if host is None:
        return jsonify(error="host must be a non-empty hostname without whitespace"), 400
    if (
        not isinstance(raw_argv, list)
        or not raw_argv
        or not all(isinstance(arg, str) for arg in raw_argv)
        or not raw_argv[0].strip()
    ):
        return jsonify(error="argv must be a non-empty list of strings with non-empty argv[0]"), 400

    reason = "" if raw_reason is None else raw_reason
    if not isinstance(reason, str):
        return jsonify(error="reason must be a string"), 400

    user = auth.current_user()
    assert user is not None
    ts = int(time.time())
    with _get_engine().begin() as conn:
        res = conn.execute(
            insert(commands).values(
                host=host,
                argv_json=json.dumps(raw_argv),
                reason=reason,
                requested_by=user.username,
                created_at=ts,
                status="pending",
            )
        )
        cmd_id = res.inserted_primary_key[0]
        row = conn.execute(select(*_COMMAND_COLUMNS).where(commands.c.id == cmd_id)).mappings().one()
    _audit(user.username, "request", row["id"], host=host, argv=raw_argv, reason=reason)

    if _prefers_html():
        return redirect("/", code=303)
    return jsonify(_serialize(row)), 201


@app.post("/v1/requests/<int:cmd_id>/approve", defaults={"action": "approve"})
@app.post("/v1/requests/<int:cmd_id>/deny", defaults={"action": "deny"})
@auth.login_required(role="admins")
def decide_request(cmd_id: int, action: str) -> tuple[Response, int] | Response:
    user = auth.current_user()
    assert user is not None
    now = int(time.time())

    decision_reason: str | None = None
    if action == "deny":
        if request.mimetype == "application/x-www-form-urlencoded":
            raw_reason: Any = request.form.get("reason", "")
        elif request.mimetype == "application/json":
            payload, err = _parse_json_object()
            if err is not None:
                return err
            assert payload is not None
            raw_reason = payload.get("reason", "")
        else:
            raw_reason = ""
        if not isinstance(raw_reason, str):
            return jsonify(error="reason must be a string"), 400
        decision_reason = raw_reason.strip() or None

    if action == "approve":
        status = "approved"
        expires_at: int | None = now + TOKEN_TTL_SECONDS
        token: str | None = secrets.token_urlsafe(32)
        token_hash: str | None = hashlib.sha256(token.encode("utf-8")).hexdigest()
    else:
        status = "denied"
        expires_at = None
        token = None
        token_hash = None

    with _get_engine().begin() as conn:
        res = conn.execute(
            update(commands)
            .where(commands.c.id == cmd_id, commands.c.status == "pending")
            .values(
                status=status,
                decided_by=user.username,
                decided_at=now,
                decision_reason=decision_reason,
                token_hash=token_hash,
                token_once=token,
                expires_at=expires_at,
            )
        )
        if res.rowcount != 1:
            existing = (
                conn.execute(select(commands.c.status).where(commands.c.id == cmd_id).with_for_update())
                .mappings()
                .first()
            )
            if existing is None:
                return jsonify(error="request not found"), 404
            return jsonify(error=f"request is already {existing['status']}"), 409
        row = conn.execute(select(*_COMMAND_COLUMNS).where(commands.c.id == cmd_id)).mappings().one()

    detail: dict[str, Any] = {"host": row["host"]}
    if expires_at is not None:
        detail["expires_at"] = expires_at
    if decision_reason is not None:
        detail["reason"] = decision_reason
    _audit(user.username, action, cmd_id, **detail)

    if _prefers_html():
        return redirect("/", code=303)
    return jsonify(_serialize(row))


def _parse_token_host() -> tuple[tuple[dict[str, Any], str, str] | None, tuple[Response, int] | None]:
    payload, err = _parse_json_object()
    if err is not None:
        return None, err
    assert payload is not None

    token = payload.get("token")
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        return None, (jsonify(error="invalid token format"), 400)

    host = _valid_host(payload.get("host"))
    if host is None:
        return None, (jsonify(error="host must be a non-empty hostname without whitespace"), 400)

    return (payload, token, host), None


@app.post("/v1/consume")
def consume_token() -> tuple[Response, int] | Response:
    parsed, err = _parse_token_host()
    if err is not None:
        return err
    assert parsed is not None
    _, token, host = parsed

    now = int(time.time())
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    actor = f"host:{host}"
    consumed: tuple[int, list[str]] | None = None
    with _get_engine().begin() as conn:
        stmt = (
            select(commands.c.id, commands.c.argv_json)
            .where(
                commands.c.token_hash == token_hash,
                commands.c.host == host,
                commands.c.status == "approved",
                commands.c.used_at.is_(None),
                commands.c.expires_at > now,
            )
            .with_for_update()
        )
        row = conn.execute(stmt).first()
        if row is not None:
            res = conn.execute(
                update(commands)
                .where(commands.c.id == row.id, commands.c.used_at.is_(None))
                .values(used_at=now, token_once=None)
            )
            if res.rowcount == 1:
                consumed = (row.id, json.loads(row.argv_json))

    if consumed is not None:
        cmd_id, argv = consumed
        _audit(actor, "consume", cmd_id, host=host, argv=argv)
        return jsonify(argv=argv)

    _audit(actor, "consume_denied", None, host=host)
    return jsonify(error="token invalid, expired, used, or host mismatch"), 403


@app.post("/v1/complete")
def complete_command() -> tuple[Response, int] | Response:
    parsed, err = _parse_token_host()
    if err is not None:
        return err
    assert parsed is not None
    payload, token, host = parsed

    exit_code = payload.get("exit_code")
    if not isinstance(exit_code, int) or isinstance(exit_code, bool) or not (0 <= exit_code <= 255):
        return jsonify(error="exit_code must be an integer between 0 and 255"), 400

    duration_ms = payload.get("duration_ms")
    if not isinstance(duration_ms, int) or isinstance(duration_ms, bool) or not (0 <= duration_ms <= 2**31 - 1):
        return jsonify(error="duration_ms must be a non-negative 32-bit signed integer"), 400

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    cmd_id: int | None = None
    with _get_engine().begin() as conn:
        res = conn.execute(
            update(commands)
            .where(
                commands.c.token_hash == token_hash,
                commands.c.host == host,
                commands.c.used_at.is_not(None),
                commands.c.exit_code.is_(None),
            )
            .values(exit_code=exit_code, duration_ms=duration_ms)
        )
        if res.rowcount == 1:
            cmd_id = conn.execute(select(commands.c.id).where(commands.c.token_hash == token_hash)).scalar_one()

    if cmd_id is None:
        return jsonify(error="token invalid, unconsumed, already completed, or host mismatch"), 403

    _audit(f"host:{host}", "complete", cmd_id, host=host, exit_code=exit_code, duration_ms=duration_ms)
    return jsonify(id=cmd_id), 200


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Elevated exec approval broker")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("serve", help="Run the Flask development server")
    add_user_parser = subparsers.add_parser("add-user", help="Create or update a user")
    add_user_parser.add_argument("username", help="Username for HTTP Basic Auth")
    add_user_parser.add_argument("grp", choices=("admins", "agents"), help="User group (admins or agents)")
    args = parser.parse_args(argv)

    init_db()
    if args.command == "add-user":
        password = getpass.getpass("Password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        if not password:
            print("error: password must not be empty", file=sys.stderr)
            return 1
        upsert_user(args.username, generate_password_hash(password), args.grp)
        print(f"Upserted user {args.username!r} in group {args.grp!r}")
        return 0

    app.run(host="0.0.0.0", port=8080, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
