#!/usr/bin/env python3
"""Central single-use approval broker for agent-elevated-exec."""

import argparse
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from functools import wraps
import getpass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shlex
import sys
import threading
import time
from typing import Any, NamedTuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

from flask import Flask, Response, g, jsonify, redirect, render_template, request, session
from markupsafe import Markup, escape
from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    case,
    create_engine,
    event,
    func,
    insert,
    select,
    update,
)
from sqlalchemy.engine import Engine, RowMapping, make_url
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
DEFAULT_DATABASE_URL = "sqlite:////data/approvals.db"
PENDING_TTL_SECONDS = int(os.environ.get("PENDING_TTL_SECONDS", 7200))
APPROVED_TTL_SECONDS = int(os.environ.get("APPROVED_TTL_SECONDS", 1800))
VALID_STATUSES = (
    "pending",
    "approved",
    "denied",
    "withdrawn",
    "cancelled",
    "expired",
    "consumed",
    "completed",
)

metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("username", String(255), primary_key=True),
    Column("password_hash", Text, nullable=True),
    Column("api_token_hash", String(64), nullable=True, unique=True),
    Column("grp", String(16), nullable=False),
    CheckConstraint("grp IN ('admins', 'agents')", name="ck_users_grp"),
)

commands = Table(
    "commands",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("request_uuid", String(32), nullable=False, unique=True),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("host", String(255), nullable=False),
    Column("target_user", String(255), nullable=False),
    Column("working_dir", Text, nullable=True),
    Column("argv_json", Text, nullable=False),
    Column("reason", Text, nullable=False),
    Column("requested_by", String(255), ForeignKey("users.username"), nullable=False),
    Column("created_at", Integer, nullable=False),
    Column("pending_expires_at", Integer, nullable=False),
    Column("status", String(16), nullable=False),
    Column("decided_by", String(255), ForeignKey("users.username"), nullable=True),
    Column("decided_at", Integer, nullable=True),
    Column("decision_reason", Text, nullable=True),
    Column("approved_expires_at", Integer, nullable=True),
    Column("used_at", Integer, nullable=True),
    Column("exit_code", Integer, nullable=True),
    Column("duration_ms", Integer, nullable=True),
    CheckConstraint(f"status IN {VALID_STATUSES!r}", name="ck_commands_status"),
)

command_files = Table(
    "command_files",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("command_id", Integer, ForeignKey("commands.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("filename", String(255), nullable=False),
    Column("content", Text, nullable=False),
    UniqueConstraint("command_id", "filename", name="uq_command_files_name"),
)

_COMMAND_COLUMNS = (
    commands.c.id,
    commands.c.request_uuid,
    commands.c.host,
    commands.c.target_user,
    commands.c.working_dir,
    commands.c.argv_json,
    commands.c.reason,
    commands.c.requested_by,
    commands.c.created_at,
    commands.c.pending_expires_at,
    commands.c.status,
    commands.c.decided_by,
    commands.c.decided_at,
    commands.c.decision_reason,
    commands.c.approved_expires_at,
    commands.c.used_at,
    commands.c.exit_code,
    commands.c.duration_ms,
)
HISTORY_STATUSES = tuple(s for s in VALID_STATUSES if s != "pending")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    SESSION_COOKIE_NAME="mpa_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "").lower() in ("1", "true", "yes"),
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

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


@app.template_filter("format_argv")
def _format_argv(argv: Sequence[str]) -> Markup:
    escaped = str(escape(shlex.join(argv)))
    return Markup(escaped.replace("$TMPDIR", '<span class="tmpdir-mark">$TMPDIR</span>'))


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


def upsert_user(
    username: str,
    grp: str,
    *,
    password_hash: str | None = None,
    api_token_hash: str | None = None,
    database_url: str | None = None,
) -> None:
    """Create or update a user credential in the users table."""
    if not username:
        raise ValueError("invalid username")
    if grp not in ("admins", "agents"):
        raise ValueError("group must be 'admins' or 'agents'")
    if (password_hash is None) == (api_token_hash is None):
        raise ValueError("provide exactly one of password_hash or api_token_hash")
    engine = _get_engine(database_url)
    with engine.begin() as conn:
        existing = conn.execute(select(users.c.username).where(users.c.username == username)).first()
        values = {"password_hash": password_hash, "api_token_hash": api_token_hash, "grp": grp}
        if existing is None:
            conn.execute(insert(users).values(username=username, **values))
        else:
            conn.execute(update(users).where(users.c.username == username).values(**values))


def _lookup_user(username: str) -> tuple[User, str | None] | None:
    with _get_engine().connect() as conn:
        row = conn.execute(
            select(users.c.username, users.c.password_hash, users.c.grp).where(users.c.username == username)
        ).first()
    if row is None:
        return None
    return User(username=row.username, grp=row.grp), row.password_hash


def _lookup_user_by_token(token: str) -> User | None:
    with _get_engine().connect() as conn:
        row = conn.execute(
            select(users.c.username, users.c.grp).where(users.c.api_token_hash == _token_hash(token))
        ).first()
    if row is None:
        return None
    return User(username=row.username, grp=row.grp)


def authenticate_user(username: str, password: str) -> User | None:
    """Verify username and password against stored hash."""
    found = _lookup_user(username)
    if found is None or not found[1] or not check_password_hash(found[1], password):
        return None
    return found[0]


def _audit(actor: str, action: str, command_id: str | None, **detail: Any) -> None:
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


def _resolve_auth_user() -> User | None:
    auth_header = request.headers.get("Authorization")
    if auth_header is not None:
        ip = request.remote_addr or "unknown"
        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            _audit("anonymous", "auth_failed", None, ip=ip, reason="invalid_auth_header")
            return None
        user = _lookup_user_by_token(parts[1].strip())
        if user is None:
            _audit("anonymous", "auth_failed", None, ip=ip, reason="invalid_bearer_token")
        return user

    sess_username = session.get("user")
    if isinstance(sess_username, str) and sess_username:
        found = _lookup_user(sess_username)
        if found is not None:
            return found[0]
        session.clear()
    return None


def _require_auth(role: str | None = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _resolve_auth_user()
            if user is None:
                if request.method == "GET" and "Authorization" not in request.headers and _prefers_html():
                    return redirect(f"/login?next={urllib.parse.quote(_safe_redirect_target(request.path))}", code=302)
                msg = "invalid credentials" if "Authorization" in request.headers else "authentication required"
                return jsonify(error=msg), 401
            if role is not None and user.grp != role:
                return jsonify(error="admin privileges required"), 403
            g.user = user
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _expire_stale(conn: Any, now: int) -> None:
    """Persist overdue pending and approved expirations without a background loop."""
    conn.execute(
        update(commands)
        .where(commands.c.status == "pending", commands.c.pending_expires_at <= now)
        .values(status="expired")
    )
    conn.execute(
        update(commands)
        .where(commands.c.status == "approved", commands.c.approved_expires_at <= now)
        .values(status="expired")
    )


def _serialize(
    row: RowMapping,
    *,
    file_count: int | None = None,
    files: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": row["request_uuid"],
        "host": row["host"],
        "user": row["target_user"],
        "working_dir": row["working_dir"],
        "argv": json.loads(row["argv_json"]),
        "reason": row["reason"],
        "requested_by": row["requested_by"],
        "created_at": row["created_at"],
        "pending_expires_at": row["pending_expires_at"],
        "status": row["status"],
        "decided_by": row["decided_by"],
        "decided_at": row["decided_at"],
        "decision_reason": row["decision_reason"],
        "approved_expires_at": row["approved_expires_at"],
        "used_at": row["used_at"],
        "exit_code": row["exit_code"],
        "duration_ms": row["duration_ms"],
    }
    if files is not None:
        item["files"] = files
        item["file_count"] = len(files)
    elif file_count is not None:
        item["file_count"] = file_count
    return item


def _prefers_html() -> bool:
    return request.accept_mimetypes["text/html"] > request.accept_mimetypes["application/json"]


def _valid_ident(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or "\x00" in val or any(c.isspace() for c in val):
        return None
    return val


def _parse_working_dir(raw: Any) -> tuple[str | None, str | None]:
    if raw is None:
        return None, None
    if not isinstance(raw, str):
        return None, "working_dir must be a string"
    wd = raw.strip()
    if not wd:
        return None, None
    if "\x00" in wd or not wd.startswith("/") or ".." in PurePosixPath(wd).parts:
        return None, "working_dir must be an absolute path without '..'"
    return wd, None


def _parse_files(raw: Any) -> tuple[list[tuple[str, str]] | None, str | None]:
    if raw is None:
        return [], None
    if not isinstance(raw, list):
        return None, "files must be a list"

    parsed: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            return None, "each file must be an object with 'name' and 'content'"
        raw_name = item.get("name")
        content = item.get("content")
        if not isinstance(raw_name, str) or not isinstance(content, str):
            return None, "file 'name' and 'content' must be strings"

        name = raw_name.strip()
        if (
            not name
            or "\x00" in name
            or any(ord(c) < 32 for c in name)
            or "\\" in name
            or name.startswith("/")
            or name.endswith("/")
        ):
            return None, f"invalid file name: {raw_name!r}"
        parts = PurePosixPath(name).parts
        if not parts or any(p in ("", ".", "..") for p in parts):
            return None, f"invalid file path segments: {raw_name!r}"
        norm = "/".join(parts)
        if len(norm.encode("utf-8")) > 255 or norm in seen:
            return None, f"invalid or duplicate file name: {raw_name!r}"

        if "\x00" in content:
            return None, f"binary content is not allowed in {norm!r}"
        try:
            content.encode("utf-8")
        except UnicodeEncodeError:
            return None, f"non-UTF-8 content is not allowed in {norm!r}"

        seen.add(norm)
        parsed.append((norm, content))

    return parsed, None


def _parse_json_object() -> tuple[dict[str, Any] | None, tuple[Response, int] | None]:
    try:
        payload = request.get_json(force=True)
    except BadRequest:
        return None, (jsonify(error="invalid JSON body"), 400)
    if not isinstance(payload, dict):
        return None, (jsonify(error="JSON body must be an object"), 400)
    return payload, None


def _parse_reason_from_request() -> tuple[str | None, tuple[Response, int] | None]:
    if request.mimetype == "application/x-www-form-urlencoded":
        raw_reason: Any = request.form.get("reason", "")
    elif request.mimetype == "application/json":
        payload, err = _parse_json_object()
        if err is not None:
            return None, err
        assert payload is not None
        raw_reason = payload.get("reason", "")
    else:
        raw_reason = ""
    if not isinstance(raw_reason, str):
        return None, (jsonify(error="reason must be a string"), 400)
    return raw_reason.strip(), None


def _load_file_meta(conn: Any, command_ids: Sequence[int]) -> dict[int, tuple[int, bool]]:
    if not command_ids:
        return {}
    rows = conn.execute(
        select(command_files.c.command_id, command_files.c.filename)
        .where(command_files.c.command_id.in_(command_ids))
    ).all()
    counts: dict[int, int] = {}
    has_diff: dict[int, bool] = {}
    for cmd_id, filename in rows:
        counts[cmd_id] = counts.get(cmd_id, 0) + 1
        if filename.endswith(".diff"):
            has_diff[cmd_id] = True
    return {cmd_id: (cnt, has_diff.get(cmd_id, False)) for cmd_id, cnt in counts.items()}


def _load_files(conn: Any, command_id: int) -> list[dict[str, str]]:
    rows = conn.execute(
        select(command_files.c.filename, command_files.c.content)
        .where(command_files.c.command_id == command_id)
        .order_by(command_files.c.id.asc())
    ).all()
    return [{"name": row.filename, "content": row.content} for row in rows]


def _tab_counts(conn: Any) -> tuple[int, int]:
    row = conn.execute(
        select(
            func.count().label("total"),
            func.coalesce(func.sum(case((commands.c.status == "pending", 1), else_=0)), 0).label("pending"),
        )
    ).one()
    pending = int(row.pending or 0)
    total = int(row.total or 0)
    return pending, total - pending


def _serialize_ui_rows(conn: Any, rows: Sequence[RowMapping]) -> list[dict[str, Any]]:
    meta = _load_file_meta(conn, [r["id"] for r in rows])
    items: list[dict[str, Any]] = []
    for row in rows:
        cnt, has_diff = meta.get(row["id"], (0, False))
        items.append({**_serialize(row, file_count=cnt), "has_diff": has_diff})
    return items


def _parse_diff_lines(content: str) -> list[tuple[str, int | str, int | str, str]]:
    """Parse unified diff text into (kind, old_ln, new_ln, text) tuples."""
    rows: list[tuple[str, int | str, int | str, str]] = []
    old_ln = new_ln = old_rem = new_rem = 0

    for line in content.splitlines():
        if hunk := _HUNK_RE.match(line):
            old_ln, new_ln = int(hunk[1]), int(hunk[3])
            old_rem, new_rem = int(hunk[2] or 1), int(hunk[4] or 1)
            rows.append(("hunk", "", "", line))
        elif old_rem > 0 or new_rem > 0:
            if line.startswith("-"):
                rows.append(("del", old_ln, "", line))
                old_ln, old_rem = old_ln + 1, old_rem - 1
            elif line.startswith("+"):
                rows.append(("add", "", new_ln, line))
                new_ln, new_rem = new_ln + 1, new_rem - 1
            elif line.startswith("\\"):
                rows.append(("meta", "", "", line))
            else:
                rows.append(("ctx", old_ln, new_ln, line))
                old_ln, new_ln = old_ln + 1, new_ln + 1
                old_rem, new_rem = old_rem - 1, new_rem - 1
        elif line.startswith("-") and not line.startswith("--- "):
            rows.append(("del", "", "", line))
        elif line.startswith("+") and not line.startswith("+++ "):
            rows.append(("add", "", "", line))
        else:
            rows.append(("meta", "", "", line))

    return rows


def _safe_redirect_target(raw_next: str | None) -> str:
    if raw_next in ("/", "/history") or (raw_next is not None and re.fullmatch(r"/requests/[0-9a-f]{32}", raw_next)):
        return raw_next
    return "/"


def _list_serialized_commands() -> list[dict[str, Any]]:
    now = int(time.time())
    stmt = (
        select(*_COMMAND_COLUMNS)
        .order_by(case((commands.c.status == "pending", 0), else_=1), commands.c.id.desc())
        .limit(100)
    )
    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        rows = conn.execute(stmt).mappings().all()
        meta = _load_file_meta(conn, [r["id"] for r in rows])
    return [_serialize(r, file_count=meta.get(r["id"], (0, False))[0]) for r in rows]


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


@app.errorhandler(RequestEntityTooLarge)
def _handle_too_large(_exc: RequestEntityTooLarge) -> tuple[Response, int]:
    return jsonify(error="request payload too large"), 413


@app.route("/login", methods=("GET", "POST"))
def login() -> Response | tuple[str, int] | str:
    next_url = _safe_redirect_target(request.values.get("next"))
    if request.method == "GET":
        sess_user = _resolve_auth_user()
        if sess_user is not None and sess_user.grp == "admins" and "user" in session:
            return redirect(next_url, code=303)
        return render_template("login.html", next_url=next_url, error=None)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    user = authenticate_user(username, password) if username else None
    if user is None:
        _audit(username or "anonymous", "auth_failed", None, ip=request.remote_addr or "unknown", reason="bad_login")
        return render_template("login.html", next_url=next_url, error="Invalid username or password"), 401
    if user.grp != "admins":
        return render_template("login.html", next_url=next_url, error="Admin privileges required"), 403
    session.clear()
    session["user"] = user.username
    return redirect(next_url, code=303)


@app.post("/logout")
def logout() -> Response:
    session.clear()
    return redirect("/login", code=303)


@app.get("/")
@_require_auth(role="admins")
def dashboard() -> str:
    now = int(time.time())
    stmt = select(*_COMMAND_COLUMNS).where(commands.c.status == "pending").order_by(commands.c.id.desc()).limit(100)
    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        pending_count, history_count = _tab_counts(conn)
        items = _serialize_ui_rows(conn, conn.execute(stmt).mappings().all())
    return render_template(
        "pending.html",
        user=g.user,
        active_tab="pending",
        pending_count=pending_count,
        history_count=history_count,
        commands=items,
    )


@app.get("/history")
@_require_auth(role="admins")
def history() -> str:
    raw_status = request.args.get("status", "").strip()
    filters = {
        "status": raw_status if raw_status in HISTORY_STATUSES else "",
        "host": request.args.get("host", "").strip(),
        "user": request.args.get("user", "").strip(),
        "requester": request.args.get("requester", "").strip(),
        "q": request.args.get("q", "").strip(),
    }

    now = int(time.time())
    stmt = select(*_COMMAND_COLUMNS).where(commands.c.status != "pending")
    if filters["status"]:
        stmt = stmt.where(commands.c.status == filters["status"])
    if filters["host"]:
        stmt = stmt.where(commands.c.host == filters["host"])
    if filters["user"]:
        stmt = stmt.where(commands.c.target_user == filters["user"])
    if filters["requester"]:
        stmt = stmt.where(commands.c.requested_by == filters["requester"])
    if filters["q"]:
        stmt = stmt.where(commands.c.argv_json.contains(filters["q"], autoescape=True))
    stmt = stmt.order_by(commands.c.id.desc()).limit(100)

    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        pending_count, history_count = _tab_counts(conn)
        opt_rows = conn.execute(
            select(commands.c.host, commands.c.target_user, commands.c.requested_by)
            .where(commands.c.status != "pending")
            .distinct()
        ).all()
        items = _serialize_ui_rows(conn, conn.execute(stmt).mappings().all())

    options = {
        "hosts": sorted({r.host for r in opt_rows}),
        "users": sorted({r.target_user for r in opt_rows}),
        "requesters": sorted({r.requested_by for r in opt_rows}),
    }
    return render_template(
        "history.html",
        user=g.user,
        active_tab="history",
        pending_count=pending_count,
        history_count=history_count,
        history_statuses=HISTORY_STATUSES,
        filters=filters,
        options=options,
        commands=items,
    )


@app.get("/requests/<req_uuid>")
@_require_auth(role="admins")
def request_detail(req_uuid: str) -> tuple[Response, int] | str:
    now = int(time.time())
    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        row = conn.execute(select(*_COMMAND_COLUMNS).where(commands.c.request_uuid == req_uuid)).mappings().first()
        if row is None:
            return jsonify(error="request not found"), 404
        pending_count, history_count = _tab_counts(conn)
        raw_files = _load_files(conn, row["id"])

    files = [
        {
            "name": f["name"],
            "content": f["content"],
            "is_diff": f["name"].endswith(".diff"),
            "line_count": len(f["content"].splitlines()) if f["content"] else 0,
            "diff_rows": _parse_diff_lines(f["content"]) if f["name"].endswith(".diff") else [],
        }
        for f in raw_files
    ]
    cmd = _serialize(row, files=raw_files)
    return render_template(
        "detail.html",
        user=g.user,
        active_tab="pending" if cmd["status"] == "pending" else "history",
        pending_count=pending_count,
        history_count=history_count,
        back_url="/history" if request.args.get("from") == "history" else "/",
        cmd=cmd,
        files=files,
    )


@app.get("/v1/requests")
@_require_auth(role="admins")
def list_requests() -> Response:
    return jsonify(_list_serialized_commands())


def _get_detail_by(where_clause: Any) -> tuple[Response, int] | Response:
    now = int(time.time())
    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        row = conn.execute(select(*_COMMAND_COLUMNS).where(where_clause)).mappings().first()
        if row is None:
            return jsonify(error="request not found"), 404
        files = _load_files(conn, row["id"])
    return jsonify(_serialize(row, files=files))


@app.get("/v1/requests/<req_uuid>")
@_require_auth(role="admins")
def get_request(req_uuid: str) -> tuple[Response, int] | Response:
    return _get_detail_by(commands.c.request_uuid == req_uuid)


@app.get("/v1/tokens/<token>")
@_require_auth()
def get_token_status(token: str) -> tuple[Response, int] | Response:
    if not TOKEN_RE.fullmatch(token):
        return jsonify(error="invalid token format"), 400
    return _get_detail_by(commands.c.token_hash == _token_hash(token))


@app.post("/v1/requests")
@_require_auth()
def create_request() -> tuple[Response, int] | Response:
    if request.mimetype == "application/x-www-form-urlencoded":
        raw_host = request.form.get("host", "")
        raw_user = request.form.get("user", "")
        raw_working_dir: Any = request.form.get("working_dir")
        raw_argv_str = request.form.get("argv", "")
        raw_reason: Any = request.form.get("reason", "")
        raw_files: Any = None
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
        raw_user = payload.get("user")
        raw_working_dir = payload.get("working_dir")
        raw_argv = payload.get("argv")
        raw_reason = payload.get("reason")
        raw_files = payload.get("files")
    else:
        return jsonify(error="unsupported content type"), 415

    host = _valid_ident(raw_host)
    if host is None:
        return jsonify(error="host must be a non-empty hostname without whitespace"), 400
    target_user = _valid_ident(raw_user)
    if target_user is None:
        return jsonify(error="user must be a non-empty username without whitespace"), 400
    working_dir, wd_err = _parse_working_dir(raw_working_dir)
    if wd_err is not None:
        return jsonify(error=wd_err), 400
    if (
        not isinstance(raw_argv, list)
        or not raw_argv
        or not all(isinstance(arg, str) for arg in raw_argv)
        or not raw_argv[0].strip()
    ):
        return jsonify(error="argv must be a non-empty list of strings with non-empty argv[0]"), 400
    if not isinstance(raw_reason, str) or not raw_reason.strip():
        return jsonify(error="reason must be a non-empty string"), 400
    reason = raw_reason.strip()
    parsed_files, file_err = _parse_files(raw_files)
    if file_err is not None:
        return jsonify(error=file_err), 400
    assert parsed_files is not None

    user: User = g.user
    now = int(time.time())
    token = secrets.token_urlsafe(32)
    req_uuid = uuid.uuid4().hex
    with _get_engine().begin() as conn:
        res = conn.execute(
            insert(commands).values(
                request_uuid=req_uuid,
                token_hash=_token_hash(token),
                host=host,
                target_user=target_user,
                working_dir=working_dir,
                argv_json=json.dumps(raw_argv),
                reason=reason,
                requested_by=user.username,
                created_at=now,
                pending_expires_at=now + PENDING_TTL_SECONDS,
                status="pending",
            )
        )
        cmd_id = res.inserted_primary_key[0]
        if parsed_files:
            conn.execute(
                insert(command_files),
                [{"command_id": cmd_id, "filename": name, "content": content} for name, content in parsed_files],
            )
        row = conn.execute(select(*_COMMAND_COLUMNS).where(commands.c.id == cmd_id)).mappings().one()
        files = _load_files(conn, cmd_id)

    _audit(
        user.username,
        "request",
        req_uuid,
        host=host,
        user=target_user,
        working_dir=working_dir,
        argv=raw_argv,
        reason=reason,
        file_count=len(parsed_files),
    )

    if _prefers_html():
        target = _safe_redirect_target(request.form.get("next")) if request.mimetype == "application/x-www-form-urlencoded" else "/"
        return redirect(target, code=303)
    return jsonify({**_serialize(row, files=files), "token": token}), 201


@app.post("/v1/tokens/<token>/withdraw")
@_require_auth()
def withdraw_token(token: str) -> tuple[Response, int] | Response:
    if not TOKEN_RE.fullmatch(token):
        return jsonify(error="invalid token format"), 400

    user: User = g.user
    now = int(time.time())
    th = _token_hash(token)

    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        existing = (
            conn.execute(
                select(commands.c.id, commands.c.request_uuid, commands.c.status, commands.c.requested_by, commands.c.host)
                .where(commands.c.token_hash == th)
                .with_for_update()
            )
            .mappings()
            .first()
        )
        if existing is None:
            return jsonify(error="request not found"), 404
        if existing["requested_by"] != user.username and user.grp != "admins":
            return jsonify(error="only requester or admin can withdraw pending request"), 403
        if existing["status"] != "pending":
            return jsonify(error=f"request is already {existing['status']}"), 409

        conn.execute(
            update(commands)
            .where(commands.c.id == existing["id"], commands.c.status == "pending")
            .values(status="withdrawn", decided_by=user.username, decided_at=now)
        )
        row = conn.execute(select(*_COMMAND_COLUMNS).where(commands.c.id == existing["id"])).mappings().one()
        files = _load_files(conn, existing["id"])

    _audit(user.username, "withdraw", existing["request_uuid"], host=existing["host"])
    return jsonify(_serialize(row, files=files))


@app.post("/v1/requests/<req_uuid>/approve", defaults={"action": "approve"})
@app.post("/v1/requests/<req_uuid>/deny", defaults={"action": "deny"})
@app.post("/v1/requests/<req_uuid>/cancel", defaults={"action": "cancel"})
@_require_auth(role="admins")
def decide_request(req_uuid: str, action: str) -> tuple[Response, int] | Response:
    user: User = g.user
    now = int(time.time())

    decision_reason: str | None = None
    if action in ("deny", "cancel"):
        parsed_reason, err = _parse_reason_from_request()
        if err is not None:
            return err
        assert parsed_reason is not None
        if action == "deny" and not parsed_reason:
            return jsonify(error="deny reason must be non-empty"), 400
        decision_reason = parsed_reason or None

    expected_status = "approved" if action == "cancel" else "pending"
    new_status = {"approve": "approved", "deny": "denied", "cancel": "cancelled"}[action]
    values: dict[str, Any] = {
        "status": new_status,
        "decided_by": user.username,
        "decided_at": now,
        "decision_reason": decision_reason,
    }
    if action == "approve":
        values["approved_expires_at"] = now + APPROVED_TTL_SECONDS

    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        where_clauses = [commands.c.request_uuid == req_uuid, commands.c.status == expected_status]
        if action == "cancel":
            where_clauses.append(commands.c.used_at.is_(None))
        res = conn.execute(update(commands).where(*where_clauses).values(**values))
        if res.rowcount != 1:
            existing = conn.execute(select(commands.c.status).where(commands.c.request_uuid == req_uuid)).mappings().first()
            if existing is None:
                return jsonify(error="request not found"), 404
            return jsonify(error=f"request is already {existing['status']}"), 409
        row = conn.execute(select(*_COMMAND_COLUMNS).where(commands.c.request_uuid == req_uuid)).mappings().one()
        files = _load_files(conn, row["id"])

    detail: dict[str, Any] = {"host": row["host"]}
    if action == "approve":
        detail["approved_expires_at"] = row["approved_expires_at"]
    if decision_reason is not None:
        detail["reason"] = decision_reason
    _audit(user.username, action, row["request_uuid"], **detail)

    if _prefers_html():
        target = _safe_redirect_target(request.form.get("next")) if request.mimetype == "application/x-www-form-urlencoded" else "/"
        return redirect(target, code=303)
    return jsonify(_serialize(row, files=files))


def _parse_token_host() -> tuple[tuple[dict[str, Any], str, str] | None, tuple[Response, int] | None]:
    payload, err = _parse_json_object()
    if err is not None:
        return None, err
    assert payload is not None

    token = payload.get("token")
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        return None, (jsonify(error="invalid token format"), 400)

    host = _valid_ident(payload.get("host"))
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
    th = _token_hash(token)
    actor = f"host:{host}"
    deny_cmd_id: str | None = None
    deny_reason = "unknown_token"
    deny_extra: dict[str, Any] = {}
    consumed_payload: dict[str, Any] | None = None
    consumed_uuid: str | None = None

    with _get_engine().begin() as conn:
        _expire_stale(conn, now)
        row = (
            conn.execute(
                select(
                    commands.c.id,
                    commands.c.request_uuid,
                    commands.c.host,
                    commands.c.target_user,
                    commands.c.working_dir,
                    commands.c.argv_json,
                    commands.c.status,
                    commands.c.used_at,
                )
                .where(commands.c.token_hash == th)
                .with_for_update()
            )
            .mappings()
            .first()
        )
        if row is not None:
            deny_cmd_id = row["request_uuid"]
            if row["status"] != "approved":
                deny_reason = row["status"]
            elif row["used_at"] is not None:
                deny_reason = "consumed"
            elif row["host"] != host:
                deny_reason = "host_mismatch"
                deny_extra["target_host"] = row["host"]
            else:
                res = conn.execute(
                    update(commands)
                    .where(commands.c.id == row["id"], commands.c.status == "approved", commands.c.used_at.is_(None))
                    .values(status="consumed", used_at=now)
                )
                if res.rowcount == 1:
                    consumed_uuid = row["request_uuid"]
                    consumed_payload = {
                        "argv": json.loads(row["argv_json"]),
                        "user": row["target_user"],
                        "working_dir": row["working_dir"],
                        "files": _load_files(conn, row["id"]),
                    }
                else:
                    deny_reason = "consumed"

    if consumed_payload is not None and consumed_uuid is not None:
        _audit(
            actor,
            "consume",
            consumed_uuid,
            host=host,
            user=consumed_payload["user"],
            working_dir=consumed_payload["working_dir"],
            argv=consumed_payload["argv"],
        )
        return jsonify(consumed_payload)

    _audit(actor, "consume_denied", deny_cmd_id, host=host, reason=deny_reason, **deny_extra)
    return jsonify(error=f"token rejected: {deny_reason}"), 403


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

    th = _token_hash(token)
    completed: Any = None
    with _get_engine().begin() as conn:
        res = conn.execute(
            update(commands)
            .where(
                commands.c.token_hash == th,
                commands.c.host == host,
                commands.c.status == "consumed",
                commands.c.exit_code.is_(None),
            )
            .values(status="completed", exit_code=exit_code, duration_ms=duration_ms)
        )
        if res.rowcount == 1:
            completed = conn.execute(
                select(commands.c.id, commands.c.request_uuid).where(commands.c.token_hash == th)
            ).one()

    if completed is None:
        return jsonify(error="token invalid, unconsumed, already completed, or host mismatch"), 403

    _audit(f"host:{host}", "complete", completed.request_uuid, host=host, exit_code=exit_code, duration_ms=duration_ms)
    return jsonify(id=completed.request_uuid), 200


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Elevated exec approval broker")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("serve", help="Run the Flask development server")
    add_user_parser = subparsers.add_parser("add-user", help="Create or update an admin password or agent API token")
    add_user_parser.add_argument("username", help="Username")
    add_user_parser.add_argument("grp", choices=("admins", "agents"), help="User group (admins or agents)")
    args = parser.parse_args(argv)

    init_db()
    if args.command == "add-user":
        if args.grp == "admins":
            password = getpass.getpass("Password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
            if not password:
                print("error: password must not be empty", file=sys.stderr)
                return 1
            upsert_user(args.username, args.grp, password_hash=generate_password_hash(password))
            print(f"Upserted admin {args.username!r}")
            return 0
        provided = "" if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")
        api_token = provided or secrets.token_urlsafe(32)
        upsert_user(args.username, args.grp, api_token_hash=_token_hash(api_token))
        print(f"Upserted agent {args.username!r}")
        if not provided:
            print(f"Bearer token (save now, shown once): {api_token}")
        return 0

    app.run(host="0.0.0.0", port=8080, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
