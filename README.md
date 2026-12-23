# agentic_access

Read-only SSH host confinement for AI agents via Bubblewrap (`bwrap`), paired with an optional single-use elevated command approval broker (`mpa`), onboarding scripts, and agent skills.

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `broker/` | Flask + Gunicorn approval broker (`app.py`, `Dockerfile`, `tests/`) |
| `compose.yml`, `.env.example` | Standalone Docker Compose stack using SQLite WAL at `/data/approvals.db` |
| `ansible/` | `zirafarafa.agentic` Ansible Collection containing the `agent_access` role |
| `docs/` | Architecture guides (`agent-containment.md`) |
| `scripts/` | Standalone single-host provisioning scripts (`grant-agent-access.sh`, `grant-agent-root-access.sh`) |
| `examples/agent-sandbox/` | Sample agent runtime Compose stack and Tier-1 `.env.example` |
| `examples/scripts/` | Sample root-owned `/usr/local/sbin/agent/*` wrapper scripts |
| `skills/` | Agent skills (`agentic_ssh`, `agentic_mpa`) |

---

## 1. Host SSH Sandboxing (`ansible/` and `scripts/`)

The `agent_access` role creates a restricted `agent` user whose SSH sessions are forced into a read-only Bubblewrap sandbox with `PR_SET_NO_NEW_PRIVS`, ephemeral `~/.ssh` isolation, and optional allowlisted `sudo` command dispatch outside the sandbox.

### As an Ansible Collection

Add the collection subdirectory (`#/ansible`) to `requirements.yml` / `galaxy-requirements.yml`:

```yaml
collections:
  - name: https://github.com/Zirafarafa/agentic_access.git#/ansible
    type: git
    version: main
```

Install dependencies and reference `zirafarafa.agentic.agent_access` in your playbook:

```bash
ansible-galaxy collection install -r requirements.yml
```

```yaml
- hosts: all
  become: true
  roles:
    - role: zirafarafa.agentic.agent_access
      vars:
        agent_access_ssh_key: "{{ lookup('file', '~/.ssh/agent.pub') }}"
```

See [ansible/roles/agent_access/README.md](ansible/roles/agent_access/README.md) for the full variable reference and Bubblewrap architecture.

### Standalone Onboarding Scripts

After installing the `ansible.posix` collection (`ansible-galaxy collection install ansible.posix`), apply `agent_access` to a single host without an inventory:

```bash
./scripts/grant-agent-access.sh 192.0.2.10 --ssh-key ~/.ssh/agent.pub -u admin -K
```

For trusted lab/test hosts that need unrestricted `agent` `NOPASSWD: ALL` access instead of `bwrap` confinement:

```bash
./scripts/grant-agent-root-access.sh --ssh-key ~/.ssh/agent.pub admin@192.0.2.10
```

### Sample Wrapper Scripts (`examples/scripts/`)

To expose read-only inspection or token-authenticated CLIs without giving the sandboxed `agent` user direct access to Docker sockets or credentials, install root-owned (`0755`) wrappers under `/usr/local/sbin/agent/` and allow them via `agent_access_elevated_commands`:

```yaml
agent_access_elevated_commands:
  - cmd: /usr/local/sbin/agent/docker-ro
    args: "[A-Za-z0-9_.:/@= -]+"
```

---

## 2. Elevated Command Broker (`broker/` and `compose.yml`)

Agents request elevated host execution (`(host, user, argv, reason)` with optional `working_dir` and text/`.diff` `files`) from `mpa`, receiving a host-bound single-use token upfront; an administrator approves or denies each request in the web UI or API, and `/usr/local/sbin/exec-elevated-command` runs the approved command as the requested user with any staged `$TMPDIR` files.

### Quick Start (Docker Compose)

1. Start the broker (defaults to SQLite WAL on `/data/approvals.db`):
   ```bash
   docker compose up -d --build
   ```
   Copy `.env.example` to `.env` if you want to set `SECRET_KEY` (for persistent browser `/login` sessions) or override `DATABASE_URL`, `PENDING_TTL_SECONDS`, `APPROVED_TTL_SECONDS`, or `LOKI_URL`.
2. Create an `admins` password (signs into `/login` to review/approve/deny/cancel requests) and an `agents` Bearer token (submits requests and polls `/v1/tokens/<token>`):
   ```bash
   docker compose exec mpa python3 /app/app.py add-user admin admins
   docker compose exec mpa python3 /app/app.py add-user agent agents
   ```
3. Enable the host helper on managed machines:
   ```yaml
   agent_access_mpa_enabled: true
   agent_access_mpa_url: https://mpa.example.invalid
   ```

> **Securing the endpoint:** `compose.yml` binds port `8080` over plain HTTP for local setup convenience, and target-host endpoints (`/v1/consume`, `/v1/complete`) authenticate solely via the single-use execution token and self-reported hostname. You are responsible for securing deployment: restrict `:8080` with host/network firewall rules, place the broker behind a TLS reverse proxy, set `SECRET_KEY` and `SESSION_COOKIE_SECURE=true`, and note that schema changes are not auto-migrated on existing databases (`init_db()` creates missing tables only).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:////data/approvals.db` | SQLAlchemy URL (`sqlite:////...` or `mysql+pymysql://...`) |
| `PENDING_TTL_SECONDS` | `7200` | Lifetime of an unapproved pending request from minting in seconds |
| `APPROVED_TTL_SECONDS` | `1800` | Lifetime of an approved single-use token from approval in seconds |
| `LOKI_URL` | `""` | Optional Grafana Loki push endpoint for structured audit logs |
| `SECRET_KEY` | Random on startup | Secret key signing browser `/login` session cookies (set persistently in production) |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` behind HTTPS reverse proxies to mark session cookies `Secure` |

Run the broker unit tests:

```bash
python3 -m unittest discover -s broker/tests -v
```

---

## 3. Agent Container Containment (`docs/` and `examples/agent-sandbox/`)

See [docs/agent-containment.md](docs/agent-containment.md) for how to contain the agent runtime container itself—isolating storage and sockets, exposing only read-only/scoped tokens in the container `env_file`, and keeping read-write/admin secrets hidden on target hosts behind `mpa` and root-owned wrapper scripts. A sample Compose service modeled on [antigravity-docker](https://github.com/nakermann1973/antigravity-docker) is in [examples/agent-sandbox/compose.yml](examples/agent-sandbox/compose.yml).

---

## 4. Agent Skills (`skills/`)

Point your agent configuration's skills directory at `skills/` (`skills/agentic_ssh` and `skills/agentic_mpa`). When using `mpa`, export these environment variables in the agent runtime:

```bash
AGENT_MPA_URL=https://mpa.example.invalid
AGENT_MPA_TOKEN=...
```
