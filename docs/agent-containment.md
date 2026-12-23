# Agent Container Containment & Two-Tier Secrets

`agent_access` keeps **remote Linux hosts** read-only over SSH via Bubblewrap (`bwrap`). This guide covers the complementary boundary: running the **agent runtime container itself** with primarily read-only infrastructure access, isolated storage, and a strict separation between read-only and read-write secrets.

A sample Docker Compose configuration modeled on [antigravity-docker](https://github.com/nakermann1973/antigravity-docker) (forked from [thimslugga/antigravity-docker](https://github.com/thimslugga/antigravity-docker)) is provided in [examples/agent-sandbox/compose.yml](../examples/agent-sandbox/compose.yml) and [examples/agent-sandbox/.env.example](../examples/agent-sandbox/.env.example). The same boundaries apply to any containerized coding or workflow agent.

---

## Containment Boundaries

| Layer | Boundary | How It Is Enforced |
| :--- | :--- | :--- |
| **Agent container filesystem** | Read/write inside the agent's own home and workspace volumes only | Dedicated named volumes (`/home/developer`, `/workspace`); no host `/`, `/etc`, operator `$HOME`, or host Git checkout bind mounts |
| **Host Docker daemon** | No direct container control | Never mount `/var/run/docker.sock` into the agent container; expose read-only inspection on target hosts via [examples/scripts/docker-ro](../examples/scripts/docker-ro) |
| **Agent web UI (if any)** | Loopback-only by default | Bind `127.0.0.1:4400:4400` and require `AUTH_PASSWORD`; place behind a TLS reverse proxy if exposing beyond localhost |
| **Host web terminal** | Disabled by default | Set `ENABLE_TERMINAL=false` (if enabled, route strictly to a `bwrap`-confined SSH user) |
| **Remote Linux hosts** | Read-only `/` (`EROFS`) with writable `~/workspace` | Provision target hosts with the [`agent_access` role](../ansible/roles/agent_access/README.md) (`ForceCommand` + `bwrap` + `PR_SET_NO_NEW_PRIVS`) |
| **Elevated mutations** | Explicit human approval per command | Submit requests to the `mpa` broker (`broker/`); approved single-use tokens run outside `bwrap` via `/usr/local/sbin/exec-elevated-command` |

---

## Two-Tier Secret Model

Treat the container environment as **readable by the agent**: any process inside the container can inspect variables passed via `env_file` or `environment` (`env`, `printenv`, `/proc/self/environ`). `env_file` keeps credentials out of Git and image layers, not out of the agent's runtime reach.

Split credentials into two explicit tiers:

1. **Tier 1 — Read-only / scoped tokens in the container `env_file` (intentional):**
   - Place only least-privilege tokens the agent is allowed to see and use directly: read-only API tokens (telemetry, inventory, monitoring, auditor roles), the agent's `mpa` submission token (`AGENT_MPA_TOKEN`, which cannot approve or deny requests), and the web UI login password (`AUTH_PASSWORD`, if required by the image).
   - Scoped SSH keys mounted in `/home/developer/.ssh` should authenticate exclusively to `bwrap`-confined `agent` accounts on managed hosts (or branch-restricted Git forge accounts with protected main branches).
   - Recreate the container (`docker compose up -d --force-recreate`) after rotating `env_file` entries—Docker Compose only reads `env_file` at container creation.
2. **Tier 2 — Read-write / admin secrets hidden outside the container:**
   - **Never** place write-capable, admin, or infrastructure-root credentials in the agent container's `env_file` or mounted volumes.
   - Store them in `root`-owned (`0700`/`0600`) files on the target hosts (for example `/etc/agent/<service>.token`), unreadable inside the `bwrap` SSH sandbox.
   - Expose privileged operations only through `root`-owned (`0755`) wrapper scripts under `/usr/local/sbin/agent/` (see [examples/scripts/api-cli](../examples/scripts/api-cli)) executed via `mpa`-approved requests or narrow `agent_access_elevated_commands` rules.

> **Optional — hiding Tier 1 tokens too:** If a deployment must keep even read-only API tokens unreadable from inside the container, inject them externally using a credential-injecting egress proxy on allowlisted destination hosts instead of passing them through `env_file`.

---

## Hardening Changes vs. Upstream `antigravity-docker`

When using [antigravity-docker](https://github.com/nakermann1973/antigravity-docker) as the agent runtime, [examples/agent-sandbox/compose.yml](../examples/agent-sandbox/compose.yml) applies these tightenings over its upstream defaults:

- **Loopback UI binding:** Publishes `127.0.0.1:4400:4400` instead of `4400:4400` on all interfaces.
- **No host web terminal:** Sets `ENABLE_TERMINAL=false` (upstream defaults to `true`).
- **Out-of-band `.env` injection:** Uses `env_file` rather than inlining `AUTH_PASSWORD` in Compose YAML.
- **Isolated named volumes:** Uses `agent_home` (`/home/developer`) and `agent_workspace` (`/workspace`) instead of mounting operator project trees or host `$HOME`.
- **Telemetry blocking enabled:** Keeps `BLOCK_TELEMETRY=true`.

> **Note on `read_only`, `cap_drop`, and `user:`:** `antigravity-docker` starts as `root` to drop privileges via `PUID`/`PGID` and updates `/etc/hosts` when `BLOCK_TELEMETRY=true`, so setting `read_only: true`, `cap_drop: [ALL]`, or `user: "1000:1000"` in Compose will prevent startup on that image. For custom minimal agent images that run unprivileged without modifying `/etc/hosts` at boot, add `read_only: true`, `tmpfs: ["/tmp:nosuid,nodev"]`, `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, and an explicit non-root `user:` directive.
