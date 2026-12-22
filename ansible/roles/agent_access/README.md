# agent_access Role

Configures restricted, read-only SSH execution for an agent user via OpenSSH `ForceCommand` and Bubblewrap (`bwrap`), with optional allowlisted `sudo` dispatch and `mpa` brokered elevated execution.

## Architecture

1. **User & Workspace**:
   - Creates `{{ agent_access_user }}` (`/home/{{ agent_access_user }}` mode `0750`).
   - Creates persistent read-write directory `{{ agent_access_workspace }}` (`0755`).
2. **Authorized Key**:
   - Deploys `agent_access_ssh_key` to `~{{ agent_access_user }}/.ssh/authorized_keys`.
3. **OpenSSH Configuration Drop-In (`<include_dir>/50-agent.conf`)**:
   - Discovers active `Include <dir>/*.conf` (or `*`) directives in `/etc/ssh/sshd_config` (failing cleanly if none exist rather than editing `/etc/ssh/sshd_config`) and writes `50-agent.conf` there.
   - Disables port, agent, X11, and tunnel forwarding.
   - Enforces `ForceCommand /usr/local/bin/agent-wrapper`.
4. **Bubblewrap Sandbox (`/usr/local/bin/agent-wrapper`)**:
   - Mounts host root `/` strictly read-only (`--ro-bind / /`).
   - Mounts ephemeral `tmpfs` over `/home/{{ agent_access_user }}`, hiding `.ssh/authorized_keys` inside sessions.
   - Binds persistent `{{ agent_access_workspace }}` read-write.
   - Sets `PR_SET_NO_NEW_PRIVS` to neutralize `sudo`/`su` and SUID binaries.
5. **Sudo Escalation (`agent_access_elevated_commands`)**:
   - Matches incoming `SSH_ORIGINAL_COMMAND` against `ALLOWED_SUDO_PATTERNS` (`{ cmd, args? }` objects, exact match or bash ERE `args` regex) before entering `bwrap` and delegates matching entries via `/etc/sudoers.d/agent`.
6. **Brokered Elevated Execution (`agent_access_mpa_enabled`)**:
   - When enabled, appends `/usr/local/sbin/exec-elevated-command` (`args: "[A-Za-z0-9_-]{32,64}"`) to the elevated dispatcher and `/etc/sudoers.d/agent`.
   - `/usr/local/sbin/exec-elevated-command` redeems single-use tokens for the local short hostname via `<agent_access_mpa_url>/v1/consume`, stages any attached text files into a temporary `$TMPDIR` owned by the target local user, replaces `$TMPDIR` in `argv`, runs the command as that user in the specified `working_dir` (failing cleanly if missing) or in `$TMPDIR` with a minimal environment (`PATH`, `LANG`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`), always deletes `$TMPDIR` afterwards, and posts completion status to `<agent_access_mpa_url>/v1/complete`.
   - When disabled, removes `/usr/local/sbin/exec-elevated-command` and omits its sudoers rule.

## Variables

| Variable | Default | Description |
|---|---|---|
| `agent_access_user` | `agent` | Name of the restricted SSH user |
| `agent_access_workspace` | `/home/agent/workspace` | Persistent read-write workspace directory |
| `agent_access_ssh_key` | `""` | Public SSH key deployed to `authorized_keys` |
| `agent_access_elevated_commands` | `[]` | List of `{ cmd, args? }` objects allowed via `sudo` (`args` is an optional bash ERE pattern, wrapped in a group so a top-level `\|` alternation stays anchored; emits `<cmd> *` in sudoers) |
| `agent_access_mpa_enabled` | `false` | Enables `exec-elevated-command` installation, dispatcher rule, and sudoers entry |
| `agent_access_mpa_url` | `""` | Base HTTP(S) URL of the `mpa` broker (required when `agent_access_mpa_enabled` is `true`) |
| `agent_access_bubblewrap_package` | `bubblewrap` | OS package name for Bubblewrap |
| `agent_access_sshd_service` | `sshd` | OS service name for OpenSSH daemon |
