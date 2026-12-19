---
name: agentic_ssh
description: >-
  Use when running commands or inspecting files on remote Linux hosts over SSH,
  detecting whether a host is confined by a Bubblewrap (bwrap) read-only sandbox,
  or troubleshooting EROFS, dubious ownership, or blocked sudo errors. Do not
  use for local workspace commands or approved elevated actions (use agentic_mpa).
---

# Sandboxed SSH Execution

## Non-Interactive SSH

Always pass non-interactive flags so commands fail fast instead of hanging on prompts:

```bash
ssh -o BatchMode=yes -o ConnectTimeout=5 <user>@<host> "<remote_command>"
```

- **Day-1 host keys:** Provisioning with host-key checking disabled leaves `~/.ssh/known_hosts` unpopulated; record keys once with `ssh-keyscan -t ed25519 <ip> >> ~/.ssh/known_hosts` (or `-o StrictHostKeyChecking=accept-new`).

## How Hosts Are Sandboxed

Managed Linux targets confine the SSH user via OpenSSH `Match User` (`AllowTcpForwarding no`, `AllowAgentForwarding no`, `X11Forwarding no`, `PermitTunnel no`) and `ForceCommand /usr/local/bin/agent-wrapper`:

1. **Pre-sandbox dispatch:** `agent-wrapper` checks `$SSH_ORIGINAL_COMMAND` against `ALLOWED_SUDO_PATTERNS` (allowlisted host commands or single-use `sudo /usr/local/sbin/exec-elevated-command <token>`) and runs matching commands via `sudo -n` before sandboxing.
2. **Bubblewrap confinement (`bwrap`):** All other commands run inside an unprivileged Linux user/mount namespace (`bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs "$HOME" --bind <workspace> <workspace>`).
   - `/` is strictly read-only at the VFS layer (`EROFS` outside `<workspace>`).
   - Ephemeral `tmpfs` mounts over `/tmp` and `$HOME` hide `.ssh/authorized_keys` and reset between SSH invocations.
   - `bwrap` sets `PR_SET_NO_NEW_PRIVS`, neutralizing `sudo`, `su`, and SUID/SGID binaries.
   - Host UIDs other than the SSH user are unmapped and appear as `65534` (`nobody:nobody`).

## Detecting a Sandboxed Host

Run this check on a remote host to distinguish a `bwrap` sandbox from an unsandboxed host:

```bash
grep -E '^(Uid|NoNewPrivs):' /proc/self/status
awk '$5=="/" {print $5, $6}' /proc/self/mountinfo
ls -ld ~/.ssh ~/workspace /etc/passwd 2>&1
```

A host is `bwrap`-sandboxed when **all** of these hold:
- `NoNewPrivs:` is `1` (`sudo` fails with `The "no new privileges" flag is set`).
- `/` mount options begin with `ro,` (writes outside `~/workspace` fail with `Read-only file system`).
- `~/.ssh` is absent (`No such file or directory`) while `~/workspace` exists and is writable.
- Host-owned files like `/etc/passwd` display owner `nobody nobody` (`65534`).

## Operational Workarounds & Escalation

- **Scratch files:** Place persistent temporary files in `/var/tmp/` or `~/workspace/`, not `/tmp` or `~/` (ephemeral per-session `tmpfs`).
- **Git repos (`65534` ownership):** Inspect `.git/config` with `cat` rather than `git -C` (`dubious ownership`; forcing `safe.directory='*'` falsely flags unreadable files as modified).
- **Elevated mutations:** For host changes or privileged commands blocked by `EROFS` or `PR_SET_NO_NEW_PRIVS`, use `agentic_mpa` (or host-configured allowlisted `sudo` commands if present).
