---
name: agentic_mpa
description: >-
  Use when a host mutation, service restart, container rollout, or privileged
  CLI requires elevated privileges outside a read-only sandbox (e.g., EROFS,
  Permission denied, bwrap sudo blocks, or missing local CLI/socket) via an
  mpa approval broker (AGENT_MPA_URL, AGENT_MPA_USER, AGENT_MPA_PASS). Do not
  use for routine read-only queries or interactive password, SSH, or Git prompts.
---

# Elevated Command Approval (`mpa`)

## When to Use vs. Never Use

- **Use proactively for host mutations:** Submit an `mpa` request whenever a task requires host changes or privileged CLIs outside the sandbox—rather than asking the user to run non-interactive commands manually.
- **Use on read-only refusals:** Trigger when a sanctioned operation fails due to read-only isolation (`EROFS`, `Permission denied`, `401`/`403` on scoped tokens, missing host CLI/socket, or `bwrap` `sudo` blocks).
- **Prefer declarative paths first:** Use Git/PR workflows whenever the change belongs in versioned configuration.
- **Never use for:** Routine read-only queries, or operations requiring interactive SSH, password, or secret-unlock prompts.

## Approval & Execution Workflow

Requires `AGENT_MPA_URL`, `AGENT_MPA_USER`, and `AGENT_MPA_PASS` in the environment.

1. **Submit** with the narrowest auditable `argv` array (avoid inline shells like `bash -c` or `python3 -c` when a single-purpose binary works, and never `cat` entire privileged config files that may hold secrets):
   ```bash
   curl -sf -u "$AGENT_MPA_USER:$AGENT_MPA_PASS" \
     -H 'Content-Type: application/json' \
     -d '{"host":"<host>","argv":["<cmd>","<arg>"],"reason":"<concise reason>"}' \
     "${AGENT_MPA_URL%/}/v1/requests"
   ```
2. **Notify & Poll:** Print the request `id` and `${AGENT_MPA_URL%/}/`, then poll `GET "${AGENT_MPA_URL%/}/v1/requests/<id>"` with `schedule` every `2m–3m` (never shell `sleep`, never back off beyond `5m` against short token TTLs). Read `decision_reason` if `denied`, and re-submit immediately if an approved request returns `.token == null`.
3. **Execute** once `approved`:
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 <user>@<host> sudo /usr/local/sbin/exec-elevated-command <token>
   ```

## Host Execution Rules

- **Runs directly as `root`:** `exec-elevated-command` executes `argv` without a shell as `root`—do not wrap commands in `sudo` inside `argv`.
- **Payload-binding wrappers:** When invoking root-owned wrapper scripts that accept a payload file, pass `--file <path> --sha256 <hex>` so the approved `argv` binds the exact reviewed bytes.
