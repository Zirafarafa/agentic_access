---
name: agentic_mpa
description: >-
  Use when a host mutation, service restart, container rollout, or privileged
  CLI requires elevated privileges outside a read-only sandbox (e.g., EROFS,
  Permission denied, bwrap sudo blocks, or missing local CLI/socket) via an
  mpa approval broker (AGENT_MPA_URL, AGENT_MPA_TOKEN). Do not use for
  routine read-only queries or interactive password, SSH, or Git prompts.
---

# Elevated Command Approval (`mpa`)

## When to Use vs. Never Use

- **Use proactively for host mutations:** Submit an `mpa` request whenever a task requires host changes or privileged CLIs outside the sandbox—rather than asking the user to run non-interactive commands manually.
- **Use on read-only refusals:** Trigger when a sanctioned operation fails due to read-only isolation (`EROFS`, `Permission denied`, `401`/`403` on scoped tokens, missing host CLI/socket, or `bwrap` `sudo` blocks).
- **Prefer declarative paths first:** Use Git/PR workflows whenever the change belongs in versioned configuration.
- **Never use for:** Routine read-only queries, or operations requiring interactive SSH, password, or secret-unlock prompts.

## Approval & Execution Workflow

Requires `AGENT_MPA_URL` and `AGENT_MPA_TOKEN` in the environment.

1. **Submit & Save Token:** Submit with explicit `user` and the narrowest auditable `argv` (avoid inline shells like `bash -c` or `python3 -c` when a single-purpose binary works, and never attach secrets). Save the single-use `token` returned once in the `201` response (`GET` queries never re-expose it):
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$AGENT_MPA_TOKEN" | \
     curl -sf -K - -H 'Content-Type: application/json' \
       -d '{"host":"<host>","user":"<target_user>","argv":["<cmd>","<arg>"],"reason":"<concise reason>"}' \
       "${AGENT_MPA_URL%/}/v1/requests"
   ```
   Optional fields: `"working_dir": "/abs/path"` (must exist on the target host) and `"files": [{"name": "patch.diff", "content": "..."}]` (UTF-8 text only, no `\x00` bytes; `.diff` attachments render visually for review). When updating larger existing files or configs, consider attaching a `.diff` file (to apply with `patch` or accompany a full `--file` payload) so reviewers can inspect the exact changes.
2. **Notify, Poll, or Withdraw:** Share a direct link to the request detail page (`${AGENT_MPA_URL%/}/requests/<id>`) along with the request `id`, then poll status via `schedule` every `2m–3m` (never shell `sleep`; UI/listing endpoints are `admins`-only):
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$AGENT_MPA_TOKEN" | \
     curl -sf -K - "${AGENT_MPA_URL%/}/v1/tokens/<token>"
   ```
   Pending requests expire `2h` after minting; approved tokens expire `30m` after approval. Read `decision_reason` if `denied` or `cancelled`, or withdraw a superfluous pending request:
   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$AGENT_MPA_TOKEN" | \
     curl -sf -K - -X POST "${AGENT_MPA_URL%/}/v1/tokens/<token>/withdraw"
   ```
3. **Execute** once `approved`:
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 <agent_user>@<host> sudo /usr/local/sbin/exec-elevated-command <token>
   ```

## Host Execution Rules

- **Runs as requested `user` without a shell:** `exec-elevated-command` executes `argv` directly as the submitted local `user` (`root` only when `"user": "root"` is submitted)—do not wrap commands in `sudo` inside `argv`.
- **File staging & `$TMPDIR`:** Attached text files are written into a fresh `0o700` `$TMPDIR` owned by `user`, literal `$TMPDIR` is expanded across `argv` (and exported in `env`), and `$TMPDIR` is deleted automatically as soon as execution completes or fails.
- **Working directory:** When `working_dir` is set, execution runs there (failing cleanly before start if the directory is missing or inaccessible to `user`); otherwise execution runs inside `$TMPDIR`.
