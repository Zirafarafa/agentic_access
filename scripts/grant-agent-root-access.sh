#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: grant-agent-root-access.sh [--ssh-key <key_or_pubfile>] <[user@]host> [[user@]host ...]

Bootstraps an unrestricted agent account with passwordless sudo over SSH.
Reads AGENT_SSH_KEY from the environment if --ssh-key is omitted.
EOF
  exit 1
}

SSH_KEY_INPUT="${AGENT_SSH_KEY:-}"
HOSTS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      ;;
    --ssh-key)
      [[ $# -ge 2 ]] || { echo "Error: --ssh-key requires a value" >&2; exit 1; }
      SSH_KEY_INPUT="$2"
      shift 2
      ;;
    --ssh-key=*)
      SSH_KEY_INPUT="${1#--ssh-key=}"
      shift
      ;;
    *)
      HOSTS+=("$1")
      shift
      ;;
  esac
done

[[ ${#HOSTS[@]} -ge 1 ]] || usage
[[ -n "$SSH_KEY_INPUT" ]] || { echo "Error: pass --ssh-key <key_or_pubfile> or set AGENT_SSH_KEY" >&2; exit 1; }

if [[ -f "$SSH_KEY_INPUT" ]]; then
  PUBKEY="$(head -n 1 "$SSH_KEY_INPUT")"
else
  PUBKEY="$SSH_KEY_INPUT"
fi

if [[ -z "$PUBKEY" || "$PUBKEY" == *$'\n'* || "$PUBKEY" == *"'"* ]]; then
  echo "Error: invalid SSH public key" >&2
  exit 1
fi

REMOTE_SCRIPT=$(cat <<EOF
set -euo pipefail
id agent &>/dev/null || useradd -m -s /bin/bash agent
install -d -m 700 -o agent -g agent /home/agent/.ssh
grep -qxF '$PUBKEY' /home/agent/.ssh/authorized_keys 2>/dev/null || printf '%s\n' '$PUBKEY' >> /home/agent/.ssh/authorized_keys
chown agent:agent /home/agent/.ssh/authorized_keys
chmod 600 /home/agent/.ssh/authorized_keys
printf 'agent ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/agent
chmod 440 /etc/sudoers.d/agent
EOF
)

for host in "${HOSTS[@]}"; do
  echo "==> Granting full root-sudo agent access on $host"
  ssh -t "$host" "sudo bash -c $(printf '%q' "$REMOTE_SCRIPT")"
done
