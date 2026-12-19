#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: grant-agent-access.sh <host_or_ip> [--ssh-key <key_or_pubfile>] [ansible-playbook args...]

Applies the agent_access role directly to a single host without an inventory file.
Reads AGENT_SSH_KEY from the environment if --ssh-key is omitted (or pass -e @vars.yml).
EOF
  exit 1
}

[[ $# -ge 1 ]] || usage
[[ "$1" != "-h" && "$1" != "--help" ]] || usage

HOST="$1"
shift

SSH_KEY_INPUT="${AGENT_SSH_KEY:-}"
PASS_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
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
      PASS_ARGS+=("$1")
      shift
      ;;
  esac
done

EXTRA_VARS=()
if [[ -n "$SSH_KEY_INPUT" ]]; then
  if [[ -f "$SSH_KEY_INPUT" ]]; then
    SSH_KEY="$(head -n 1 "$SSH_KEY_INPUT")"
  else
    SSH_KEY="$SSH_KEY_INPUT"
  fi
  [[ -n "$SSH_KEY" ]] || { echo "Error: SSH public key is empty" >&2; exit 1; }
  EXTRA_VARS+=(-e "agent_access_ssh_key=$SSH_KEY")
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLAYBOOK="$(mktemp --suffix=.yml)"
trap 'rm -f "$PLAYBOOK"' EXIT

cat > "$PLAYBOOK" <<'EOF'
- hosts: all
  become: true
  roles:
    - role: agent_access
EOF

ANSIBLE_ROLES_PATH="${REPO_ROOT}/ansible/roles" \
ansible-playbook "$PLAYBOOK" \
  -i "${HOST}," \
  ${EXTRA_VARS[@]+"${EXTRA_VARS[@]}"} \
  ${PASS_ARGS[@]+"${PASS_ARGS[@]}"}
