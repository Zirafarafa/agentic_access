from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest

from jinja2 import Environment

TEMPLATE_PATH = (
    Path(__file__).resolve().parents[1]
    / "roles"
    / "agent_access"
    / "templates"
    / "agent-wrapper.j2"
)
SUDOERS_TEMPLATE_PATH = TEMPLATE_PATH.parent / "sudoers-agent.j2"

# The allowlist args in this rule use a top-level regex alternation. Before the
# fix the template concatenated `^sudo <cmd> <args>$`, so the `|` split the whole
# expression and broke the anchors; grouping `<args>` keeps the alternation local.
RULES = [
    {"cmd": "/usr/bin/systemctl", "args": "status [a-z]+|show [a-z]+"},
    {"cmd": "/usr/bin/id"},
]

# (input command, should the dispatcher allow it?)
CASES = [
    ("sudo /usr/bin/systemctl status ssh", True),
    ("sudo /usr/bin/systemctl show ssh", True),
    ("sudo /usr/bin/id", True),
    # These leaked before the fix because the alternation dropped the anchors:
    ("show evil", False),
    ("sudo /usr/bin/systemctl status ssh extra", False),
    ("XXshow yy", False),
]

_ARRAY_RE = re.compile(r"ALLOWED_SUDO_PATTERNS=\(.*?\n\)", re.DOTALL)


def _render() -> str:
    env = Environment(keep_trailing_newline=True)
    # Mimic Ansible's regex_escape filter (re.escape) so the template renders
    # standalone, without pulling in Ansible.
    env.filters["regex_escape"] = lambda s, *a, **k: re.escape(str(s))
    template = env.from_string(TEMPLATE_PATH.read_text(encoding="utf-8"))
    return template.render(
        _agent_elevated_rules=RULES,
        agent_access_workspace="/home/agent/workspace",
    )


def _dispatcher_allows(patterns_block: str, command: str) -> bool:
    """Run the generated allowlist loop in bash exactly as agent-wrapper does."""
    script = (
        f"{patterns_block}\n"
        'set -f\n'
        'for _pat in "${ALLOWED_SUDO_PATTERNS[@]}"; do\n'
        '  if [[ "$1" =~ $_pat ]]; then echo MATCH; exit 0; fi\n'
        'done\n'
        'echo NOMATCH\n'
    )
    out = subprocess.run(
        ["bash", "-c", script, "_", command],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip() == "MATCH"


class AgentWrapperAllowlistTest(unittest.TestCase):
    def test_alternation_args_stay_anchored(self) -> None:
        rendered = _render()
        match = _ARRAY_RE.search(rendered)
        self.assertIsNotNone(match, "ALLOWED_SUDO_PATTERNS array not found in rendered wrapper")
        patterns_block = match.group(0)

        for command, expected in CASES:
            with self.subTest(command=command):
                self.assertEqual(
                    _dispatcher_allows(patterns_block, command),
                    expected,
                    f"dispatcher match for {command!r} should be {expected}",
                )


class SudoersTemplateTest(unittest.TestCase):
    @staticmethod
    def _render_sudoers(
        rules: list[dict[str, str]],
        legacy_wildcard: bool = False,
    ) -> list[str]:
        env = Environment(trim_blocks=True, keep_trailing_newline=True)
        env.filters["regex_replace"] = lambda s, pat, repl: re.sub(pat, repl, str(s))
        env.filters["bool"] = lambda v: (
            v if isinstance(v, bool) else str(v).lower() in ("true", "yes", "1", "on")
        )
        template = env.from_string(SUDOERS_TEMPLATE_PATH.read_text(encoding="utf-8"))
        rendered = template.render(
            _agent_elevated_rules=rules,
            agent_access_user="agent",
            agent_access_sudoers_legacy_wildcard=legacy_wildcard,
        )
        return rendered.splitlines()

    def test_strict_regex_default_mode(self) -> None:
        rules = [
            {"cmd": "/usr/bin/systemctl", "args": "status [a-z]+|show [a-z]+"},
            {"cmd": "/usr/local/bin/tool", "args": r"a#b c\#d"},
            {"cmd": "/usr/bin/id"},
        ]
        self.assertEqual(
            self._render_sudoers(rules),
            [
                "# Managed by Ansible - role: agent_access",
                "agent ALL=(root) NOPASSWD: /usr/bin/systemctl ^(status [a-z]+|show [a-z]+)$",
                r"agent ALL=(root) NOPASSWD: /usr/local/bin/tool ^(a\#b c\#d)$",
                "agent ALL=(root) NOPASSWD: /usr/bin/id",
            ],
        )

    def test_legacy_wildcard_opt_in(self) -> None:
        self.assertEqual(
            self._render_sudoers(RULES, legacy_wildcard=True),
            [
                "# Managed by Ansible - role: agent_access",
                "agent ALL=(root) NOPASSWD: /usr/bin/systemctl *",
                "agent ALL=(root) NOPASSWD: /usr/bin/id",
            ],
        )


if __name__ == "__main__":
    unittest.main()
