#!/usr/bin/env python3
"""Tests for the scripts/validate.py rules this team relies on (temporary trees, fake data).

Run:  python -m unittest discover -s tests/scripts -v
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import validate  # noqa: E402

PLAYBOOK = """\
# Test playbook

## Trigger

A request.

## Steps

| Step | Agent | Action |
|---|---|---|
| 1 | hunt-lead | intake |
| 2 | hunt-planner | plan |
| 3 | operator | approve |
{extra}

## Exit criteria

Done.
"""


class TreeCase(unittest.TestCase):
    """Point validate at a temporary repository root."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="validate-")
        self.root = Path(self.tmp.name)
        self._root, self._tracked = validate.REPO_ROOT, validate.tracked_files
        validate.REPO_ROOT = self.root
        validate.tracked_files = lambda: sorted(p for p in self.root.rglob("*") if p.is_file())

    def tearDown(self) -> None:
        validate.REPO_ROOT, validate.tracked_files = self._root, self._tracked
        self.tmp.cleanup()

    def write(self, rel: str, text: str) -> None:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


class TestLinks(TreeCase):
    def test_link_syntax_inside_code_is_not_a_link(self) -> None:
        self.write("doc.md", "Regex `--plan[= ](P-\\d{3,})` and\n\n```\n[x](missing.md)\n```\n")
        rep = validate.Report()
        validate.check_links(rep)
        self.assertEqual(rep.errors, [])

    def test_broken_link_in_prose_is_reported(self) -> None:
        self.write("doc.md", "See [the plan](missing.md).\n")
        rep = validate.Report()
        validate.check_links(rep)
        self.assertEqual(len(rep.errors), 1)


class TestPlaybooks(TreeCase):
    def test_playbook_must_route_through_the_verifier(self) -> None:
        self.write("playbooks/bug-bounty.md", PLAYBOOK.format(extra=""))
        rep = validate.Report()
        validate.check_playbooks(rep, {"hunt-lead", "hunt-planner", "triage-verifier"})
        self.assertTrue(any("triage-verifier" in e for e in rep.errors), rep.errors)

    def test_complete_playbook_passes_and_stale_agents_fail(self) -> None:
        self.write("playbooks/bug-bounty.md", PLAYBOOK.format(extra="| 4 | triage-verifier | verify |"))
        rep = validate.Report()
        validate.check_playbooks(rep, {"hunt-lead", "hunt-planner", "triage-verifier"})
        self.assertEqual(rep.errors, [])
        self.write("playbooks/bug-bounty.md", PLAYBOOK.format(extra="| 4 | triage-verifier, vuln-manager | verify |"))
        rep = validate.Report()
        validate.check_playbooks(rep, {"hunt-lead", "hunt-planner", "triage-verifier"})
        self.assertTrue(any("vuln-manager" in e for e in rep.errors), rep.errors)


class TestSkills(TreeCase):
    SKILL = "---\nname: hunt\ndescription: Run the bug bounty team on the active engagement with the request given.\n" \
            "context: fork\nagent: {agent}\n---\n\nRequest: $ARGUMENTS\n"

    def test_skill_agent_must_exist(self) -> None:
        self.write(".claude/skills/hunt/SKILL.md", self.SKILL.format(agent="secops-lead"))
        rep = validate.Report()
        validate.check_skills(rep, {"hunt-lead"})
        self.assertTrue(any("secops-lead" in e for e in rep.errors), rep.errors)
        self.write(".claude/skills/hunt/SKILL.md", self.SKILL.format(agent="hunt-lead"))
        rep = validate.Report()
        validate.check_skills(rep, {"hunt-lead"})
        self.assertEqual(rep.errors + rep.warnings, [])
        self.assertEqual(validate.skill_agents(), {"hunt-lead"})


if __name__ == "__main__":
    unittest.main()
