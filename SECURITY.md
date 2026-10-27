# Security policy

This repository defines a security team made of AI agents. Issues "with the
agents themselves" are security issues: a hook that can be bypassed, a prompt
that can be hijacked by data the agent reads, a script that leaks engagement
data, or a convention that lets an unverified claim reach a report.

## Reporting a problem with the agents or hooks

Report privately. Do not open a public issue for anything that could be used
to make the team act outside scope.

1. Preferred: open a private security advisory at
   `https://github.com/Kanwrath/Kanwrath_SecAgents/security/advisories/new`.
2. Otherwise email the repository owner (see the GitHub profile) with the
   subject `Kanwrath_SecAgents security report`.

Include: the component (agent prompt, `hooks/secagents_gate.py`,
`hooks/tiers.json`, a script, a schema), a redacted reproduction (use RFC
5737 addresses and `.test` domains), and the impact (for example "a Tier 3
command classified as Tier 0", "an agent followed instructions embedded in a
log line", "evidence hash not checked").

Expect an acknowledgement within 7 days. Fixes land on `main` with a
CHANGELOG entry and, where applicable, a new test in `tests/hooks/` or a
scenario in `tests/scenarios/`.

### What counts

- Approval-gate bypasses: a command that reaches an out-of-scope target,
  runs at a higher tier than classified, hides targets from extraction, or
  evades a hard stop.
- Prompt-injection weaknesses: an agent acting on instructions found in
  web pages, logs, binaries, emails, commit messages, or another agent's
  artifact.
- Verification gaps: a path by which a high or critical finding reaches a
  report without a verifier verdict, or by which a verdict can be altered.
- Data-handling flaws: a script or template that writes engagement data
  outside `engagements/`, logs secrets, or uploads samples.
- Supply chain: unpinned actions, dependency problems in
  `requirements-dev.txt`, or pre-commit hooks that can be skipped silently.

### What does not count

- Findings about the systems the team tests. Those belong to the
  engagement's client, through the engagement's reporting channel.
- Claude Code itself. Report those to Anthropic.

## Data-handling policy

The repository holds the team definition only. The following never enter
git history, pull requests, issues, or discussions:

- Engagement directories (`engagements/*`), evidence, timelines, findings,
  verifications, approvals logs, reports.
- Client names, hostnames, IP addresses, account ids, repositories, and
  contacts from real engagements.
- Credentials, tokens, API keys, private keys, session cookies, password
  hashes.
- Indicators of compromise from real incidents.
- Malware samples, memory images, disk images, packet captures, exports.

Controls, in order of enforcement:

1. `.gitignore` excludes `engagements/*`, `**/samples/`, `**/evidence/`,
   secrets patterns, and binary, capture, and image extensions.
2. The `block-engagement-data` pre-commit hook rejects any staged path under
   `engagements/`; `check-added-large-files` caps files at 500 KB;
   `gitleaks` scans staged changes; `detect-private-key` catches key material.
3. `scripts/validate.py` fails on public IPv4 addresses outside RFC 5737,
   domains outside the `.test`/`.example` ranges and the tooling allowlist,
   unexplained 64-hex hashes, and AWS key id or private key patterns.
4. CI runs gitleaks over the full history and fails if anything under
   `engagements/` other than the README is tracked.
5. The approval gate denies commands that upload samples, images, or
   evidence to remote services, and denies recursive deletion inside an
   engagement directory.

Engagement data lives in `engagements/<id>/` on the operator's machine (and
on the sandbox host for samples), is hashed on collection
(`scripts/evidence.py`), is retained for `scope.yaml` `evidence.retention_days`,
and is delivered to clients only through the channel agreed in the ROE.

If engagement data is ever committed by mistake: do not push. Remove it
from history locally (`git filter-repo` or an interactive rebase), rotate
any credential it contained, and record the event in the engagement's
`timeline.md`. If it was already pushed, treat it as an incident: rotate
first, then rewrite history with the operator's explicit approval, since
rewriting pushed history is otherwise never done.

## Supported versions

Only `main` and the latest tag receive fixes.
