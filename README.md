# BugBounty

An autonomous, policy-bound bug bounty hunting team for Claude Code. Twelve
specialised subagents work a program's scope as a pipeline (program profile,
surface, application map, hypotheses, plans, class-specific testing,
adversarial verification, submission drafting), sharing one SQLite database
per engagement and sending traffic only under a plan the operator approved.
A mechanical gate on every shell, fetch, and Burp call enforces scope, tiers,
rate caps, the program user agent, and the plan envelope, in every
permission mode.

The design borrows the shape of
[ars0n-framework-v2](https://github.com/R-s0n/ars0n-framework-v2): staged
recon with consolidation rounds, an ROI-scored decision point, one central
store, a goal gate that holds hunting until a proof-backed plan exists, role
mandates with entry and exit criteria, request flow replay with history. It
keeps the gate, schemas, evidence registry, and replay script proven in
Kanwrath_SecAgents.

**Status:** Phase 0 (design) and Phase 1 (data layer) in progress. See
[`docs/architecture.md`](docs/architecture.md) for the design and the phase
plan, and [`CLAUDE.md`](CLAUDE.md) for the working rules.

## Layout

```text
.claude/agents/      the twelve agent prompts (Phase 5)
.claude/skills/hunt  the /hunt entry point (Phase 5)
.claude/settings.json hook wiring
conventions/         shared rules, schemas (scope, finding, verification, state, scenario, plan)
docs/                architecture and design decisions
hooks/               the gate, its tier table, shims, and TLD list
plans/               plan schema examples (fake data); real plans live in the engagement
scripts/             engagement scaffolding, scope import, evidence registry, authz replay
scripts/hunt/        db.py (the engagement database CLI) and the hunt tools
templates/           engagement skeleton and the submission template
tests/               gate tests, script tests, dry-run scenarios
engagements/         gitignored; one directory per program
```

## Quick start

```bash
pip install -r requirements-dev.txt
python scripts/h1_scope.py <program-handle> --create
python scripts/hunt/db.py init
python scripts/hunt/db.py status
```

Then start Claude Code at the repository root in Manual permission mode and
run `/hunt <request>`.

## License

See [`LICENSE`](LICENSE).
