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

**Status:** Phases 0 to 2, 4, and 5 are built. The gate changes (plan
envelope, Phase 3 fixes, the Phase 4 and 5 gate entries) are specified in
[`HANDOFF.md`](HANDOFF.md) and applied by the operator; until they land,
in-plan Tier 2 work is asked in Manual mode and denied in auto mode. See
[`docs/architecture.md`](docs/architecture.md) for the design and the phase
plan, and [`CLAUDE.md`](CLAUDE.md) for the working rules.

## The team

| Agent | Does | Tier |
|---|---|---|
| `hunt-lead` | intake, task board, dispatch, operator report; Bash limited to `db.py` and `plan.py` | 0 |
| `program-analyst` | program profile: eligibility, payouts, excluded classes, rules mapped to `scope.yaml` | 0 |
| `surface-mapper` | `recon.py` workflow and `roi.py` scoring | 0 to 1 |
| `app-mapper` | routes from bundles (`jsmap.py`), OpenAPI, GraphQL; auth model; object-id parameters | 1 |
| `hunt-planner` | scored hypotheses and test plans with dry runs; sends nothing | 0 |
| `authz-tester` | object- and function-level authorization with `authz_replay.py --plan` | 2 |
| `auth-tester` | OAuth, reset, invite, session lifetime, second factor, with `flow.py` | 2 |
| `logic-tester` | business logic up to the proof; races handed to the operator | 2 |
| `injection-tester` | one probe per parameter, blind classes through `oob.py` | 2 |
| `client-tester` | XSS markers, CORS, postMessage, redirect chains in the operator's account | 1 to 2 |
| `triage-verifier` | clean-session reproduction and the triager's objections | 1 to 2 |
| `report-drafter` | submission drafts, report ids, outcomes, retests | 0 |

The pipeline is [`playbooks/bug-bounty.md`](playbooks/bug-bounty.md); the
routing is [`conventions/handoffs.md`](conventions/handoffs.md).

## Layout

```text
.claude/agents/      the twelve agent prompts
.claude/skills/hunt  the /hunt entry point (forks hunt-lead)
playbooks/           the bug bounty playbook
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
run `/hunt <request>`. When the lead shows a pending plan, read its card and
approve it in your own terminal, never through Claude:

```bash
python scripts/hunt/db.py plan approve P-001 --by <your name>
```

## License

See [`LICENSE`](LICENSE).
