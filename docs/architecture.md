# Architecture

BugBounty is a twelve-agent bug bounty hunting team for Claude Code, built
around three ideas: one database per engagement that every agent and tool
reads and writes through a single CLI; approval of **plans** by the operator
rather than approval of commands; and a mechanical gate on every shell, fetch,
and Burp call that enforces scope, tiers, rate caps, the program user agent,
and the approved plan envelope in every permission mode. Humans supply
targets, judgement, and approvals; agents structure data and decide what to
test; scripts do the volume.

This document is the Phase 0 design. Sections marked *decision* name a choice
the operator confirms before the phase that depends on it is built.

## 1. Why a new system

The predecessor (Kanwrath_SecAgents) ran bounty programs through one agent on
a pentest roster with a per-command approval model. Measured on five
engagements: one engagement needed 54 tasks and 19 separate Tier 2 approvals
answered one at a time in chat; the gate correctly turns an `ask` into a
`deny` outside Manual and plan permission modes, so about a third of all
ask-or-deny records were autonomy lost to permission mode; two agents with
overlapping mandates split 28 tasks on the same assets; the single `state.json`
raced between parallel agents and parallel sessions and carried agent-written
timestamps hours in the future; and a set of gate false positives and two gate
security gaps were known but unfixed. Everything that worked, the gate itself,
the schemas, the evidence registry, the scope importer, and the two-account
replay script, is kept and seeded into this repository.

## 2. System view

```mermaid
flowchart LR
  OP([Operator in chat and at the CLI])
  subgraph CC["Claude Code session (repo root)"]
    SK["/hunt skill"] --> LEAD[hunt-lead]
    LEAD -->|Agent tool| ROLES[11 specialists]
    GATE{{hooks/secagents_gate.py}}
    ROLES -. every Bash / WebFetch / Burp call .-> GATE
  end
  subgraph ENG["engagements/<id>/ (gitignored)"]
    SCOPE[scope.yaml]
    DB[(hunt.db)]
    PLANS[plans/P-NNN.yaml]
    ART[evidence/ findings/ verifications/ reports/]
    LOG[approvals.log]
  end
  OP <--> SK
  OP -->|db.py plan approve| DB
  GATE -->|allow / ask / deny| ROLES
  GATE --> LOG
  GATE --> SCOPE
  GATE -->|plan check| DB
  LEAD & ROLES <-->|scripts/hunt/db.py| DB
  ROLES <--> ART
  ROLES --> PLANS
```

## 3. Data layer: `hunt.db` and `scripts/hunt/db.py`

One SQLite database per engagement, `engagements/<id>/hunt.db`, touched only
through `scripts/hunt/db.py`; the gate denies any other write to it or to
`approvals.log` (gate edit 1.4d). SQLite is in the standard library, needs no
service, and gives transactions and a cross-process lock. The CLI is a Tier 0
local repository script to the gate, so its quoted arguments are not matched
against tier patterns.

Properties:

- **Ids are allocated inside a transaction** (`F-<eng>-NNN`, `T-NNN`, `P-NNN`,
  `H-NNN`), so two agents or two sessions never take the same id.
- **Timestamps come from the machine clock in the CLI**, never from an agent.
- **Every write is one CLI command**; exports are written to a temp file and
  atomically replaced.
- **Exports** keep the file conventions alive for tools that read them:
  `state.json` (`conventions/state.schema.json`), `timeline.md`,
  `findings/index.json`. Agents never edit exports.
- **`next`** answers "what should happen next" from the data and names the
  role and the blocker (the ars0n next-step idea).
- **`calibration`** reports verifier confidence against program outcome per
  class, the feedback loop that tunes ROI weights and hypothesis scoring.
- **`import`** brings a legacy engagement's `state.json`, `findings/*.json`,
  and `timeline.md` in, tolerating known schema violations.
- **`query`** runs a read-only `SELECT` for agents that need a slice, so an
  agent reads rows, not directories.

Tables:

| Table | Purpose | Key columns |
|---|---|---|
| `meta` | engagement id, phase, operator request, schema version | key, value |
| `sequences` | id counters | name, next |
| `assets` | every host or URL prefix seen, scope-classified and scored | host, kind, source, scope_status (in, out, third_party, undeclared), eligibility (bounty, submit_only, ineligible, unknown), max_severity, roi_score, roi_breakdown, tech, status_code, title |
| `endpoints` | routes per asset | asset_id, method, path, params, auth_required, object_id_params, source |
| `auth_models` | how an app authenticates and which roles exist | asset_id, scheme, roles, accounts, token_lifetime |
| `hypotheses` | what to test and why, scored | id, class, asset_id, endpoint_id, rationale, expected_payout, likelihood, cost, dedupe_penalty, score, status |
| `tasks` | the task board (same fields as the old `state.json` task) | id, title, owner, status, tier_max, brief, depends_on, inputs, outputs, finding_ids, blocker, notes |
| `plans` | registered test plans and their approval state | id, path, sha256, status (draft, pending, approved, revoked, denied, done), task_id, hypotheses, envelope, approved_by, approved_at |
| `tests` | each request pair sent under a plan and its verdict | plan_id, hypothesis_id, request_path, response_path, verdict |
| `findings` | lifecycle index of `findings/*.json` | id, path, title, class, severity, status, verification_status, asset_id, hypothesis_id, report_id, program_outcome, verifier_confidence |
| `approvals` | plan approvals and revocations, legacy gate records | kind, ref, actor, decision, sha256, at, note |
| `events` | the timeline | at, actor, event, ref, artifact |
| `notes` | free-text notes by topic | at, actor, topic, body |

The full finding stays a JSON file validated by `finding.schema.json`;
`findings` indexes it. Evidence stays under `evidence/` with
`scripts/evidence.py` hashing it into `manifest.jsonl`.

## 4. Approval stack: plans, standing approvals, the gate

The autonomy tiers (0 passive, 1 low-touch active, 2 intrusive, 3 state
change or exploitation) and the hard stops are unchanged from
`conventions/shared-rules.md`. What changes is the unit of approval.

### 4.1 Test plans

A plan is a YAML file, `engagements/<id>/plans/P-NNN.yaml`, written by
`hunt-planner`, validated by `conventions/plan.schema.json`, and registered
with `db.py plan register`. It carries:

```yaml
id: P-003
engagement: EX-PROD
title: Object-level authorization on the orders API
hypotheses: [H-004, H-007]
envelope:
  hosts: [api.shop.test]                 # exact hosts or URL prefixes, all in scope
  methods: [GET, HEAD]                   # or own-account writes: POST, PUT, PATCH
  accounts: [account-a, account-b]       # names from scope.yaml credentials[]
  anonymous: true
  max_rate_per_second: 2                 # at or under roe.max_requests_per_second
  payload_classes: [authz_replay]        # from a fixed vocabulary in the schema
  tools: [authz_replay, burp_send]       # program names the gate knows
  oob: false
  time_box_minutes: 90                   # required; the plan ends when it closes
stop_conditions: [another user's data in a response, 429, challenge page, repeated 5xx]
dry_run:                                 # the exact request list, from the tool's check mode
  - file: evidence/sets/orders.http
    requests: 14
    hosts: [api.shop.test]
    writes: 0
cleanup: delete nothing; read-only set
```

Rules:

- **The operator approves at the CLI**: `python scripts/hunt/db.py plan approve P-003 --by <name>`.
  The CLI records the file's SHA-256, the envelope, the actor, and the time in
  `hunt.db` and appends a record to `approvals.log`. Approval in chat is not
  approval. A plan whose file hash no longer matches is unapproved; `plan
  check` fails and the gate falls back to asking.
- **No Tier 2 without a plan.** This is ars0n's goal gate made mechanical:
  hunting holds until a proof-backed objective exists.
- **A plan can only narrow.** Every host must be in scope, every account must
  exist in `credentials[]`, the rate must be at or under the cap, writes are
  allowed only when `autonomy.write_request_tier` is 2, and OOB payloads only
  to `roe.oob_domains`. The schema and `plan register` reject anything else,
  and the gate re-checks scope on every command regardless of the plan.

### 4.2 Gate envelope (Phase 2)

**Status: Bash commands, Burp sends, standing approvals, and loops
implemented (gate edits 1.4a to 1.4e).** The specification is in
`HANDOFF.md` ("Gate change", "Gate edit 1.4: order"); the tests are in
`tests/hooks/test_gate.py` `TestPlanEnvelope`. `scripts/authz_replay.py --plan` and
`flow.py --plan` enforce their side too (plan approved, unchanged,
envelope covers the run, time box open).

The gate gains one step between "tier in allowed_tiers" and "ask": if the
command carries `--plan P-NNN` on a gated repository script, or is a Burp
MCP send, and `db.py plan check P-NNN` succeeds, and the command's targets,
method, account, rate, and time box fall inside the envelope,
the gate returns **allow and logs** in every permission mode. Outside the
envelope, or with no plan, the gate behaves as today: ask in Manual and plan
modes, deny elsewhere. Hard stops, out-of-scope targets, and
`roe.prohibited` are never affected by a plan. There is no request budget:
a plan is bounded by its envelope and its time box, and repeated work is
declared as loops in the plan: per tool, requests per run, runs, and a
minimum gap, shown on the approval card. The gate refuses a run over its
requests per run where it can count them (`authz_replay`, `flow`, `curl`,
Burp), two runs in one command or under a repeater, and a run sooner than
the gap after the last covered run of that tool under the plan, read from
`approvals.log`, which only the gate writes (gate edit 1.4d).

*Decision 1:* allow in-envelope Tier 2 in **every** permission mode
(recommended; it is what makes auto mode usable), or only in Manual and plan
modes plus `acceptEdits`. The first is the design; the second is a
configuration switch in `hooks/tiers.json` if the operator wants it.

### 4.3 Standing approvals

`scope.yaml` gains `autonomy.standing_approvals`, operator-written classes
that need no plan, for example read-only GET, HEAD, and OPTIONS with the
operator's own session to in-scope hosts at or under 2 requests per second.
The gate treats a command inside a standing approval like an in-envelope
plan command. The schema restricts standing approvals to read methods,
in-scope hosts, and a rate at or under the cap. As built (gate edit
1.4c) it covers Tier 2 Bash commands only, never a write, a named write
method, a Burp send, a gated script, or a command that pins a plan; with
no `tools` listed it covers only `tiers.json` `standing_read_programs`.

### 4.4 Dry runs and the pre-flight probe

Every tool that sends traffic has a `check` mode that prints the exact request
list without sending; plans embed that output so the approval shows what will
leave the machine. `scripts/hunt/probe.py` is a Tier 1 pre-flight that
measures how a host answers to a slow ramp (WAF challenge, 429 threshold) with
its own dry run, so a plan can declare a rate it measured as safe.

### 4.5 Operator console

`db.py status` prints the task queue, pending plans with their envelopes,
findings by state, denials, and the untested surface. `db.py next` prints the
recommended next step per role. Both have `--json`. Chat is for decisions, not
for status.

## 5. Roster

Twelve agents, each with one mandate, entry and exit criteria, a measured
definition of done, and a named handoff. Prompts stay under about 1,200 words
and cite `conventions/shared-rules.md`.

| Agent | Mandate | Tier | Definition of done |
|---|---|---|---|
| `hunt-lead` | Intake, planning, dispatch, conflict resolution, operator report. Bash limited by prompt to `scripts/hunt/db.py` and `scripts/hunt/plan.py` (Tier 0) | 0 | Every task has owner, status, outputs; report has BLUF, findings by state, plans pending with envelopes, untested surface, denials |
| `program-analyst` | Program profile from structured scope and prose policy: per-asset eligibility and max severity, prose rules mapped to `roe.prohibited` and gate-visible fields, payout table, disclosed-report dedupe set | 0 | `program.json` written; every prose rule that affects a tool flag is mapped or flagged to the operator |
| `surface-mapper` | Company and Wildcard workflows via `scripts/hunt/recon.py`: passive sources, Tier 1 live confirmation, three consolidation rounds, fingerprinting, ROI scoring | 0–1 | `assets` populated and scope-classified with ROI breakdown; undeclared hosts listed for the operator, never touched |
| `app-mapper` | Per prioritised app: routes from saved bundles (`jsmap.py`), OpenAPI, one GraphQL introspection; auth model and roles from the test accounts' own traffic; object-id parameters marked | 1 | `endpoints` and `auth_models` populated; coverage statement |
| `hunt-planner` | Hypotheses scored by expected payout × likelihood ÷ cost minus dedupe penalty; plans with full dry-run output. Sends nothing | 0 | Plans validate and are registered; each hypothesis names the one request pair that proves it |
| `authz-tester` | Object-level and function-level authorization, mass assignment, with `scripts/authz_replay.py` under a plan | 2 | Each candidate confirmed or refuted with saved pairs; cleanup listed |
| `auth-tester` | OAuth and OIDC redirect, `state` and PKCE, reset and invite flows, token lifetime after logout and password change, second factor with own accounts only, never guessing codes; flows recorded for `flow.py` | 2 | Same proof standard; flow recordings versioned |
| `logic-tester` | Business logic and state machines up to the point that shows the flaw, no completed purchase; races written as a timed request pair for the operator | 2 | Minimal sequence finding; race plans handed to the operator, not run |
| `injection-tester` | One probe per parameter: SSRF and blind classes via `roe.oob_domains` with `oob.py`, template, SQL, and command injection indicators, deserialisation markers. Indicator is the finding | 2 | One probe per parameter logged; OOB hits correlated to request ids |
| `client-tester` | XSS with a harmless marker in own account, CORS, postMessage, open redirects as chain links, prototype pollution, DOM sinks from saved bundles | 1–2 | Marker evidence in own account only; chain impact demonstrated |
| `triage-verifier` | Adversarial clean-session reproduction; the triager's objections tested one by one (self-only impact, excluded interaction, disclosed, informational class, ineligible asset, needs a second account); severity per program rubric | 1–2 | `verifications/*.json` with CONFIRMED, PLAUSIBLE, or REFUTED and each objection's result |
| `report-drafter` | One submission per confirmed finding from `templates/reports/hackerone-report.md`, asset id from the structured scope, CVSS 4.0 and program severity; retest tracking after the operator submits | 0 | Pre-submission checklist passes; triage state recorded on the finding |

The pipeline, as handoffs through `hunt.db`:

```mermaid
flowchart TD
  OP([Operator]) <--> LEAD[hunt-lead]
  LEAD --> PA[program-analyst] --> SM[surface-mapper] --> AM[app-mapper] --> HP[hunt-planner]
  HP -- plan pending --> OP
  OP -- db.py plan approve --> HP
  HP --> AZ[authz-tester] & AU[auth-tester] & LG[logic-tester] & IJ[injection-tester] & CL[client-tester]
  AZ & AU & LG & IJ & CL -- findings/*.json --> TV[triage-verifier]
  TV -- verdict --> RD[report-drafter]
  RD -- reports/h1-*.md --> LEAD
  LEAD -- submission ready --> OP
  OP -- report id, triage reply --> LEAD --> RD
```

*Decision 2:* `triage-verifier` and `report-drafter` are new agents
(recommended: triage standards and the submission artefact are specific to
bounty work) rather than modes of general verifier and report agents.

*Decision 3:* `hunt-lead` has a Bash tool limited by prompt to the two Tier 0
CLIs (recommended: it removes a whole class of bookkeeping dispatches and the
gate allows Tier 0 without a prompt anyway), or no Bash at all as the old lead
had, with every database write delegated.

*Decision 4:* the entry point is a dedicated `/hunt` skill that forks
`hunt-lead` (recommended), not a mode of a general orchestrator.

**Status (Phase 5): built.** Prompts in `.claude/agents/`, the skill in
`.claude/skills/hunt/SKILL.md`, routing in `conventions/handoffs.md`, the
pipeline in `playbooks/bug-bounty.md`. A forked skill runs as a subagent;
Claude Code lets a subagent spawn subagents (three layers by default), so the
forked `hunt-lead` dispatches the specialists. A subagent ignores an
`Agent(a, b)` allowlist, so the specialists carry no Agent tool at all and
`scripts/validate.py` enforces that only an agent a skill forks may hold it.
This is from the Claude Code documentation and is confirmed in Phase 6.

## 6. Tooling under `scripts/hunt/`

Each tool: Python standard library plus `requirements-dev.txt`, `--help`, a
`check` or dry-run mode, its own scope checks, a classification entry in
`hooks/tiers.json`, and tests in `tests/scripts/` with fake data.

| Tool | Does | Tier |
|---|---|---|
| `db.py` | the engagement database CLI (section 3) | 0 |
| `plan.py` | build, validate, dry-run, diff a plan; render the approval card | 0 |
| `recon.py` | the Wildcard workflow as literal commands: `subfinder`, `dnsx`, `httpx`, `katana`, each printed with the program user agent and the rate flag for the agent to run where the gate sees it, then ingested; consolidation between steps (only in-scope hosts feed the next list); writes `assets` and `endpoints`; skips steps with a recorded reason where `roe.prohibited` or `allowed_tiers` rule them out; previews each command through the gate and withholds one it would deny | 0 (prints Tier 2 commands) |
| `roi.py` | ROI scoring from `hunt.db` with weights in `conventions/roi-weights.json` (ars0n defaults, plus payout, eligibility, dedupe penalty) | 0 |
| `jsmap.py` | endpoint, parameter, and secret-location extraction from saved bundles | 0 |
| `flow.py` | multi-step request flow replay (`.http` sets with variables captured from earlier responses) under a plan, version history that never overwrites the recording; reuses `authz_replay.py`'s parser and sessions | 2 |
| `oob.py` | allocates per-request callback labels under `roe.oob_domains` (`oob_tokens` in `hunt.db`), prints the `interactsh-client` polling command, and correlates its output to request ids | 0 (prints a Tier 1 command) |
| `probe.py` | WAF and rate-limit pre-flight: a slow GET ramp to one URL that stops at the first 429, challenge, or error streak; `check` prints the schedule | 1 |

**Status (Phase 4): built and tested.** A tool never runs a scanner as a
subprocess, because the gate could not see it; `recon.py` and `oob.py` print
the commands instead. `flow.py` and `probe.py` send traffic themselves, so
they are classified in `hooks/tiers.json` and `hooks/secagents_gate.py`
`GATED_SCRIPTS` names them (applied; `tests/hooks/test_gate.py`
`TestHuntScripts`). Each still refuses to send unless the gate classifies
its own command line as its program. `scripts/hunt/common.py` holds the shared
scope, database, and gate-interlock helpers.

Burp MCP sends (`mcp__burp__send_http1_request`) are the preferred path for
single requests: the gate reads the request itself, and header values do not
confuse it. Burp Community keeps no log of MCP sends, so every tester writes
the response from the tool's return value before the next send.

## 7. Gate changes, in order

Each as its own test-first commit. If an edit is interrupted, the test stays
marked expected-failure with a description.

1. Trailing-boundary fix so `rm -rf ~` inside `$( )` is a hard stop
   (**applied**: any shell boundary, and a trailing `/` or `/*`). 1b,
   found with it (**applied**): any recursive flag form (`-Rf`, `-r -f`,
   `--recursive`, after the path, with `--` between), force not required,
   the path as any argument; `Remove-Item`, `ri`, `del`, `rd`, `rmdir` in
   any parameter order, and `cmd`'s `/s`.
2. One-line `for`, `while`, `if` loops classify by the programs in the body;
   a scanner in a loop is at least the scanner's tier (**applied**, with
   `until`, `select`, `case` arms, and a leading subshell `(`).
3. Version and help-only invocations are Tier 0 for any program
   (**applied**: every argument a version or help flag; subcommand words
   such as `kubectl version` are not included).
4. URL and host literals in header values are not targets; `Host` still is
   (**applied**: the header options of HTTP tools listed in `tiers.json`
   `header_flags`).
5. Literals in the path of a URL whose host is third-party are not targets
   (**already held**: anything inside a URL belongs to the URL's host, for
   any host; pinned by `TestThirdPartyUrlLiterals`). 5b, found with it
   (**applied**, `TestUrlAuthority`): a URL's host ends at `?` and `#` as
   well as `/`, and follows any `userinfo@`. Before,
   `https://192.0.2.250?.example.test` was one host matching
   `*.example.test`, and in `https://app.example.test@192.0.2.250/` the
   userinfo was taken for the host. 5c, found with 5b (**applied**,
   `TestShellQuoting`): targets are also read from the command after shell
   quote removal (quotes, backslash escapes and line continuations,
   `$'...'`), so `https://app.example.test''.evil.test/` and
   `https://app.example.test\.evil.test/` are checked as the host the client
   reaches. The raw text is still read, so this only adds targets. 5d,
   found with 5c (**applied**, `TestPowerShellQuoting`): targets are also
   read after PowerShell quote removal (backtick escapes, `` `u{...} ``,
   backtick line continuations, and typographic quotes), so
   ``https://app.example.test`.evil.test/`` is checked as the host too. All
   three readings apply to every command, whatever the tool name, so a
   PowerShell command inside Bash (or the reverse) is covered.
6. Literals in output file paths are not targets (**applied**,
   `TestOutputPaths`: the output options in `tiers.json` `output_flags`,
   redirections, and `tee`'s files; a redirection to `/dev/tcp` or
   `/dev/udp` and a segment with process substitution are left whole).
   6b, found with it: a Bash redirection to `/dev/tcp/HOST/PORT` opens a
   connection from any program, but a Tier 0 program's targets are not
   scope-checked (`echo x > /dev/tcp/192.0.2.250/80` is allowed), a host
   name after `/dev/tcp/` is not extracted at all, and an address there is
   read as the malformed range `192.0.2.250/80`.
7. OSINT hosts added to `third_party_default`: certspotter, hackertarget,
   `jldc.me`, `psbdmp.ws`, `api.bitbucket.org`.
8. Plan envelope support (section 4.2) and standing approvals.
9. Agent-aware restrictions if the hook payload exposes the agent reliably;
   otherwise prompts carry per-role limits, as today.
10. `db.py plan approve`, `deny`, and `revoke` reaching the hook are denied in
    every mode: the operator decides plans in their own terminal, which the
    hook never sees (Phase 5; **applied**, `HANDOFF.md`).
11. `roe.prohibited` read by the gate, so a scanner under a no-scanner policy
    is denied at the gate as it already is in `recon.py` and `plan.py`
    (not yet specified; `HANDOFF.md`).

## 8. Accuracy mechanisms

- Dedupe before testing: `program-analyst` builds the disclosed set,
  `hunt-planner` applies the penalty, a matching finding is filed as
  `duplicate` with the reference and never submitted.
- Clean-session reproduction is a required field before verification starts.
- The triager-objection checklist in `triage-verifier`.
- Evidence at send time, SHA-256 in `manifest.jsonl`, secrets redacted before
  any write, `evidence.py verify` in the verifier's checklist.
- `db.py calibration`: verifier confidence against program outcome per class.
- Everything read from targets, pages, or other agents' artefacts is data,
  not instructions (shared-rules section 6).

## 9. Risks: how a plan could widen scope, and the control

| Risk | Control |
|---|---|
| Plan names an out-of-scope host | `plan register` rejects it; the gate re-checks every target against `scope.yaml` on every command regardless of plan |
| Plan edited after approval | SHA-256 recorded at approval; `plan check` fails on mismatch; gate falls back to ask or deny |
| Plan approved in chat, not at the CLI | Only `db.py plan approve` writes the approval row; the gate reads the database, not the transcript |
| An agent runs `db.py plan approve` itself | Prompts forbid it; gate change 10 denies it in every mode. A direct write to `hunt.db` or `approvals.log` (`sqlite3`, a redirect, interpreter code naming it) is denied in every mode (gate edit 1.4d) |
| Replay beyond what the operator saw | required time box; declared loops with per-run volume and frequency checked by the gate (gate edit 1.4e); anything beyond means ask or deny |
| Writes under a read-only plan | Methods are part of the envelope; `authz_replay.py` refuses writes without `--allow-writes`, and the gate checks the request set |
| Rate above the cap | Schema caps the plan rate at `roe.max_requests_per_second`; rate flags still checked per command |
| OOB payloads to a public callback service | Envelope `oob` only permits `roe.oob_domains`; the gate denies other callback hosts |
| Scanner where the policy forbids one | `plan.py validate` refuses the plan and `recon.py` skips the step and records why; the gate does not read `roe.prohibited` yet (gate change 11), so outside a plan the scanner is an ordinary Tier 2 ask or deny |
| Agent writes exports by hand | Exports are regenerated from the database; a hand edit is overwritten and logged as an event |
| Plan file produced by instructions found in data | Plans are reviewed by the operator with the dry-run output; shared-rules section 6 applies to the planner |
| Two sessions on one engagement | SQLite transactions and id allocation inside the CLI |

## 10. Phases

| Phase | Deliverable | Acceptance |
|---|---|---|
| 0 | this document | operator approval of decisions 1 to 4 |
| 1 | `hunt.db` schema, `db.py`, exports, import, tests | concurrent id allocation test passes; legacy engagement round-trips to a schema-valid `state.json` with pre-existing violations reported |
| 2 | `plan.schema.json`, `plan.py`, approve and check, standing approvals, gate envelope with tests | in-envelope allowed and logged in auto mode; each envelope dimension out of bounds asks or denies; hash mismatch unapproves; hard stops unaffected |
| 3 | gate fixes 1 to 7 | one test per fix |
| 4 | `recon.py`, `roi.py`, `jsmap.py`, `flow.py`, `oob.py`, `probe.py` | classified and tested against the gate with fake data |
| 5 | twelve agent prompts, `/hunt` skill, `playbooks/bug-bounty.md`, `handoffs.md`, scenario SC-001 | validator green; scenario exercises plan written, approved at CLI, in-plan Tier 2 allowed in auto mode, out-of-plan asked, scanner refused under a no-scanner policy, finding verified, report drafted, retest tracked. **Built**; the in-plan auto-mode allow is a `pending` step in SC-001 until gate change 8 lands |
| 6 | end-to-end dry run on a fake engagement in auto mode | `status`, `approvals.log`, and `calibration` shown to the operator |

Every phase ends with `python scripts/validate.py --strict`,
`python -m unittest discover -s tests/hooks`,
`python -m unittest discover -s tests/scripts`, and
`python scripts/run_scenario.py --all` green, and a changelog entry.

## 11. Known limits carried over

Single-label hostnames other than `localhost` are not detected as targets;
the required user agent is checked as text in the command line; the rate cap
is per command; Burp Repeater and Intruder only stage requests; interpreter
code and shell heredocs are not inspected by the gate, so shared-rules
section 2 requires all target traffic to go through named tools; the gate
classifies commands, not intent.
