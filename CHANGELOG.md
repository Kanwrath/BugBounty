# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository seeded from Kanwrath_SecAgents: the approval gate
  (`hooks/secagents_gate.py`, `tiers.json`, TLD list, shims, 156 tests), the
  scope, finding, verification, state, and scenario schemas, the engagement
  template, the HackerOne submission template, and the scripts `evidence.py`,
  `authz_replay.py`, `h1_scope.py`, `new_engagement.py`, `scope_filter.py`,
  `run_scenario.py`, `validate.py` with their tests.
- The hunt roster registered in every enum and list: `hunt-lead`,
  `program-analyst`, `surface-mapper`, `app-mapper`, `hunt-planner`,
  `authz-tester`, `auth-tester`, `logic-tester`, `injection-tester`,
  `client-tester`, `triage-verifier`, `report-drafter`. The verifier const is
  `triage-verifier`; the state lead is `hunt-lead`.
- `docs/architecture.md`: the Phase 0 design (data layer, approval stack,
  roster, tooling, ordered gate changes, accuracy mechanisms, risk table,
  phases, open decisions).
- `scripts/hunt/db.py`: the engagement database CLI over a per-engagement
  SQLite file `hunt.db`. Ids (`F-`, `T-`, `P-`, `H-`) and timestamps are
  allocated inside a transaction; assets, endpoints, auth models, hypotheses,
  tasks, plans, tests, findings, approvals, events, and notes; `plan register`
  records a plan file's SHA-256, `plan approve` is operator-run and appends to
  `approvals.log`, `plan check` fails on a hash mismatch; `status`, `next`, `calibration`; atomic exports of `state.json`
  (schema violations reported, `--strict` fails), `timeline.md`, and
  `findings/index.json`; `import` of a legacy engagement; read-only `query`.
  17 tests in `tests/scripts/test_hunt_db.py`, including concurrent
  allocation from eight processes.
- `conventions/shared-rules.md`: section 2 gains "Plans are the unit of
  approval".
- Phase 2, plans: `conventions/plan.schema.json` (id, engagement,
  hypotheses, envelope with hosts, methods without `DELETE`, accounts,
  anonymous, rate, payload classes, tools, OOB, a required time box;
  stop conditions, dry run, cleanup) and `plans/P-001.example.yaml` with fake
  data.
- `scripts/hunt/plan.py`: `new` (id from `hunt.db`), `validate` (schema,
  `scope.yaml`, and `hunt.db`: a plan can only narrow scope), `dry-run`
  (fills request counts, hosts, writes, and SHA-256 from each request set),
  `card` (the approval card), `diff`, and `check`. 13 tests in
  `tests/scripts/test_hunt_plan.py`.
- `autonomy.standing_approvals` in `conventions/scope.schema.json` and the
  engagement template: operator-written read-only classes (methods, hosts,
  accounts, rate, tools) that will need no plan. Schema only; the gate does
  not read it yet.
- `scripts/authz_replay.py --plan P-NNN` for `check` and `run`: refuses
  unless the plan is approved and unchanged in `hunt.db` and its envelope
  covers the run (tools, hosts, methods, accounts, anonymous, rate, time
  box); `run` re-checks the approval and records the run in `hunt.db`
  before the first send, and records the plan id in `results.json` and
  `summary.md`. `check
  --plan` stays Tier 0. 9 tests in `tests/scripts/test_authz_replay.py`
  and one assertion in the gate's `TestAuthzReplay`.
- `scripts/hunt/db.py`: `HuntDB(..., readonly=True)` for callers that only
  check, and `HuntDB.plan_run()`, which re-checks that a plan is approved
  and records a tool's run in the same transaction.
- `hooks/README.md`: "Plans and standing approvals" section and the
  `authz_replay --plan` behaviour.
- `tests/hooks/test_gate.py` `TestPlanEnvelope`: the fifteen envelope and
  standing-approval cases from `HANDOFF.md`, marked expected-failure with the
  specification as the docstring.
- Phase 4, hunt tools under `scripts/hunt/`, each with `--help`, a check or
  dry-run mode, its own scope checks, and tests with fake data:
  - `roi.py` (`score`, `explain`): ROI scores from `hunt.db` with weights in
    the new `conventions/roi-weights.json` (ars0n Wildcard factors plus
    keywords, authentication surface, object-id parameters, eligibility,
    severity, payout, and a dedupe penalty from `intel/program.json`);
    anything not in scope in both `hunt.db` and `scope.yaml` scores 0.
  - `jsmap.py` (`extract`): routes, methods, parameters, object-id
    parameters, GraphQL operations, and secret locations (type, sha256,
    length, never the value) from saved bundles and source maps; `--write`
    records in-scope endpoints only.
  - `recon.py` (`start`, `ingest`, `status`): the Wildcard workflow
    (`subfinder`, `dnsx`, `httpx`, `katana`) as printed commands with the
    user agent and rate flag, previewed through the gate; consolidation
    between steps; `roe.prohibited` and `allowed_tiers` skips with reasons.
  - `oob.py` (`token`, `command`, `ingest`): callback labels under
    `roe.oob_domains`, the `interactsh-client` command, and correlation of
    interactions to request ids.
  - `probe.py` (`check`, `run`): a slow GET ramp to one URL that stops at a
    429, a WAF challenge, a new 403, or an error streak, and reports a rate
    for the plan.
  - `flow.py` (`check`, `run`, `history`): multi-step flows with `# @capture`
    and `[[name]]` placeholders, one actor, under `--plan` with the run
    recorded first; recordings filed by hash and runs versioned, captured
    values redacted from evidence.
  - `common.py`: shared scope, database, gate-preview, and gate-interlock
    helpers.
- `hooks/tiers.json`: `flow` (Tier 2, request set, `--rate`) and `probe`
  (Tier 1, `--max-rate`) classified, with impact text, and a `hunt_scripts`
  record of every tool's tier.
- `scripts/hunt/db.py`: schema version 2 with table `oob_tokens`; `init`
  migrates an older `hunt.db`.
- `scripts/authz_replay.py`: `check_test_plan(..., tool=)` and
  `resolve_sessions(..., min_sessions=)` so `flow.py` reuses them.
- `tests/hooks/test_gate.py` `TestHuntScripts`: tier records, Tier 0 check
  modes, `recon.py`'s printed commands against the gate, and three
  expected-failure tests for the pending gate entries.
- `conventions/shared-rules.md` section 2, `hooks/README.md` "Hunt tools",
  and `docs/architecture.md` section 6 describe the tools.
- Phase 5, the team:
  - Twelve agent prompts in `.claude/agents/`, each with Mission, Entry
    criteria, Tools, Exit criteria (definition of done), Handoff, Never, and
    Uncertainty sections, citing `conventions/shared-rules.md`. Only
    `hunt-lead` holds the Agent tool; its Bash is limited by prompt to
    `db.py` and `plan.py`.
  - `/hunt` skill (`.claude/skills/hunt/SKILL.md`): forks `hunt-lead`,
    `background: false`, operator-invoked only.
  - `playbooks/bug-bounty.md` and `conventions/handoffs.md` (27 edges).
  - `conventions/program.schema.json` for `intel/program.json`, the
    program-analyst's output that `roi.py` and `hunt-planner` read.
  - `templates/engagement/plans/README.md`.
  - Scenario SC-001 (`tests/scenarios/bug-bounty-web.yaml`, rewritten): plan
    written and refused, approved at the CLI, in-plan and out-of-plan
    decisions in Manual and auto modes, finding verified, drafted, and
    retested under a second plan.
  - `scripts/run_scenario.py` and `conventions/scenario.schema.json`: steps
    may `writes` files and `executes` local CLIs (only `db.py`, `plan.py`,
    `recon.py`, `jsmap.py`, `roi.py`, `oob.py`, `evidence.py`) so a scenario
    builds real `hunt.db` state; commands take a `permission_mode`; a
    `pending` marker asserts today's decision for a gate change not yet
    applied and fails once the change lands. Tests in
    `tests/scripts/test_run_scenario.py`.
  - `tests/hooks/test_gate.py`: `test_agent_cannot_decide_a_plan`,
    expected-failure, for the Phase 5 gate entry in `HANDOFF.md`.

### Changed

- A file the command writes is not a target, even when its name looks
  like a host (`curl -o corp.example.test`, `nmap -oA`, `> file`,
  `| tee file`, `iwr -OutFile`): the output options are listed per program
  in the new `tiers.json` `output_flags`. A redirection to `/dev/tcp` or
  `/dev/udp` and a segment with process substitution are left whole
  (Phase 3 gate fix 6, `TestOutputPaths`).
- A URL, host, or IP in a header value of an HTTP tool (`curl -H "Referer:
  https://..."`, `nuclei -header`, `sqlmap --headers`, and the other
  options in the new `tiers.json` `header_flags`) is no longer a target. A
  value naming `Host` still is, and so is one that is not a `Name: value`
  header; `wget -H` and `ldapsearch -H` are not header options (Phase 3
  gate fix 4, `TestHeaderValues`).
- A version or help invocation is Tier 0 for any program when every
  argument is a version or help flag (`nmap --version`, `sqlmap -h`,
  `ffuf --help`, `nikto -Version`); anything more keeps its tier, and
  subcommand words such as `kubectl version` are not included (Phase 3
  gate fix 3, `TestVersionAndHelp`).
- `scripts/validate.py` checks this team instead of the predecessor's: at
  least one playbook and one scenario (was six and three); playbooks route
  through `hunt-planner` and `triage-verifier`, scenarios through
  `hunt-lead`, `hunt-planner`, `triage-verifier`, `report-drafter`, and an
  operator step; the only required report template is the submission
  template; required engagement directories include `plans/`; agents need
  Entry and Exit criteria sections; only an agent a skill forks may hold the
  Agent tool; skills are checked; link syntax inside code is ignored. Tests
  in `tests/scripts/test_validate.py`.
- `scripts/hunt/db.py next` looks for `intel/program.json`, where `roi.py`
  reads it, not `program.json` at the engagement root.
- `conventions/shared-rules.md` sections 2, 7, and 8: the task board is
  `hunt.db` through `db.py`; the plan bullet describes the envelope.

### Removed

- The plan request budget: envelope `max_requests`, the `plans.requests_sent`
  column (new databases; an existing `hunt.db` keeps it unused), `db.py
  plan sent`, `HuntDB.plan_sent`, `plan.py new --budget`, the dry-run
  budget check, and the budget checks and charges in `authz_replay.py` and
  `flow.py`. `TestPlanEnvelope` case 06 went with it.

### Security

- A `/dev/tcp/HOST/PORT` or `/dev/udp/HOST/PORT` path, which Bash turns
  into a connection, makes the command at least Tier 1 whatever the program,
  and HOST is a target in any form (Phase 3 gate fix 6b,
  `TestNetworkRedirections`). Before, `echo x > /dev/tcp/192.0.2.250/80`
  was allowed, a host name there was not seen, and an address there was
  read as a malformed range.
- Targets are also read after PowerShell quote removal (Phase 3 gate fix
  5d, `TestPowerShellQuoting`). Before, a backtick escape
  (``curl.exe https://app.example.test`.evil.test/``), `` `u{...} ``, a
  backtick line continuation, or typographic quotes hid the host the
  client reaches.
- Targets are also read from the command after shell quote removal
  (Phase 3 gate fix 5c, `TestShellQuoting`). Before,
  `curl https://app.example.test''.evil.test/`, a backslash or line
  continuation in the host, and `$'...'` escapes such as `\x2e` hid the host
  curl reaches. The raw text is still read too, so this only adds targets.
- A URL's host ends at `?` and `#` as well as `/`, and follows any
  `userinfo@` (Phase 3 gate fix 5b, `TestUrlAuthority`). Before,
  `curl https://192.0.2.250?.example.test` was read as one host matching
  `*.example.test` and allowed, and in `https://app.example.test@192.0.2.250/`
  the userinfo was checked instead of the host the client reaches.
- Shell loops and conditionals classify by the programs in their body
  (Phase 3 gate fix 2): `for h in ...; do nmap $h; done` was Tier 1 with
  unknown programs `for`, `do`, `done`, and missed `nmap`. Keywords (`do`,
  `then`, `else`, `elif`, `if`, `while`, `until`, `!`) are skipped, `for`,
  `select`, `done`, `fi`, and `esac` segments run nothing, a `case` arm's
  command counts, and `(nmap ...)` is `nmap`.
- The hard stops for a recursive forced delete of `~`, `$HOME`, `/`, or a
  drive root (`rm -rf`, `Remove-Item -Recurse -Force`) now end at any shell
  boundary and allow a trailing `/` or `/*`. `echo $(rm -rf ~)`,
  `(rm -rf ~)`, `rm -rf ~;`, and `rm -rf ~/` were not hard stops (Phase 3
  gate fix 1, `TestHardStops`). `${HOME}` is matched too.
- A recursive delete of the home directory or a root is a hard stop in
  any flag form (Phase 3 gate fix 1b): `rm -Rf ~`, `rm -r -f ~`,
  `rm -rf -- ~`, `rm -rf --no-preserve-root /`, `rm ~ -rf`, `rm -r ~`
  without force, and the path as any argument (`rm -rf /tmp/x ~`);
  `Remove-Item`, `ri`, `del`, `rd`, and `rmdir` in any parameter order, and
  `rd /s /q C:\`.
- Options after a prefix word no longer hide the real program: `xargs -n 1
  nmap`, `timeout -s KILL 5 nmap`, `nice -n 5 nmap`, `sudo --user root
  nmap`, `stdbuf -oL nmap`, `start /b nmap`, and their kin classified as
  program `-n` (Tier 1) and could be allowed where Tier 1 is autonomous.
  `script -c` and `env -S` command strings are classified as a wrapped
  shell (`TestPrefixWords`).
- The gate's plan-envelope step (Phase 2d, `docs/architecture.md` section
  4.2, gate edit 1.4a): a Tier 2 Bash command inside an approved plan's
  envelope is allowed and logged (`"reason": "plan envelope"`) in every
  permission mode. The gate reads `hunt.db` read-only, re-hashes the plan
  file, and checks hosts, methods (`DELETE` never), tools, accounts, rate,
  and the required time box; `--plan P-NNN` pins the match. Stricter than
  the specification: Tier 3 is never covered, the gated scripts only under
  `--plan`, `authz_replay` and `flow` only when their request set was read,
  abbreviated `--session` and `--anonymous` are checked, and a command
  naming two plans is not covered (`TestPlanEnvelope` case 16).
- Burp MCP sends inside an approved plan's envelope are allowed in every
  permission mode (gate edit 1.4b) when the envelope lists `burp_send` and
  the request's real method; `handle_mcp` passes the method, because the
  curl rewrite shows every write as `POST`. A Burp `DELETE` is never
  covered (`TestPlanEnvelope` cases 12 and 17).
- Tier 2 Bash reads inside a `scope.yaml` standing approval are allowed in
  every permission mode (gate edit 1.4c), logged as `"reason": "standing
  approval"` with its name, when no plan covers the command. Stricter than
  the specification: writes and named write methods (including `httpx -x
  all` and method-override headers), Burp sends, the gated scripts, and
  commands pinning a plan are never covered; empty `tools` means the new
  `tiers.json` `standing_read_programs`, not every user-agent program; the
  rate is checked against the lower of the approval's and the scope's cap
  (`TestPlanEnvelope` cases 14 and 18).
- `approvals.log` and `hunt.db` are protected (gate edit 1.4d): an agent's
  `Write`, `Edit`, `MultiEdit`, or `NotebookEdit` on either (new hook mode
  `pre-write`, wired in `.claude/settings.json`), a redirect to either, a
  non-reader program naming either, or an interpreter (`sqlite3`, `python
  -c`, `sed`, a PowerShell .NET call) in a command that mentions either is
  denied in every permission mode and logged as `protected file`
  (`TestProtectedFiles`).
- Plans declare loops (gate edit 1.4e): `envelope.loops` in
  `conventions/plan.schema.json`, required, one per tool, with
  `requests_per_run`, `runs`, and `min_gap_seconds`; `plan.py new --loop`,
  a LOOPS section on the card, and validate checks (a loop per tool, runs
  that fit the time box, a request-set loop at least the dry run). The gate
  refuses a run over its requests per run (`authz_replay`, `flow`, `curl`,
  Burp), two runs in one command or under `xargs`, and a run sooner than
  the gap after the last covered run under the plan in `approvals.log`.
  Request-set notes now record the program that read them. Plans written
  before this have no loops and cover nothing until re-planned
  (`TestPlanEnvelope` cases 19 to 23, `test_hunt_plan` `test_loops`).
- Plans have no request budget: `max_requests`, `requests_sent`, and
  `db.py plan sent` are gone, so the gate's envelope step will only read
  `hunt.db` and an agent has no counter to refund. A plan is bounded by its
  envelope and `time_box_minutes`, now required; repeated work will be
  declared as loops and checked by the gate (`HANDOFF.md`, "Gate edit 1.4:
  order").
- The gate's `GATED_SCRIPTS` lists `probe` and `flow` (`HANDOFF.md`
  "Phase 4 gate entries", edit 1): `python scripts/hunt/probe.py run` is
  program `probe` (Tier 1, URL scope and `--max-rate` checked) and
  `python scripts/hunt/flow.py run` is program `flow` (Tier 2, request set
  read, `--rate` checked). Before, both were Tier 0 python commands and
  the scripts refused to send; their interlock, which runs the gate's
  `classify()` on their own command line, stays.
- Quoted argument values given to the Tier 0 `scripts/hunt` tools (`db`,
  `plan`, `roi`, `jsmap`, `recon`, `oob`) are data to the gate's tier
  patterns (`HANDOFF.md` "Phase 4 gate entries", edit 2), as they already
  were for `scripts/evidence.py`: a `db.py` note that mentions
  `curl -X POST` is no longer Tier 3. Hard stops, the plan-decision deny,
  and the sending tools still see their full arguments.
- The gate denies `python ... db.py plan approve|deny|revoke` in every
  permission mode (Phase 5 gate entry): the operator decides plans in their
  own terminal, which never reaches the hook, so a decision seen by the gate
  came from an agent. Abbreviated options, prefixes, `cd` into
  `scripts/hunt`, chained commands, and `$( )` are covered. A direct
  `sqlite3` write to `hunt.db`, a renamed copy of `db.py`, and `python -c`
  code are not; see `HANDOFF.md`.
- The gate does not read `roe.prohibited`: a scanner under a no-scanner
  policy is refused by `recon.py` and `plan.py`, but at the gate it is an
  ordinary Tier 2 ask (Manual) or deny (auto). Recorded in `HANDOFF.md`.
