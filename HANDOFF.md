# Handoff: BugBounty build, 2026-10-27

Read this, then `CLAUDE.md`, then `docs/architecture.md`. Everything below is
verified against the working tree at the time of writing. Phases 0 to 2 and
Phase 4 are committed on `main` (nine commits, `444a475` on top); Phase 5 is
in the working tree, uncommitted, awaiting the operator's review.

## Where things stand

| Phase | Deliverable | State |
|---|---|---|
| 0 | `docs/architecture.md` design; decisions 1 to 4 | **Approved by the operator** as recommended |
| 1 | `scripts/hunt/db.py` (hunt.db CLI), `tests/scripts/test_hunt_db.py` | **Done**, 17 tests pass |
| 2a | `conventions/plan.schema.json`, `plans/P-001.example.yaml` | **Done** |
| 2b | `scripts/hunt/plan.py` (new, validate, dry-run, card, diff, check), `tests/scripts/test_hunt_plan.py` | **Done**, 13 tests pass |
| 2c | `autonomy.standing_approvals` in `conventions/scope.schema.json` and the template comment | **Done**; the gate reads it since gate edit 1.4c |
| 2d | Gate envelope: allow in-plan Tier 2 in every permission mode | **Done** (gate edits 1.4a, 1.4b, 1.4c): `TestPlanEnvelope` cases 01-05 and 07-18 pass. See "Gate edit 1.4: order" |
| 2e | `scripts/authz_replay.py --plan P-NNN` | **Done**, 9 tests in `test_authz_replay.py` plus a `check --plan` assertion in the gate's `TestAuthzReplay` |
| 2f | `shared-rules.md` plans section, `hooks/README.md` plan paragraph, changelog for Phase 2 | **Done**; `docs/architecture.md` 4.2 marked "specified, not implemented" |
| 3 | Gate fixes 1 to 7 (`docs/architecture.md` section 7) | Fixes 1, 1b (`TestHardStops`), 2 (`TestPrefixWords`), 3 (`TestVersionAndHelp`), 4 (`TestHeaderValues`), and 5 (`TestThirdPartyUrlLiterals`, tests only: it already held) 5b (`TestUrlAuthority`), 5c (`TestShellQuoting`), 5d (`TestPowerShellQuoting`), and 6 (`TestOutputPaths`) **done**; 6b (`/dev/tcp` redirections are connections) next, then 7 |
| 4 | `scripts/hunt/{recon,roi,jsmap,flow,oob,probe}.py`, `common.py`, `conventions/roi-weights.json`, `oob_tokens` (db schema 2), `tiers.json` entries | **Done**, committed; 58 new script tests and 7 gate tests. Both gate entries applied: see "Phase 4 gate entries" |
| 5 | Twelve agent prompts, `/hunt` skill, playbook, `conventions/handoffs.md`, `conventions/program.schema.json`, scenario SC-001, `validate.py` and `run_scenario.py` adjustments | **Done**, committed, and its gate entry applied: see "Phase 5 gate entry" |
| 6 | End-to-end dry run | Not started |

Test status right now:

```bash
python -m unittest discover -s tests/hooks      # 210 run: OK; TestShim skips where sh is not on PATH
python -m unittest discover -s tests/scripts    # 148 run: OK, 2 skipped (the probe and flow interlock tests skip once GATED_SCRIPTS lists them)
python scripts/validate.py --strict             # OK
python scripts/run_scenario.py --all            # 1/1; SC-001 has no pending gate changes left
```

## Phase 5: what was built, and the choices behind it

- **Prompts** in `.claude/agents/`, 650 to 920 words each. Sections: Mission,
  Entry criteria, Tools, Procedure, Exit criteria (definition of done),
  Handoff, Never, Uncertainty. Testers say what the pending gate changes do
  to them and to report denials, not rework them.
- **Agent tool.** A skill with `context: fork` runs as a subagent, and Claude
  Code allows subagents to spawn subagents (three layers by default), so the
  forked `hunt-lead` dispatches the team. A subagent ignores an `Agent(a, b)`
  allowlist; only `claude --agent` honours it. The specialists therefore
  carry no Agent tool, and `validate.py` errors if any agent a skill does not
  fork holds it. Source: the Claude Code docs (`sub-agents.md`,
  `skills.md`); not yet observed in a live run (Phase 6).
- **`/hunt`** has `background: false` so the operator waits for the report
  in the same turn, and `disable-model-invocation: true` so only the
  operator starts the team.
- **Program profile** is `intel/program.json` with
  `conventions/program.schema.json`. `roi.py` already read it there;
  `db.py next` looked at the engagement root and was fixed.
- **Scenario runner.** Steps can `writes` files and `executes` the local
  CLIs, so SC-001 builds a real `hunt.db`, a real plan, a real approval.
  An agent step's executes must also be allowed by the gate; an operator
  step's are not gate-checked (the operator's terminal never reaches the
  hook). Commands take `permission_mode`. `pending: {change, today}` asserts
  today's decision for a specified gate change; when the gate starts
  returning `expected`, the scenario fails until the marker is removed.
- **SC-001 pending markers**: none left. The four Phase 2d envelope
  markers (steps 8 auto and Manual, 9, 16) went with gate edit 1.4a; those
  commands now assert the allow. The Phase 5
  plan-decision marker in step 6 is removed; that step now asserts the deny
  in Manual and auto mode. The Phase 4 `GATED_SCRIPTS` marker on `flow.py
  run` in step 8 is removed; that command now asserts the ask as program
  `flow`.
- **Validator** now checks this team: one playbook and one scenario minimum,
  playbooks through `hunt-planner` and `triage-verifier`, scenarios through
  lead, planner, verifier, drafter, and an operator step, only the
  submission template, `plans/` in the engagement template, Entry and Exit
  criteria sections, the skill's agent, and no link checks inside code. The
  five baseline fake-data and link errors were real text issues (now in
  backticks) and one validator bug (link syntax inside code).

## Phase 5 gate entry (applied)

**Problem.** `python scripts/hunt/db.py plan approve P-001 --by operator` sent
through Claude's Bash tool was Tier 0 to the gate, so any agent could approve
its own plan.

**Applied** (2026-10-28, at the operator's instruction) in
`hooks/secagents_gate.py`: the constant `PLAN_DECISION_VERBS`, the helper
`_plan_decision()`, and a check in `decide_command()` directly after the hard
stops and before the Tier 0 return. For each segment (`split_segments` on the
whole command, so heredoc lines and `$( )` are seen), the program comes from
`_program_and_args` (so `timeout`, `env`, and `sudo` prefixes are stripped);
if it is a Python interpreter and an argument's basename is `db.py`, and the
arguments after it contain `plan` followed later by `approve`, `deny`, or
`revoke`, the command is denied with a reason naming the operator and logged
with `"reason": "agent plan <verb>"`. `db.py`'s options are not parsed,
because argparse accepts abbreviated long options (`--act` for `--actor`);
matching by basename also covers `cd scripts/hunt && python db.py ...`. A deny
is not changed by `require_human`, so it holds in every permission mode.
`plan list`, `show`, `check`, and `register` stay Tier 0.

**Test:** `TestHuntScripts.test_agent_cannot_decide_a_plan` (16 cases,
including the abbreviation, prefix, backslash, `cd`, and chained forms), and
SC-001 step 6 in Manual and auto mode.

**Not closed by this entry** (follow-ups): writing `hunt.db` directly
(`sqlite3 hunt.db "UPDATE plans SET status='approved' ..."`), a renamed copy of
`db.py`, and `python -c` code that imports it. The gate does not inspect
interpreter code (`docs/architecture.md` section 11), so these rely on the
prompts and on the approval row and hash checks. A gate rule that denies
`sqlite3` writes to `hunt.db` would close the first.

**Check:** if you ever approve with Claude Code's `!` shell prefix, find out
whether PreToolUse hooks fire for it. If they do, this entry blocks that path
and approvals move to a separate terminal, which is the intent.

## Follow-ups recorded in Phase 5 (not done)

- **`roe.prohibited` at the gate.** The gate never reads it. A scanner under
  a no-scanner policy is refused by `recon.py` and `plan.py` only; at the gate
  it is an ordinary Tier 2 ask or deny. Needs a specification (which rule
  text rules out which programs; reuse `scripts/hunt/common.py`
  `rule_against`) and tests. `docs/architecture.md` section 7, item 11.
- **Gate text.** Done: `handle_subagent_start` now tells agents to report
  to `hunt-lead` (`test_subagent_start_without_engagement_names_hunt_lead`).
- **Burp budget charging.** Moot: the request budget is gone ("Gate edit
  1.4: order", step 0), and with it the testers' `db.py plan sent`.
- **Predecessor leftovers.** `finding.schema.json` `remediation.owner` lists
  predecessor roles and `triage` is SOC-shaped; `templates/engagement/` still
  has `iocs/`, `detections/`, `hunts/`, `samples/` (no longer required by the
  validator). Prompts do not use them.

## Gate edit 1.4: order (agreed with the operator, 2026-10-28)

The operator decided plans carry **no request budget**: a plan is bounded by
its envelope and a required time box, and repeated work is declared up
front. One commit each:

| Step | Change | State |
|---|---|---|
| 0 | Remove the request budget (`max_requests`, `requests_sent`, `db.py plan sent`, the scripts' charging) and make `time_box_minutes` required | **Done** |
| 1.4a | Envelope for Bash commands: `TestPlanEnvelope` 01-05, 07-11, 13, 15, a new case 16, and the four SC-001 markers | **Done** |
| 1.4b | Burp sends (`burp_send`): test 12, and a new case 17 for the real method | **Done** |
| 1.4c | Standing approvals: test 14, and a new case 18 for the stricter rules | **Done** |
| 1.4d | Deny agent writes (`Write`, `Edit`, shell redirects, `sqlite3`) to `approvals.log` and `hunt.db`, so 1.4e can trust the log: `TestProtectedFiles` | **Done** |
| 1.4e | `loops` in the plan schema (per activity: requests per run, runs, minimum gap), a volume line on `plan.py card`, and two gate checks: a command over the declared requests per run, or a covered command sooner than the declared gap after the last one under that plan (from `approvals.log`), is not covered: `TestPlanEnvelope` 19-23 | **Done** |

Without the budget the gate only reads `hunt.db`. Before the first send,
`authz_replay run --plan` and `flow.py run --plan` call
`HuntDB.plan_run()`, which re-checks in one transaction that the plan is
still approved and records the run as an event; nothing is counted. An
existing `hunt.db` keeps an unused `requests_sent` column (no destructive
migration). Scanners with wordlists are not sized by 1.4e; they stay bounded
by their loop's gap, tools, rate, and time box.

**1.4a as built** (`plan_envelope()` and its helpers, just above
`decide_command()`; the call sits before the lab-autonomous check). It is
stricter than the specification below, each point failing closed: only a
Tier 2 command is covered; the repository's gated scripts only with
`--plan`; `authz_replay` and `flow` only when the gate read their request
set, and every method in the set must be in the envelope (the set notes
now carry `methods`); argparse abbreviations of `--session` and
`--anonymous` are checked; every target, not only the in-scope ones, must
be an envelope host; a command naming two plans is not covered; a plan
file must resolve inside the engagement directory. Case 16 tests these.
Still relying on the scripts' own `--plan` check: an abbreviated
`--requests` hides the set from the gate, which then denies for want of a
literal target unless the command names one elsewhere. Not covered by the
gate: a plan registered without `plan.py validate` (the operator sees the
card's problems before approving) and `roe.prohibited` (gate change 11).

**1.4b as built.** `handle_mcp` passes the Burp request's method to
`decide_command()` as `payload["burp_method"]`, because `_burp_as_curl()`
writes every non-safe method as `-X POST`. For a Burp send the envelope
needs `burp_send` in tools and that exact method in methods; `DELETE` is
never covered. Burp GETs stay Tier 1, allowed as before without a plan.

**1.4c as built** (`standing_approval()` after `plan_envelope()`; `Scope`
keeps the dict entries as `scope.standing`). It is tried only when no
plan covers the command and the command pins no plan, and never for a
Burp send. Stricter than the specification, each point failing closed:
every method the command names (`-X`, `--request`, `--method`, `httpx -x`
including `all`, an `X-HTTP-Method-Override` header, `_method=`) must be a
listed read method; the gated scripts are never covered; empty `tools`
means the new `tiers.json` `standing_read_programs` (`curl`, `httpx`,
`hakrawler`, `gospider`) instead of every `user_agent_program`, because
that list holds `sqlmap`, `nuclei`, and fuzzers that send payloads over
GET; the rate is checked against the lower of the approval's rate and
`roe.max_requests_per_second`; an entry that lists a write method, has no
positive rate, or no hosts covers nothing, since the gate does not
validate `scope.yaml` against the schema per command. `accounts` is not
checked: a header or cookie cannot be tied to a credential, and the
tools whose sessions can be checked need a plan. Case 18 tests these.
Known gap found on the way, not changed here: `wget --post-data`,
`--body-data`, and `--method=PUT` are not classified as writes by
`tiers.json`, so such a `wget` is Tier 1 and allowed without a plan in
scope; `wget` is kept out of `standing_read_programs` for that reason.

**1.4d as built** (`protected_write()` and `_protected_name()` after
`log_decision()`; `handle_pre_write()` for the new `pre-write` hook mode,
wired in `.claude/settings.json` for `Write|Edit|MultiEdit|NotebookEdit`
and in `run-hook.sh`'s no-Python fallback). Protected names:
`approvals.log`, `.no-engagement-approvals.log`, `hunt.db`, its `-wal`,
`-shm`, and `-journal` files, and the 8.3 name `approv~N.log`, compared
case-insensitively without trailing dots and spaces or a stream suffix.
The write tools are denied on a protected path or resolved path; any
other path gets no response, so the normal prompt applies. A Bash or
PowerShell command is denied, after the hard stops and before every
other check, when a redirect targets a protected file, a non-reader
program names one (after `=` or `:`, or as a glob), or an interpreter
that is not a local repository script runs in a command mentioning one
(heredoc bodies and pipes included). `bash -c` and `powershell -Command`
are unwrapped first. Each rule has a test that fails without it (checked
by removing them one at a time). Known gaps: deleting or moving the
whole engagement directory; a script file that writes them without
naming them on the command line (a renamed copy of `db.py`); and a glob
such as `rm build/*` is refused too, since `*` matches the names.

**1.4e as built** (`_loop_problems()` and helpers just above
`plan_envelope()`, called once a plan's envelope covers the command).
`envelope.loops` is required by the schema, so a plan written before
1.4e covers nothing until re-planned. Every non-Tier-0 program the command
runs (or `burp_send`) needs a loop; requests per run are counted for
`authz_replay` (set requests times `--session` and `--anonymous`, with
argparse abbreviations), `flow` (set requests), `curl` (URLs; globbing
refused without `--globoff`), and a Burp send (1); other tools are not
sized. A command with two runs of one tool, or a repeater (`xargs`,
`parallel`, `watch`, `for`, `while`, PowerShell `ForEach-Object` or a
`1..N` range), is not covered. The gap is read from the last 4 MiB of
`approvals.log`: the newest allow record with `reason` `plan envelope`,
the same plan, and the tool in its `loops`. `runs` is not counted (the
operator chose no request budget); `plan.py validate` refuses runs that
cannot fit the time box at the gap, and a request-set loop smaller than
the dry run. `targets_from_files()` notes now carry `program`. A pinned
plan's refusal reason is shown; an unpinned `curl` run that a loop
refuses just falls through to the ask. Each rule has a test that fails
without it.

**Found while building 1.4e, fixed right after:** an option after a prefix
word hid the real program. `xargs -n 1 nmap ...`, `timeout -s KILL 5 nmap
...`, and `nice -n 5 nmap ...` classified as program `-n` or `-s` at Tier
1, so where Tier 1 is autonomous the wrapped Tier 2 command could be
allowed with no plan. `_program_and_args()` now skips every option after a
prefix word, the separate value of the options in `PREFIX_OPTIONS`, a
`timeout` duration after its options, `env` assignments, and `/switches`
after `start`, `runas`, and `call`; `script -c` and `env -S` strings are
classified as a wrapped shell (`TestPrefixWords`; case 22 runs `xargs -n
1` again). Not handled: BSD `script file command`, and a value-taking
option missing from `PREFIX_OPTIONS`, whose value would still be read as
the program: an unknown program at Tier 1, which an engagement with Tier 1
autonomous can allow. Add such options to the table as they turn up.

## Why the gate change is operator work

Two attempts in the predecessor repository and one in this session to edit
`hooks/secagents_gate.py`'s decision logic were stopped mid-response by a
safety classifier. `CLAUDE.md` therefore says gate changes are small,
test-first increments, and an interrupted edit is left as a described test, not
retried. The gate is 1,831 lines and is the safety-critical path; the operator
applies the change below by hand, with the tests written first.

## Gate change: plan envelope and standing approvals (Phase 2d), as a specification

Where: `decide_command()` in `hooks/secagents_gate.py`, after the Tier 2/3
checks for undeclared targets, missing literal target, test window, and shell
variables have passed, and before the lab-autonomous check and the Tier 2 ask.
Nothing before that point changes: hard stops, out-of-scope denial, tier not
allowed, missing user agent, rate over cap, undeclared target, window, and
variables all still deny or ask first.

Inputs available at that point: `scope` (add `standing` from
`autonomy.standing_approvals`), `inside` (in-scope target values), `targets`
(with kind and host), `cls["programs"]`, `target_files` (request-set notes
with `entries` and `writes`), the command string, `payload["tool_name"]`
(Burp sends arrive as a rewritten `curl` with tool name `mcp__burp__send_*`),
and the raised `tier`.

Plan source: `scope.path / "hunt.db"`, table `plans`, rows with
`status = 'approved'`, columns `id, path, sha256, envelope (JSON),
approved_at`. Read with `sqlite3` from the standard library, read-only. Verify the file at
`path` (relative to the engagement directory) still hashes to `sha256`; a
mismatch means the plan is not approved.

An explicit `--plan P-NNN` in the command (regex `--plan[= ](P-\d{3,})`) pins
the match to that plan only. If the pinned plan does not cover the command,
fall through to the normal ask or deny with the reason appended; never fall
back to another plan.

A plan **covers** a command when all of these hold:

1. Every in-scope target's host matches an envelope host: exact hostname, or
   the host of an envelope URL prefix (and for URL targets, the target starts
   with the prefix).
2. Method: the command is a write (the tier was raised by a scope-sensitive
   write pattern, or `target_files` carries `writes > 0`) only if the envelope
   `methods` include a write method. Any command text matching
   `-X\s*DELETE|--request[= ]DELETE|^DELETE\b` (in a request set) is never
   covered.
3. Tools: every program in `cls["programs"]` that is not a Tier 0 program is in
   envelope `tools`. For a Burp send, the required token is `burp_send`.
4. Accounts: for `authz_replay`, every `--session NAME=CRED` credential is in
   envelope `accounts`, and `--anonymous` requires envelope `anonymous: true`.
   Other tools cannot be checked for accounts; skip.
5. Rate: `check_rate_limits(command, tiers, envelope.max_rate_per_second)`
   returns no violations for rate-capable programs.
6. Time box: `time_box_minutes` is set (a plan without one covers nothing)
   and `approved_at + time_box` is in the future.

(A seventh rule, a request budget, was removed with the budget.)

On cover: return `allow` and log `{"decision": "allow", "reason": "plan
envelope", "plan": id}`. The gate writes nothing to `hunt.db`. Because the response is `allow`, `require_human()`
does not turn it into a deny in auto mode; that is the intended effect
(decision 1, approved).

A **standing approval** (`scope.yaml autonomy.standing_approvals[]`) covers a
command the same way with these differences: no database, no time box; writes are never covered; `tools` empty means any program in
`user_agent_programs`; `accounts` is checked only for `authz_replay`. Log
`"reason": "standing approval", "standing": name`.

Tests to write first, in a new class `TestPlanEnvelope(GateTestBase)` with a
bounty scope that has `max_requests_per_second: 10`, `write_request_tier: 2`,
two credentials, and `hunt.db` created in `setUp` through `scripts/hunt/db.py`
(subprocess), with a plan file registered and approved by the CLI. Send the
payload with `"permission_mode": "auto"` so the test proves the auto-mode
allow:

1. In-envelope `authz_replay run --plan P-001` → `allow`; log carries the plan
   id.
2. Same command, no `--plan`, no approved plan → `deny` (today's behaviour).
3. Host outside the envelope → `deny` in auto, `ask` in default mode.
4. Write set (`PATCH`) under a GET-only envelope → not covered.
5. `--rate 5` over an envelope rate of 2 → not covered.
6. (Removed with the budget.)
7. Plan file edited after approval → not covered (hash).
8. Plan registered but not approved → not covered.
9. `nuclei` under an authz-only envelope → not covered.
10. `--session C=account-c` not in envelope accounts → not covered.
11. Pinned `--plan P-002` that does not cover, while P-001 would → not covered.
12. Burp `send_http1_request` GET inside the envelope → `allow` in auto mode;
    a PUT → not covered.
13. Out-of-scope host written into an approved plan file by hand → still
    `deny` (hard stop ordering unchanged).
14. Standing approval: `httpx -rl 2` GET to a listed host → `allow` in auto;
    `curl -X POST` to the same host → not covered.
15. `time_box_minutes: 5` with `approved_at` set six minutes in the past → not
    covered.

Until the change lands, mark the tests `@unittest.expectedFailure` with this
section as the docstring, so the suite stays green and the specification is
executable.

**Written** (`tests/hooks/test_gate.py` `TestPlanEnvelope`, scope
`PLAN_SCOPE`). Two choices made there that the gate change must meet:

- Most "not covered" cases are today's behaviour, and an expected-failure
  test that passes counts as an unexpected success and fails the suite.
  Each case therefore first asserts an in-envelope control command is
  allowed in auto mode (that is what fails today), then the negative.
  Verified: with the controls stubbed out, every negative passes today,
  so each one reaches the envelope step (ask in default mode).
- Case 11 expects the appended reason to contain `plan P-002 does not
  cover`. Case 12's Burp GET is Tier 1 and allowed today without a plan;
  the case adds an approved P-002 with `PUT` and `burp_send` and expects
  the PUT allowed with cost 1. Case 13 registers the out-of-scope host
  through the CLI rather than hand-editing an approved file (an edit would
  fail on the hash first).

When the change lands: remove the fourteen `@unittest.expectedFailure`
markers. (The double budget charge this paragraph used to warn about is
gone with the budget.)

## Phase 4 gate entries (applied)

Phase 4 needs two small edits to `hooks/secagents_gate.py`. Neither changes
a decision rule; both change which program a `scripts/hunt` command is
classified as. The tests are in `tests/hooks/test_gate.py` `TestHuntScripts`.
Both edits are applied and their three tests pass.

**1. `GATED_SCRIPTS` (about line 152), applied.** Before:

```python
GATED_SCRIPTS = {"authz_replay": {"check", "-h", "--help"}}
```

After:

```python
GATED_SCRIPTS = {"authz_replay": {"check", "-h", "--help"},
                 "probe": {"check", "-h", "--help"},
                 "flow": {"check", "history", "-h", "--help"}}
```

Effect: `python scripts/hunt/probe.py run ...` becomes program `probe`
(Tier 1, `--max-rate` checked against the cap, URL scope-checked) and
`python scripts/hunt/flow.py run ...` program `flow` (Tier 2, `--requests`
read as a request set, writes take the write tier, `--rate` checked).
`tiers.json` already classifies both. Before this edit both scripts refused
to send (`common.require_gate_sees`); the interlock stays, so a gate that
stops listing them stops them sending again. The match is by basename, so
any `python .../probe.py run` or `flow.py run` is gated, which errs safe.
`test_probe_run_is_program_probe` and `test_flow_run_is_program_flow` pass,
and `test_gate_interlock_refuses_without_gated_scripts` in
`tests/scripts/test_hunt_probe.py` and `test_hunt_flow.py` now skips itself
(it checks `GATED_SCRIPTS`). Program `flow` is a Tier 2 ask in Manual and a
deny in auto mode unless an approved plan's envelope covers it (1.4a).

**2. `_is_local_repo_script` (about line 974), applied.** Before, only
`scripts/<name>.py` for names in `LOCAL_REPO_SCRIPTS` counted, so quoted text
given to `scripts/hunt/db.py` was pattern-matched: `db.py note add --body
"replayed with curl -X POST ..."` was Tier 3. Added next to `LOCAL_REPO_SCRIPTS`:

```python
# Tier 0 tools under scripts/hunt/ (tiers.json hunt_scripts with tier 0).
LOCAL_HUNT_SCRIPTS = {"db", "plan", "roi", "jsmap", "recon", "oob"}
```

and the function's final `return` became:

```python
    parts = args[i].replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[-3] == "scripts" and parts[-2] == "hunt" and parts[-1].endswith(".py"):
        return parts[-1][:-3] in LOCAL_HUNT_SCRIPTS
    return (len(parts) >= 2 and parts[-2] == "scripts" and parts[-1].endswith(".py")
            and parts[-1][:-3] in LOCAL_REPO_SCRIPTS)
```

`test_quoted_text_given_to_hunt_scripts_is_data` passes, with two controls:
a `probe.py run` argument naming `curl -X POST` still raises the tier, and a
`curl -X POST` chained after a `db.py` note is still seen. Hard stops see the
whole command (they run before the masking), `probe` and `flow` are not in
the set, so their arguments stay visible, and the plan-decision deny reads
the unmasked command. Only `scripts/hunt/<name>.py` paths are masked; `cd
scripts/hunt && python db.py ...` is not, which errs safe.

One test per edit, one commit each, as `CLAUDE.md` asks. `flow` gains
`"history"` in its exempt set because `flow.py history` only reads local
files; `TestHuntScripts.test_local_tools_and_check_modes_are_tier0` covers it.

## Phase 4: what the tools are, in one paragraph each

- `roi.py score|explain`: scores assets from `hunt.db` with
  `conventions/roi-weights.json`; `--dry-run` writes nothing.
- `jsmap.py extract PATH --base-url URL [--write]`: maps saved bundles; never
  fetches; secret locations become notes (type, file:line, sha256, length).
- `recon.py start|ingest|status`: prints `subfinder`/`dnsx`/`httpx`/`katana`
  commands, previews each through `decide_command`, ingests JSON output,
  only in-scope hosts feed the next step. With the H1 boilerplate rule
  "Automated scanners where the program policy forbids them" in
  `roe.prohibited`, `httpx` and `katana` are skipped, the same rule
  `plan.py` already applies to scanners in plans; remove or narrow that
  line once the policy is read.
- `oob.py token|command|ingest`: labels `h` + 11 characters under a base in
  `roe.oob_domains`, table `oob_tokens`; `ingest` reads only new lines.
- `probe.py check|run --url U --max-rate R`: at most 60 requests; stops at
  429, challenge, 403 after a clean baseline, two 5xx, or two failures.
- `flow.py check|run|history --requests F (--session N=C | --anonymous)`:
  `# @capture name = json:a.b | header:H | regex:...`, `[[name]]` in path,
  query, header values, body (never host); credential headers filled from a
  capture are sent, session credential headers are not duplicated.

## Phase 2e: `authz_replay.py --plan`

**Done** as below, with two differences: the envelope is checked too
(tools, hosts, methods, accounts, anonymous, rate, time box), and `run`
re-checks the approval in a transaction before the first send
(`HuntDB.plan_run()`). The original brief's `plan sent` increment was
built and later removed with the budget. The original brief:

Add `--plan P-NNN` to both `check` and `run` (in `main()`, argument block at
about line 486). In `build_plan()`, when `--plan` is given: open
`scope.path / "hunt.db"` read-only, require the row to be `approved` and the
file hash to match (reuse the check in `scripts/hunt/db.py HuntDB.plan_check`,
imported by path as `plan.py` does with `_load_hunt_db_module()`), and refuse
otherwise with `Refused`. In `run()`, add `"plan": args.plan` to `summary`
(about line 444) and after the loop call the CLI's `plan sent` increment
(or write the `tests` rows through `HuntDB`) so budgets stay honest even when
the gate's envelope step is not yet in place. The gate test
`test_check_and_help_are_local` must keep passing: `check --plan` stays
Tier 0.

## Phase 2f: docs still to touch

- `hooks/README.md`: a "Plans and standing approvals" section (decision logic
  line: `inside an approved plan envelope or a standing approval → allow,
  logged, every mode`).
- `CHANGELOG.md`: Phase 2 entries (schema, plan.py, standing approvals,
  example plan, tests), and a "Security" note that the envelope step is
  specified in `HANDOFF.md` and not yet implemented.
- `docs/architecture.md` section 4.2: add "status: specified, not implemented"
  until the gate change lands.

## How to continue (commands)

```bash
cd C:\dev\claude-projects\BugBounty
pip install -r requirements-dev.txt
python -m unittest discover -s tests/hooks
python -m unittest discover -s tests/scripts
python scripts/hunt/db.py --help
python scripts/hunt/plan.py --help
```

Try the plan lifecycle on a throwaway engagement (fake data) by following
`tests/scripts/test_hunt_plan.py::TestLifecycle` step by step; it is the
reference walkthrough.

## Rules that bind whoever continues

- `CLAUDE.md` in full. Engagement data never enters the repository; example
  data is RFC 5737 and `.test`.
- Commit only when the operator asks; Conventional Commits; no AI attribution.
- Gate edits: one behaviour, one test, one commit; an interrupted edit stays a
  described expected-failure test.
- Agent prompts: under about 1,200 words, cite
  `conventions/shared-rules.md`, name tools, entry and exit criteria,
  definition of done, uncertainty section. Registration list is in `CLAUDE.md`.
- Phase 6 next: an end-to-end dry run on a fake engagement in auto mode,
  showing `db.py status`, `approvals.log`, and `db.py calibration`. It should
  also confirm in a live session that the forked `hunt-lead` can dispatch.
- The operator runs infrastructure and release commands themselves; give exact
  commands one at a time and wait for output.

## Pointers

- Original brief: `operator/bounty-rearchitecture-brief.md` in the
  predecessor repository's gitignored engagement directory (the engagement
  is not named here; engagement and program names stay out of this
  repository).
- Predecessor repository (source of the seeded files, branch
  `feat/bug-bounty-profile` with uncommitted work the operator owns):
  `C:\dev\claude-projects\Mythos_Security_Agents\Kanwrath_SecAgents`
- Reference design: https://github.com/R-s0n/ars0n-framework-v2
