# hooks/

Mechanical enforcement of `conventions/shared-rules.md`. The agents are told
the rules; these hooks make sure the rules hold even when an agent gets it
wrong or is manipulated by something it read.

| File | Role |
|---|---|
| `secagents_gate.py` | The gate. One script, five hook modes plus a `classify` mode for manual checks. |
| `tiers.json` | Tunable classification: programs and patterns per tier, hard stops, third-party hosts, impact text. |
| `run-hook.sh` | Shim invoked by `.claude/settings.json`. Finds Python 3 and runs the gate. Works under Git Bash on Windows. |
| `run-hook.ps1` | Same shim for PowerShell callers. |

## Wiring (`.claude/settings.json`)

| Event | Matcher | Mode | What it does |
|---|---|---|---|
| `PreToolUse` | `Bash\|PowerShell` | `pre-bash` | Classifies the command, extracts targets, checks `scope.yaml`, returns `allow`, `ask`, or `deny`. Logs to `approvals.log`. |
| `PreToolUse` | `Write\|Edit\|MultiEdit\|NotebookEdit` | `pre-write` | Denies a write to `approvals.log` or `hunt.db` (see "Protected files"); says nothing about any other path, so the normal permission prompt applies. |
| `PostToolUse` | `Bash\|PowerShell` | `post-bash` | Appends an `executed` record for every Tier 1+ command that ran. |
| `PreToolUse` | `WebFetch` | `webfetch` | Denies fetches of `out_of_scope` hosts; logs fetches of in-scope hosts; asks when `roe.required_user_agent` is set, because WebFetch cannot send it. |
| `PreToolUse` | `mcp__burp__.*` | `mcp` | Gates Burp Suite MCP tools. `send_http1_request` and `send_http2_request` are rewritten as an equivalent `curl` and decided like one; Repeater and Intruder staging is refused for out-of-scope hosts; config editing and Collaborator payloads are denied. |
| `PreToolUse` | `Agent` | `agent` | Refuses to start a team agent when no engagement is active or `scope.yaml` fails its schema. |
| `SubagentStart` | (all) | `subagent-start` | Injects the active scope summary into every team agent's context. |

An `ask` from the gate is only an approval if a person sees it, and some
permission modes can answer it without you (a live test in `auto` mode
resolved a gate `ask` with no prompt). The gate therefore reads the
payload's `permission_mode` and turns every `ask` into a `deny` unless the
mode is listed in `tiers.json` `prompting_permission_modes` (default:
`default`, shown as Manual, and `plan`). Run engagement sessions in Manual
mode to approve Tier 2 and 3 work. A `deny` holds in every mode, and an
`allow` from the gate does not bypass deny rules elsewhere.

## Decision logic

```text
hard stop pattern ──────────────────────────────► deny
tier 0 ─────────────────────────────────────────► allow (not logged)
no active engagement ── tier 1 ► ask ── tier 2+ ► deny
chain tool aimed only at a local node ──────────► allow (tier 0)
any target in out_of_scope (incl. app, contract) ► deny
tier not in autonomy.allowed_tiers ─────────────► deny
HTTP tool to in-scope host without
  roe.required_user_agent text ─────────────────► deny
scanner to in-scope host with no rate flag, or
  a rate over roe.max_requests_per_second ──────► deny
tier 1: all targets in scope or third party
        and 1 in autonomous_tiers ──────────────► allow
        undeclared host or no literal target ───► ask
tier 2/3: undeclared target ────────────────────► deny
          no literal in-scope target ───────────► deny
          outside roe.test_windows ─────────────► deny
          sandbox pattern, sandbox not declared ► deny
          shell variables in the command ───────► ask
          environment lab and tier autonomous ──► allow
          otherwise ────────────────────────────► ask (command, targets, impact, window)
```

Tier 3 prompts say explicitly that approving delegates execution to the
agent. To keep Tier 3 in your own hands, deny the prompt, run the command
yourself, and tell the agent it is done.

## Plans and standing approvals

**Status: Bash commands, Burp sends, and standing approvals implemented
(gate edits 1.4a, 1.4b, 1.4c).** A Burp send is checked with its real
method, since the curl rewrite the gate classifies shows every write as
`POST`. The specification is in `HANDOFF.md` ("Gate change") with tests
in `tests/hooks/test_gate.py` `TestPlanEnvelope`.

The unit of approval is a test plan (`engagements/<id>/plans/P-NNN.yaml`,
`conventions/plan.schema.json`). The operator approves it at the CLI with
`python scripts/hunt/db.py plan approve P-NNN --by <name>`, which records the
file's SHA-256, the envelope, and the time in `hunt.db` and appends to
`approvals.log`. Approval in chat is not approval. The gate adds one step
after the window and shell-variable checks and before the lab-autonomous
check:

```text
tier 2/3, every earlier check passed:
  inside an approved plan envelope or a standing approval ► allow, logged, every mode
  otherwise ─────────────────────────────────────────────► ask (Manual, plan) / deny (other modes)
```

A plan covers a command when the plan is `approved` and its file still
hashes to the approved SHA-256, and every target host, the method (writes
only if the envelope lists a write method; `DELETE` never), every non-Tier-0
program (`burp_send` for a Burp send), every `authz_replay --session`
account, the rate, and the time box (required) fall inside the envelope.
`--plan P-NNN` in a command pins it to that plan only. On cover the gate
logs `"reason": "plan envelope", "plan": id`. It only reads `hunt.db`;
there is no request budget to charge. It is stricter than that: only a
Tier 2 command is covered (Tier 3 stays the operator's); the repository's
gated scripts only under `--plan`; `authz_replay` and `flow` only when the
gate read their request set, with every method in the set listed;
abbreviated `--session` and `--anonymous` are checked too; and a command
naming two plans is not covered. A plan that does not cover a pinned
command adds `plan P-NNN does not cover this command: ...` to the prompt.

Every tool a covered command runs needs a loop in the envelope (gate edit
1.4e): `tool`, `requests_per_run`, `runs`, `min_gap_seconds`. The gate
counts one run's requests where it can (`authz_replay`: set requests times
sessions; `flow`: set requests; `curl`: URLs, with URL globbing refused
unless `--globoff`; a Burp send: 1) and refuses a run over the loop. It
refuses two runs of a tool in one command and any run under `xargs`,
`parallel`, `watch`, or a shell loop. With a gap set, it reads the last
covered run of that tool under that plan from `approvals.log` (cover
records carry `"loops": [tools]`) and refuses a sooner one. `runs` is shown
on the card, not counted; the time box bounds it, and `plan.py validate`
refuses runs that cannot fit it at the gap. Scanners with wordlists are not
sized; their gap, rate, tools, and time box still apply.

A standing approval (`scope.yaml` `autonomy.standing_approvals`) is an
operator-written class that needs no plan: read methods only, in-scope hosts,
a rate at or under both its own `max_rate_per_second` and the scope cap, no
time box. It is tried only when no plan covers the command, and it is
logged as `"reason": "standing approval", "standing": name`. It never
covers a write (`curl -d`, a write request tier), a command naming a method
it does not list (`-X PUT`, `httpx -x all`, `X-HTTP-Method-Override`,
`_method=`), a Burp send, the gated scripts, or a command that pins a plan
with `--plan`. With `tools` empty it covers only `tiers.json`
`standing_read_programs` (`curl`, `httpx`, `hakrawler`, `gospider`);
scanners and injection tools must be listed by name. An approval that lists
a write method or has no rate covers nothing. `accounts` is not checked.

Hard stops, out-of-scope targets, `roe.prohibited`, tiers not allowed,
missing user agent, rates over the cap, undeclared targets, the test window,
and shell variables are all decided before this step; a plan never changes
them.

`scripts/authz_replay.py --plan P-NNN` checks its own side too: the plan
must be approved and unchanged and its envelope must cover the run, and `run`
records the run against the plan before the first send (see "Authorization
replay"). Nothing is counted; there is no request budget.

## Engagement resolution

1. `SEC_ENGAGEMENT` environment variable, else `engagements/.current`.
2. Engagements directory: `SEC_ENGAGEMENTS_DIR`, else
   `$CLAUDE_PROJECT_DIR/engagements` if it exists, else the `engagements/`
   directory of the repository that contains this file.

`scripts/new-engagement` writes `.current`. Switch engagements by editing
that file or exporting `SEC_ENGAGEMENT`.

## Target files

Scanner flags that name a file of targets are listed per program in
`tiers.json` `target_file_flags`: `nmap -iL`, `masscan -iL`, `httpx -l`,
`nuclei -l`, `naabu -l`, `dnsx -l`, `katana -list`, `subfinder -dL`,
`gowitness -f`, `arjun -i`, `sqlmap -m` (lists), and `sqlmap -r`,
`ffuf -request`, `httpx -request` (raw HTTP requests, checked by their
`Host` header). The gate reads the file relative to the hook payload's
working directory and adds every entry to the command's targets, so one
out-of-scope or undeclared line denies the command. A missing file, a
path in a variable, more than 1 MB, or more than 20,000 entries is denied
too. The prompt and `approvals.log` record each file's path, entry count,
and SHA-256.

## Shell quoting

Targets are read from the command as written and from the command after
shell quote removal (quotes, backslash escapes, line continuations,
`$'...'`), which is what the program receives. So
`https://app.example.test''.evil.test/` is checked as
`app.example.test.evil.test`. A third reading applies PowerShell's rules:
backtick escapes, `` `u{...} ``, backtick line continuations, and
typographic quotes. All three apply to every command whatever the tool
name, and reading them all only adds targets.

## Output files

A file the command writes is not contacted, so a host-like name there
(`curl -o corp.example.test`) is not a target. The output options are
listed per program in `tiers.json` `output_flags` (`curl -o`/`-D`/`-c`,
`wget -O`, `nmap -oA`, `nuclei -o`, `iwr -OutFile`, ...); redirections
(`>`, `>>`, `2>`, `&>`, `*>`) and `tee`'s files count too. A redirection to
`/dev/tcp` or `/dev/udp` opens a connection, so it stays a target, and a
segment with process substitution (`>(...)`, `<(...)`) is left whole.
Any `/dev/tcp/HOST/PORT` or `/dev/udp/HOST/PORT` path makes the command at
least Tier 1, whatever the program, with HOST as a target. An
option word that starts with `-` is never taken as the output path.

## Header values

A URL or host in a request header (`curl -H "Referer: https://..."`) is
sent to the request's target, not contacted, so it is not a target. The
header options are listed per program in `tiers.json` `header_flags`
(`curl -H`, `wget --header`, `nuclei -header`, `sqlmap --headers`, ...).
A value that names `Host` stays a target, because it can route the
request, and so does a value that is not a `Name: value` header. Command
substitution in a value is its own segment, so its targets stay too. A
header inside a wrapped shell (`bash -c "curl -H ..."`) is still counted
as a target, which fails closed.

Recon output mixes in-scope and other hosts, so filter it first:

```bash
python scripts/scope_filter.py evidence/subdomains.txt
```

writes `subdomains.in-scope.txt` (hand that to the scanner),
`.out-of-scope.txt`, `.third-party.txt`, and `.undeclared.txt` next to it,
using the same classification as the gate.

## Authorization replay

`scripts/authz_replay.py` replays a set of requests as each of your test
accounts and compares the responses. It sends target traffic, so the gate
treats it as a tool (so are `flow.py` and `probe.py`; see "Hunt tools"):
`python scripts/authz_replay.py run ...` (also `python3`, `py -3`, any path
to the file) is program `authz_replay`, Tier 2 in `tiers.json`.

- `--requests` names a replay set in `.http` format (kind `request_set` in
  `target_file_flags`). The gate parses it with the same function the script
  uses, and every request's host joins the command's targets, so one
  out-of-scope or undeclared request denies the run. `DELETE`, other
  methods outside GET, HEAD, OPTIONS, POST, PUT, and PATCH, a Host header
  that differs from the URL, and more than 200 requests are denied.
- A set with POST, PUT, or PATCH requests takes `autonomy.write_request_tier`
  (Tier 3 unless the scope sets 2), and the prompt shows how many writes it
  has.
- `--rate` is checked against `roe.max_requests_per_second` like any
  scanner's rate flag.
- The script appends `roe.required_user_agent` itself, so the command does
  not need to carry it.
- `check` (validate the set, scope, and sessions; send nothing) and
  `--help` stay Tier 0, with or without `--plan`.
- `--plan P-NNN` (both commands): the script refuses unless the plan is
  approved in `hunt.db`, its file is unchanged, and the envelope covers the
  run (`authz_replay` in tools, hosts, methods, accounts, anonymous, rate,
  time box). `run` re-checks the approval and records the run as a
  `hunt.db` event before the first send, and records the plan id in
  `results.json` and `summary.md`. Inside an approved envelope the gate
  allows `run --plan` in every mode (see "Plans and standing approvals").

The script repeats the scope, window, tier, and rate checks before it sends
anything, reads session credentials from the `env:` variables named in
`scope.yaml` `credentials`, never follows redirects, and writes redacted
evidence inside the engagement directory:

```bash
python scripts/authz_replay.py check --requests evidence/sets/idor.http --session A=account-a --session B=account-b --anonymous
python scripts/authz_replay.py run --requests evidence/sets/idor.http --session A=account-a --session B=account-b --anonymous --rate 2
```

See the script's `--help` for the set format and how each response pair
is marked (`candidate`, `enforced`, `review`, `inconclusive`).

## Hunt tools (`scripts/hunt/`)

`tiers.json` `hunt_scripts` records each tool's tier (the gate does not read
that key; `TestHuntScripts` checks it).

- **Tier 0, local only:** `db.py`, `plan.py`, `roi.py`, `jsmap.py`,
  `recon.py`, `oob.py`. As `python scripts/hunt/<tool>.py ...` they are
  Tier 0 python commands. `recon.py` and `oob.py` print scanner and
  `interactsh-client` commands rather than running them, so each printed
  command meets the gate on its own (`recon.py` previews it through
  `decide_command` first and withholds one the gate would deny).
- **`probe.py run`:** program `probe`, Tier 1 (`tier1_programs`), rate flag
  `--max-rate` (`rate_limit_flags`; required when the scope sets a cap).
- **`flow.py run`:** program `flow`, Tier 2 (`tier2_programs`), request set
  `--requests` (`target_file_flags`, read like `authz_replay`'s, so its write
  requests take the write tier), rate flag `--rate`.
- `check`, `history`, and `--help` stay Tier 0 when they come first after the
  script name, as with `authz_replay`.

**Interlock.** The gate maps `python scripts/hunt/probe.py run` to program
`probe` (and `flow.py` to `flow`) because `GATED_SCRIPTS` in
`secagents_gate.py` lists them. Both scripts also check this themselves:
before the first request they run the gate's `classify()` on their own
command line and stop unless it returns their program at their tier.

**Quoted arguments.** Quoted argument values given to the Tier 0
`scripts/hunt` tools (`db`, `plan`, `roi`, `jsmap`, `recon`, `oob`) are data,
as for `scripts/evidence.py`: `db.py note add --body "...curl -X POST..."`
is Tier 0. The sending tools' arguments stay visible.

Classifying `flow` as a Tier 2 program also catches any other binary named
`flow` (the Flow JavaScript type checker, for one), which then needs a
declared target; run that through `npx flow` (program `npx`, Tier 0).

## Target extraction

Before that, each segment's program is found past environment assignments
and prefix words (`sudo`, `timeout`, `nice`, `xargs`, `env`, `stdbuf`,
`start`, ...) with their options and option values (`PREFIX_OPTIONS`), so
`xargs -n 1 nmap` is `nmap`. A `script -c` or `env -S` string is classified
as a wrapped shell. Shell keywords and a subshell's `(` are skipped too, so
`for h in ...; do nmap $h; done` and `(nmap ...)` are `nmap`. A segment
whose arguments are all version or help flags (`--version`, `-V`, `-h`,
`--help`, ...) is Tier 0 whatever the program.

The gate finds URLs, IPv4 addresses and CIDRs, bracketed or bare IPv6
addresses, dotted hostnames, and `localhost` in the command text. Tokens
whose last label is a file extension (`scope.yaml`, `nmap-out.xml`) are
ignored. Single-label hostnames other than `localhost` are not detected;
use an FQDN or an IP in commands and in `scope.yaml`.

Mobile app ids (`co.example.app`) look like hostnames and are extracted as
hosts; they match `in_scope.mobile_apps` and `out_of_scope.mobile_apps` with
any store prefix (`google_play_app_id:`) removed. EVM addresses
(`0x` plus 40 hex digits) in commands that run `cast`, `forge`, or `anvil`
are matched against `in_scope.contracts` and `out_of_scope.contracts`. An
in-scope contract counts as a declared target; other addresses are listed in
the prompt but not refused.

Heredoc bodies are stripped before classification, so writing a document
that mentions `nmap` does not trigger the gate. Control operators inside
quotes do not split a command (`grep -E "a|nuclei"` is one grep), except
command substitution inside double quotes, which the shell executes.
Unbalanced quotes fall back to splitting on every operator.

Not inspected, by design or not yet: heredoc bodies of any kind, including
ones fed to a shell (`bash <<EOF`), and code run by an interpreter (`python
-c`, `node -e`, script files). Interpreters are Tier 0 by name. The agents'
shared rules require target traffic to go through named tools instead; see
the known limits in `docs/architecture.md`.

## Chains and devices

- `cast`, `forge`, and `anvil` with every target on localhost or
  127.0.0.0/8 are Tier 0, including `cast send` and `forge script
  --broadcast` against a local fork.
- Reads through a remote RPC (`cast call`, `anvil --fork-url`) are Tier 1;
  put the RPC and explorer hosts in `third_party_allowed`.
- A broadcast to any other RPC is Tier 3 and must name an in-scope
  contract. With no literal RPC URL the tool may use `ETH_RPC_URL`, so it is
  never treated as local.
- A private key or mnemonic written on the command line is a hard stop.
- `frida` and `objection` are Tier 2 against the app id they name; `adb` is
  Tier 1 and local unless it names a network address.

## Write requests

A POST, PUT, PATCH, or DELETE to an in-scope host is Tier 3 by default.
`autonomy.write_request_tier: 2` lowers it to Tier 2 (asked per command)
when nothing else in the command raises the tier; `scripts/h1_scope.py`
sets this for bug bounty engagements, where testing writes to the API with
your own accounts all the time. An exploit pattern such as `sqlmap --dump`
stays Tier 3.

## Callback domains

Hosts under `roe.oob_domains` (your own interactsh server) are payload
destinations, not targets, and are treated like `third_party_allowed`.
`interactsh-client` is Tier 1. Burp's `generate_collaborator_payload` is
denied so callback data stays on your infrastructure.

## Request rate

`roe.max_requests_per_second` caps what one command may send to in-scope
hosts. Scanners listed in `tiers.json` `rate_limit_flags` must set a rate
flag at or under it: a global rate (`nuclei -rl`, `httpx -rl`,
`katana -rl`, `ffuf -rate`, `feroxbuster --rate-limit`,
`dirsearch --max-rate`, `arjun --rate-limit`, `nmap --max-rate`,
`masscan --rate`, `naabu -rate`, `zmap -r`; `-rlm` per minute where the
tool has it) or a delay per worker (`sqlmap --delay`,
`gobuster --delay 500ms`, `wfuzz -s`, `dalfox --delay`, `nikto -Pause`,
`wpscan --throttle`, `dirb -z`, `commix --delay`, `xsstrike -d`), where the
effective rate is threads divided by delay, using the tool's default thread
count unless the command sets one. No flag, a value of 0, a value in a
variable, a Go duration without a unit, or `nmap --min-rate` above the cap
is denied, and the denial names the flag and value to add. Tier 2 and 3
prompts show the rate the command sets. The cap is per command: the gate
does not see two scanners started in parallel, so the shared rules say to
run one at a time. `scripts/h1_scope.py` sets 10 requests/s for bug bounty
engagements; lower it when the program states a limit.

## Burp Suite MCP

Install PortSwigger's MCP Server extension in Burp, then register it in
Claude Code under the name `burp` (the matcher depends on it):

```bash
claude mcp add --transport sse burp http://127.0.0.1:9876
```

The policy lives in `tiers.json` under `burp_mcp`: `allow` (history, encode
and decode, scanner issues), `stage` (Repeater, Intruder), `send` (gated like
`curl`), `ask`, and `deny`. Unlisted tools ask. Burp's own approval prompts
for requests and history access still apply on top. Leave "Enable tools
that can edit your config" off in the extension.

The extension runs in Burp Suite Community Edition. Only
`get_scanner_issues` and the two Collaborator tools need Professional, and
the gate denies Collaborator payloads anyway. Community keeps proxy history
only until Burp closes, so save request and response pairs to `evidence/`
as you go.

## Redaction

`--private-key`, `--mnemonic`, and `Authorization`, `Cookie`, and API-key
headers are replaced with `<redacted>` in `approvals.log` and in prompts.

## Manual check

```bash
python hooks/secagents_gate.py classify "nmap -sV -p- 192.0.2.10"
```

prints the classification, extracted targets, the decision the gate would
return for the active engagement, and the log record.

## Tuning

Edit `tiers.json`. Add programs to the right tier list, patterns with a
`reason`, hosts to `third_party_default`, and impact text for prompts.
Run the tests afterwards:

```bash
python -m unittest discover -s tests/hooks -v
```

## Logging

`<engagement>/approvals.log` is JSONL. Fields: `ts`, `event` (`pre`,
`executed`, `dispatch`), `tier`, `decision`, `reason`, `command`,
`programs`, `targets`, `engagement`, `session_id`, `tool_use_id`. The log
is never committed (the whole `engagements/` tree is gitignored).

## Protected files

`approvals.log` is written only by the gate and `hunt.db` only by
`scripts/hunt/db.py` (gate edit 1.4d), so an agent cannot rewrite the
record a plan's approval or a later frequency check rests on. Denied in
every permission mode and logged as `"reason": "protected file"`:

- `Write`, `Edit`, `MultiEdit`, or `NotebookEdit` on a path whose name, or
  whose resolved name (a symlink), is `approvals.log`,
  `.no-engagement-approvals.log`, `hunt.db`, or a `hunt.db-wal`, `-shm`, or
  `-journal` file. Names are compared case-insensitively, ignoring
  trailing dots and spaces and an NTFS stream suffix; `APPROV~1.LOG` counts.
- A shell redirect (`>`, `>>`, `2>`) to one of them.
- Any program other than a reader (`cat`, `head`, `tail`, `grep`, `wc`,
  `jq`, `sha256sum`, `ls`, `Get-Content`, ...) naming one as an argument,
  including after `=` or `:` (`--out=approvals.log`) or as a matching glob
  (`rm *.log`). `db.py` itself is not exempt from this.
- An interpreter (`python`, `node`, `perl`, `ruby`, `php`, `sqlite3`,
  `sed`, `awk`, a PowerShell `[Type]::Method` call) in a command whose text,
  heredoc bodies included, mentions `approvals.log` or `hunt.db`, unless
  that program is one of the repository's local scripts, whose quoted
  arguments are data (`db.py note add --body "... approvals.log"`).

Not caught: deleting or moving the whole engagement directory, and a
script file that writes them without naming them on the command line
(a renamed copy of `db.py`). Repairs are the operator's, in their own
terminal, which this hook never sees.

## Installing globally

`scripts/install.ps1 --hooks` or `scripts/install.sh --hooks` merges this
wiring into `~/.claude/settings.json` with absolute paths to this clone,
after backing up the existing file. Use it when you run the team from a
directory other than this repository (for example inside a client's code
checkout). `--uninstall --hooks` removes exactly the entries it added.
