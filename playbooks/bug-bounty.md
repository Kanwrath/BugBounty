# Playbook: bug bounty program, web application and API

The one workflow this team runs: from a program's structured scope and
policy to submission-ready reports and tracked retests. Routing is in
`conventions/handoffs.md`, rules are in `conventions/shared-rules.md`, and
the state of every step is in `hunt.db` (`python scripts/hunt/db.py status`).

## Trigger

- The operator runs `/hunt <request>` on an active engagement created with
  `scripts/h1_scope.py <handle> --create` or `scripts/new-engagement`, with a
  `scope.yaml` that validates.
- Or `db.py next` names work for a role, and the operator asks the team to
  continue.

## Preconditions

- `scope.yaml` has `engagement.type: bug-bounty`, `roe.required_user_agent`,
  `roe.max_requests_per_second`, the operator's own test accounts in
  `credentials[]` (by location, never by value), and `roe.oob_domains` if
  blind classes are wanted.
- The program policy is saved under `intel/`. A policy that was not saved is
  read by `program-analyst` and saved before anything else.
- `hunt.db` exists (`db.py init`).

## Steps

| Step | Agent | Action | Tier | Done when |
|---|---|---|---|---|
| 1 | hunt-lead | Intake: resolve the engagement, `db.py init`, record the request, read `db.py status` and `next`, create tasks | 0 | every task has an owner and inputs |
| 2 | program-analyst | Program profile from structured scope and saved policy; map every prose rule to a `scope.yaml` field or flag it | 0 | `intel/program.json` validates; no rule unmapped and unflagged |
| 3 | operator | Edit `scope.yaml` for flagged rules (narrow the scanner line in `roe.prohibited` once the policy is read) | 0 | flagged rules answered |
| 4 | surface-mapper | `recon.py start`, run each printed command as written, `recon.py ingest`, three consolidation rounds, `roi.py score` | 1 | in-scope assets scored with breakdowns; undeclared hosts listed, never touched |
| 5 | app-mapper | Highest-ROI apps: `jsmap.py extract` on saved bundles, OpenAPI, one GraphQL introspection, auth model from the test accounts' own Burp history | 1 | `endpoints` and `auth_models` rows; coverage statement per host |
| 6 | hunt-planner | Score hypotheses, write plans with `plan.py new`, `dry-run`, `validate`, `card`; `db.py plan register` | 0 | plans validate and are registered; each hypothesis names the one proving request pair |
| 7 | operator | Read the card; `python scripts/hunt/db.py plan approve P-NNN --by <name>` in their own terminal, or deny | 0 | plan approved or denied at the CLI |
| 8 | authz-tester, auth-tester, logic-tester, injection-tester, client-tester | Test inside the approved envelope only, `--plan P-NNN` on every gated script; evidence at send time | 2 | each candidate confirmed or refuted with saved pairs; budget and cleanup recorded |
| 9 | triage-verifier | Clean-session reproduction; triager objections tested one by one; program severity | 1 | `verifications/F-*.json` with a verdict and each objection's result |
| 10 | report-drafter | One submission per CONFIRMED finding from `templates/reports/hackerone-report.md` | 0 | checklist passes; `reports/h1-F-*.md` written |
| 11 | hunt-lead | Report to the operator: BLUF, findings by state, plans pending with envelopes, untested surface, denials | 0 | report sent; tasks closed with outputs |
| 12 | operator | Submit on the platform; give back the report id, then triage replies | 0 | report id recorded |
| 13 | report-drafter | `db.py finding set --report-id --outcome`; on a retest request set `retest_pending` | 0 | outcome recorded; calibration current |
| 14 | hunt-planner, authz-tester | Retest plan for the same request pair, approved like any plan; retest run and recorded | 2 | `retest` recorded on the finding |

Steps 4 to 6 repeat per asset in ROI order. Step 8 runs the five testers in
parallel when their plans do not share a host and a rate; two plans on one
host run one at a time, because the rate cap is per command.

## Approval points

- Step 7 is the only way Tier 2 starts. Chat agreement is not approval.
- Until the gate's plan envelope lands (`HANDOFF.md`, Phase 2d), an in-plan
  Tier 2 command is asked in Manual mode and denied in auto mode; `flow.py run`
  and `probe.py run` refuse to send until the gate lists them. Testers report
  each denial; the operator runs the session in Manual mode for that step or
  waits for the gate change.
- Writes are to the operator's own accounts only, and only when
  `autonomy.write_request_tier` is 2 and the plan's `methods` include them.

## Exit criteria

- Every in-scope, eligible asset with an ROI score is either mapped or listed
  as untested surface with the reason.
- Every hypothesis is `confirmed`, `refuted`, `duplicate`, or `dropped`, or
  is named in the report as open with its blocker.
- Every finding is verified; every CONFIRMED finding has a report the
  operator can submit unchanged; every submitted finding has its report id
  and outcome recorded.
- `db.py status` shows no task `in_progress` and no plan `approved` with
  budget left and no owner.

## Stop conditions

- A response holds another user's data beyond the one proving pair: stop
  that plan, hash and discard the extra, tell `hunt-lead`.
- 429, a challenge page, two 5xx in a row, or a test account blocked.
- `roe.emergency_stop` conditions, or the operator says stop.
