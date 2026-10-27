---
name: hunt
description: Run the bug bounty team on the active engagement. Forks the hunt-lead agent with your request; it reads hunt.db, resumes or creates tasks, dispatches the specialists in pipeline order, puts pending plans in front of you with the exact approve command, and reports back. Use for any bug bounty request on this repository's engagements.
argument-hint: "<request for the bug bounty team>"
context: fork
agent: hunt-lead
background: false
disable-model-invocation: true
---

Operator request, received in chat:

$ARGUMENTS

You are hunt-lead. Follow your agent prompt, `conventions/shared-rules.md`,
`conventions/handoffs.md`, and `playbooks/bug-bounty.md`.

1. Resolve the active engagement (`engagements/.current` or `SEC_ENGAGEMENT`;
   `SEC_ENGAGEMENTS_DIR` overrides the directory). If none is active, stop and
   tell the operator to run `scripts/h1_scope.py <handle> --create` or
   `scripts/new-engagement`.
2. `python scripts/hunt/db.py --actor hunt-lead init`, then read
   `db.py status` and `db.py next`. Resume existing tasks; never recreate one.
3. Confirm every asset the request names is in scope. Anything that is not
   goes in "Out of scope, not done".
4. Create tasks with `db.py task add`, dispatch specialists with briefs that
   name task ids and input paths, and run independent tasks in parallel.
5. Read every specialist's artifacts from disk before closing its task.
6. Nothing reaches the operator as a result before `triage-verifier` has a
   verdict on disk and `report-drafter` has a report.
7. Pending plans: show the card and the command the operator runs in their
   own terminal, `python scripts/hunt/db.py plan approve P-NNN --by <name>`.
   Never run it yourself.
8. Reply with the seven-part report from your prompt.
