# engagements/

This directory is the **only** place engagement data lives, and it is
**gitignored in full** except for this README.

Create an engagement with:

```bash
./scripts/new-engagement.sh <id>
```

or on Windows:

```powershell
.\scripts\new-engagement.ps1 <id>
```

That copies `templates/engagement/` to `engagements/<id>/` and marks it as the
active engagement (`engagements/.current`). Every agent reads
`engagements/<id>/scope.yaml` before acting and refuses work that does not match it.

## Why nothing here is committed

- Scope files name real programs, assets, and test accounts.
- `evidence/` holds raw requests and responses, request sets, and flows.
- `findings/`, `verifications/`, and `reports/` describe real, often unfixed, vulnerabilities.
- `hunt.db` and `plans/` record what was tested, against what, and when.
- `approvals.log` records what the operator authorized and when.

Three independent controls prevent accidental commits:

1. `.gitignore` excludes `engagements/*`, `**/samples/`, `**/evidence/`, and binary/capture extensions.
2. The `block-engagement-data` pre-commit hook rejects any staged path under `engagements/`.
3. CI runs gitleaks on every push and pull request.

If you ever need to share an engagement, export the reports from `reports/` through
your client's agreed channel. Do not use this repository.
