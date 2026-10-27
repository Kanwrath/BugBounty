# plans/

One YAML file per test plan, named by id: `P-<NNN>.yaml`. Schema:
`conventions/plan.schema.json`. Written by hunt-planner; nothing at Tier 2
happens without one.

Lifecycle, all local (Tier 0):

```bash
python scripts/hunt/plan.py new --title "..." --hypotheses H-001 --hosts api.shop.test --rate 2 --budget 40 --classes authz_replay --tools authz_replay,burp_send --sets evidence/sets/orders.http
python scripts/hunt/plan.py dry-run plans/P-001.yaml
python scripts/hunt/plan.py validate plans/P-001.yaml
python scripts/hunt/plan.py card plans/P-001.yaml
python scripts/hunt/db.py plan register plans/P-001.yaml
```

Approval is the operator's, in their own terminal, never an agent's:

```bash
python scripts/hunt/db.py plan approve P-001 --by <name>
```

The CLI records the file's SHA-256. Editing an approved plan unapproves it;
register and approve it again. Never delete a plan file; revoke it.
