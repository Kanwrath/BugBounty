# findings/

One JSON file per finding, named by id: `F-<engagement>-<NNN>.json`.
Schema: `conventions/finding.schema.json`. Allocate the id with
`python scripts/hunt/db.py allocate F`, then register the file with
`db.py finding register findings/F-<engagement>-<NNN>.json --class <class> --hypothesis H-<NNN>`.
Never reuse or delete an id.

`index.json` is an export of `hunt.db` (`db.py export`); never edit it.
`report-drafter` drafts only findings whose verification is CONFIRMED.
Validate with:

```bash
check-jsonschema --schemafile ../../conventions/finding.schema.json F-*.json
```
