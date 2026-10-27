# findings/

One JSON file per finding, named by id: `F-<engagement>-<NNN>.json`.
Schema: `conventions/finding.schema.json`. Allocate `NNN` from
`state.json.next_finding_number`. Never reuse or delete an id.

`index.json` is written only by hunt-lead and is the inclusion list for
report-drafter. Validate with:

```bash
check-jsonschema --schemafile ../../conventions/finding.schema.json F-*.json
```
