# verifications/

Written only by triage-verifier. One file per finding,
`F-<engagement>-<NNN>.json`, validated against
`conventions/verification.schema.json`. Verdicts are CONFIRMED,
PLAUSIBLE, or REFUTED, with each triager objection's result in `steps`.
The verifier records the verdict in `hunt.db` with
`db.py finding set F-... --verification-status ... --verifier-confidence ...`
and never edits the finding file.
