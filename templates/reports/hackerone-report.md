# HackerOne submission: {{finding.title}}

<!--
One file per finding: reports/h1-<finding-id>.md. Built by report-writer from a
finding whose verification_status is confirmed (or plausible, labelled). Paste
each section into the matching field of the HackerOne "Submit report" form.
Everything below must trace to findings/<id>.json and its evidence. Delete
this comment block and the checklist before pasting.
-->

## Pre-submission checklist

- [ ] Asset below is listed in the program's structured scope with `eligible_for_submission: true` (see `scope.yaml` in_scope and `intel/h1-<handle>-scope.md`)
- [ ] `verification_status` is `confirmed` (or `plausible`, and the Summary says so)
- [ ] Duplicate check done against program Hacktivity and disclosed reports (`intel/`)
- [ ] Only your own test accounts were used, registered as the program policy requires (for example a `@wearehackerone.com` address, if the policy asks for one)
- [ ] Proof is minimal: no data beyond your own accounts, no persistence, nothing destructive
- [ ] No secrets, tokens, cookies, or other users' data in the steps or attachments
- [ ] Program-required header or user agent was present on every request (`scope.yaml` notes)
- [ ] Every Tier 2+ action appears in `approvals.log`

## Form fields

**Title** (one line, asset + weakness + impact):
{{finding.title}}

**Asset:** {{affected_assets[0].value}} (program structured-scope identifier: `{{asset_identifier}}`)

**Weakness:** {{cwe_ids[0]}} ({{cwe_name}})

**Severity:** {{severity}}. HackerOne's calculator uses CVSS 3.1; the team scores
CVSS 4.0 (`{{cvss_vector}}`, {{cvss_score}}). Set the 3.1 vector in the form from
the same facts: attack vector, privileges required, user interaction, and the
confidentiality / integrity / availability impact proven in the steps. Do not
inflate: an unproven impact is not scored.

## Summary

<!-- Three to five sentences: what the weakness is, where, what an attacker
gains, and how it was verified. Graded statements stay graded. If the verdict
is PLAUSIBLE, say so here and explain what could not be reproduced. -->

## Steps to reproduce

<!-- Copied verbatim from finding.reproduction_steps, numbered, starting from a
clean session. Each request shows method, URL, headers that matter, and body;
each response shows the status and the lines that prove the step. Replace
real session tokens with [REDACTED]. -->

1.
2.
3.

## Supporting material / references

<!-- Evidence paths with SHA-256 from evidence/manifest.jsonl, screenshots to
attach, and references (CWE, OWASP, vendor docs). Do not attach raw evidence
containing other users' data. -->

| Attachment | Evidence path | SHA-256 |
|---|---|---|

## Impact

<!-- Concrete, from finding.impact: what an attacker can do, to whom, at what
scale, with what prerequisites. One paragraph. No hypothetical chains that
were not demonstrated. -->

## Remediation (optional on HackerOne, always included here)

<!-- finding.remediation.summary and the diff or config block if one exists.
Programs rate reports higher when the fix is clear. -->

## Internal notes (not submitted)

- Finding: `findings/{{id}}.json`, verdict: `verifications/{{id}}.json`
- Engagement: {{engagement.id}}, policy: {{roe.document_ref}}
- Submitted at: / Report id: / Triage state:
