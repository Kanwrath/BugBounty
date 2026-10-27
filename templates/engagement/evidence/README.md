# evidence/

Raw outputs, captures, and exports that findings cite. Register every file:

```bash
python ../../scripts/evidence.py add <file> --agent <agent> --note "<what it shows>"
python ../../scripts/evidence.py verify
```

`manifest.jsonl` holds one record per file: path, sha256, size, added_at,
agent, note. `custody.md` (incident-responder) tracks chain of custody for
forensic artefacts. Memory and disk images do not belong here; store them
on the engagement's evidence volume and record the location and hash.

This directory is gitignored everywhere except this template.
