# evidence/

Raw outputs, captures, and exports that findings cite. Register every file:

```bash
python ../../scripts/evidence.py add <file> --agent <agent> --note "<what it shows>"
python ../../scripts/evidence.py verify
```

`manifest.jsonl` holds one record per file: path, sha256, size, added_at,
agent, note. Request sets live in `sets/`, recorded flows in `flows/`,
saved bundles in `bundles/`, and replay runs in their own directories
(`authz/`, `verify-<finding>/`, `retest-<finding>/`). Redact credentials
and other users' data before a file is written here.

This directory is gitignored everywhere except this template.
