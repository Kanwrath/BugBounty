# Timeline: TEMPLATE

One line per event. Append only; never rewrite history. Format:

`<ISO 8601 with offset> | <actor: agent name or operator> | <event> | <artifact path or evidence path>`

Engagement events (task created, gate raised, handoff) and reconstructed
incident events (from SOC and IR) share this file; prefix reconstructed
events with `[incident]` so report-writer can separate them.

## Events

- 2026-01-01T00:00:00+00:00 | operator | engagement created from template | scope.yaml
