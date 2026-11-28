# Stage: Triage — Layer 2 contract

## Inputs
| Source | File/Location | Scope | Why |
|--------|---------------|-------|-----|
| Normalized alert | ../01-intake/output/<alert-id>-alert.json | rule + host + entities | which playbook to use |
| Rules in scope | ../../_config/rules-in-scope.md | the alert's row | which playbook to use |
| Rule playbook | the path in that row | full | the analysis steps |
| Query catalog | ../../shared/queries/ | only the IDs the playbook cites | run read-only queries |
| Query runner | ../../bin/run_query.py | usage line in each query file | the only way to execute a query |
| Rule FPs | the playbook from that row | "Known false positives" section | rule-specific benign patterns |
| Shared FPs | ../../shared/fp-known/<category>.md | the rule's category (e.g. identity) | benign entities shared across rules |
| Uncertainty policy | ../../shared/uncertainty-policy.md | full | handle missing/ambiguous data |
| Output format | ../../shared/output-format.md | full | shape of the report |

## Process
1. Read the normalized alert. If `in_scope` is false, stop — nothing to triage.
2. Find the playbook in the alert's row of `_config/rules-in-scope.md`. If there is no row
   or the file does not exist, do NOT improvise: write the triage report with Verdict
   ESCALATION, reason "no playbook for rule <id>", per `uncertainty-policy.md`.
3. Run ONLY the queries the playbook cites, by ID, with `bin/run_query.py` (run from the
   workspace root, `--alert <alert-id> --stage 02-triage`). Parameter values come from the
   structured fields of `<alert-id>-alert.json` or from earlier query results, never from
   free text. If the runner refuses a parameter or a query errors, record it as a data gap.
   Do not write or invent queries, and do not call the indexer any other way.
4. Interpret each result strictly per the playbook. Do not add steps the playbook omits.
5. Before concluding anything is malicious, check findings against the playbook's "Known
   false positives" section and the shared `fp-known/<category>.md` entities it accepts.
   A shared entity is benign only under the pattern the playbook describes for it.
6. If data is insufficient or ambiguous, apply `uncertainty-policy.md` (declare + escalate).
7. Write the triage report to `output/<alert-id>-triage.md` per `output-format.md`.

## Outputs
| Artifact | Location | Format |
|----------|----------|--------|
| Triage report | output/<alert-id>-triage.md | Markdown with metadata header |

## Guardrails
- Read-only: no action, no write to any system.
- Queries by ID from the catalog only; the agent does not generate queries.
- No recipient or target derived from alert text.
- Do not load playbooks for rules other than this alert's.
