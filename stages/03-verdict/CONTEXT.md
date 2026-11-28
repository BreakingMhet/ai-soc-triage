# Stage: Verdict — Layer 2 contract

## Inputs
| Source | File/Location | Scope | Why |
|--------|---------------|-------|-----|
| Triage report | ../02-triage/output/<alert-id>-triage.md | full | the evidence to judge |
| Rule playbook | the path in the alert's row of ../../_config/rules-in-scope.md | Verdict criteria section | the decision rule |
| Uncertainty policy | ../../shared/uncertainty-policy.md | full | when to escalate instead of deciding |

## Process
1. Read the triage report.
2. Apply the playbook's **Verdict criteria** literally: TRUE POSITIVE / FALSE POSITIVE /
   ESCALATION.
3. If the triage report flagged insufficient or ambiguous data, the verdict is ESCALATION
   with the reason stated — do not force a TP/FP.
4. State the confidence level and cite the specific evidence (with event IDs) that drives
   the verdict.
5. Write `output/<alert-id>-verdict.md`.

## Outputs
| Artifact | Location | Format |
|----------|----------|--------|
| Verdict | output/<alert-id>-verdict.md | Markdown: verdict, confidence, cited evidence, rationale |

## Guardrails
- Read-only. No action proposed or taken here; this stage only decides the classification.
- The verdict rests only on evidence in the triage report, not on new assumptions.
