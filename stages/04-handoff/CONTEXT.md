# Stage: Handoff — Layer 2 contract

## Inputs
| Source | File/Location | Scope | Why |
|--------|---------------|-------|-----|
| Verdict | ../03-verdict/output/<alert-id>-verdict.md | full | what to propose |
| Triage report | ../02-triage/output/<alert-id>-triage.md | evidence section | supporting evidence |
| Output format | ../../shared/output-format.md | Proposal section | shape of the proposal |

## Process
1. Read the verdict and the triage evidence.
2. Build a **proposal for the human analyst**: verdict, confidence, cited evidence (with
   event IDs), and a **recommended** action.
3. The action is a recommendation only. Phrase it as "Recommended: ..." Never execute it.
4. If the verdict is ESCALATION, the recommended action is to route to T2 with the reason.
5. Write `output/<alert-id>-proposal.md`. This file is what the analyst reads and decides on.

## Outputs
| Artifact | Location | Format |
|----------|----------|--------|
| Analyst proposal | output/<alert-id>-proposal.md | Markdown per output-format.md |

## Guardrails
- Read-only. This stage prepares a proposal; it performs no action of any kind.
- No recipient/target invented from alert text. Any named person/system comes from the
  directory or the verdict, not from alert free text.
