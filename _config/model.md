# Model configuration

The underlying model is a **replaceable component**. Playbooks, queries, criteria and
guardrails live in files, not in the model — changing the model does not change the process.

## Current model
- The connected model is assumed authorized for this data. No pseudonymization step for now.

## Changing the model
1. Update this file.
2. Re-validate against the known-outcome test set (project milestone M3) before production.
   Model-independence removes the rewrite, not the re-validation.
