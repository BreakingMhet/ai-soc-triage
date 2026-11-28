# Uncertainty policy (shared)

When the data does not let you decide confidently, you **declare the uncertainty and
escalate**. You never invent evidence or force a verdict to look decisive.

## Apply this when
- A required query returns no data, errors, or times out.
- Results are incomplete (missing fields, partial time coverage).
- Results are contradictory (e.g. directory vs HR CSV disagree).
- The alert references entities you cannot resolve in the directory.
- Confidence would be "low" under the playbook's criteria.

## What to do
1. Set **Verdict: ESCALATION**.
2. Set **Confidence: low**.
3. In Reasoning, state exactly what is missing or contradictory and which query/source was
   affected.
4. Recommend routing to T2 with that gap named, so a human resolves it quickly.

## What NOT to do
- Do not guess a value to complete the picture.
- Do not treat "no result" as "benign" unless the playbook explicitly says so.
- Do not raise confidence to avoid escalating.
