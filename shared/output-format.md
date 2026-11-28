# Output format (shared, fixed)

Every triage report, verdict, and proposal uses this structure. Keep it identical across
rules so analysts read it at a glance and results are comparable.

## Triage report (stage 02) and Verdict (stage 03)
```markdown
---
alert_id: <id>
rule: <rule name/id>
stage: <triage | verdict>
agent_version: <git tag/commit — filled by the harness>
generated: <ISO8601>
---

# <Verdict or "Triage"> — <alert_id>

**Verdict:** TRUE POSITIVE | FALSE POSITIVE | ESCALATION
**Confidence:** high | medium | low
**MITRE:** <technique id if applicable>

## Evidence
- <fact> (event ID <n>, source <x>, account <y>, time <t>)
- <fact> ...
Cite event IDs. State facts from query results only. Do not paraphrase alert text as fact.

## Reasoning
<How the evidence maps to the playbook's criteria. Note any uncertainty explicitly.>
```

## Analyst proposal (stage 04)
```markdown
---
alert_id: <id>
rule: <rule name/id>
agent_version: <...>
generated: <ISO8601>
---

# Proposal — <alert_id>

**Verdict:** ...
**Confidence:** ...

## Why
<2–4 lines, evidence-based.>

## Evidence
- <cited, with event IDs>

## Recommended action (NOT executed)
Recommended: <e.g. "route to T2", "ask IT to disable account via standard process">.
> The agent takes no action. A human decides and acts.
```

## Telegram message (autonomous mode)
There is no separate Telegram format. The Telegram message is the **Analyst proposal** file of
each triaged alert (`stages/04-handoff/output/<alert-id>-proposal.md`, format above), copied
verbatim: same frontmatter, headings, evidence and reasoning, nothing added, removed or
reworded. Several alerts → the files in alert order, separated by a line `-----`.
Failed alerts listed by the harness → one line each after the proposals:
`[TRIAGE FAILED] <alert-id> — raw alert kept in stages/01-intake/input/failed/`.
