# CONTEXT.md — Layer 1 (task routing)

This workspace triages a single SOC alert through four sequential stages. One alert = one
pass. Every file a stage writes is named after the alert: `<alert-id>-*.`

## Scope
Only Wazuh alerts whose `rule.id` is listed in **`_config/rules-in-scope.md`** (the single
source of truth: rule id → playbook). Anything else is recorded as out of scope at intake
and not triaged.

## Stages (run in order)
| # | Stage | Job | Reads | Writes |
|---|-------|-----|-------|--------|
| 01 | intake | Scope gate; normalize the raw alert | `stages/01-intake/input/<alert-id>.json` | `stages/01-intake/output/<alert-id>-alert.json` |
| 02 | triage | Select the rule's playbook; run read-only queries; interpret | `01-intake/output/<alert-id>-alert.json` + playbook + queries | `stages/02-triage/output/<alert-id>-triage.md` |
| 03 | verdict | Apply verdict criteria → TP / FP / escalation | `02-triage/output/<alert-id>-triage.md` | `stages/03-verdict/output/<alert-id>-verdict.md` |
| 04 | handoff | Build the proposal for the analyst (no action taken) | `03-verdict/output/<alert-id>-verdict.md` | `stages/04-handoff/output/<alert-id>-proposal.md` |

## How to run
1. Read `CLAUDE.md` (Layer 0) — already loaded.
2. Enter a stage: read its `CONTEXT.md` (Layer 2) and follow its Inputs → Process → Outputs.
3. Load only what the Inputs table names. Stop when the stage's output is written.

## Run modes
- **Autonomous (default, cron every 5 min).** The harness (`~/.hermes/scripts/soc_triage_poll.py`)
  drops each new in-scope alert (rule id listed in `_config/rules-in-scope.md`) as `stages/01-intake/input/<alert-id>.json` and lists the
  pending ones. For each pending alert, run 01 → 02 → 03 → 04 back to back, with no pause
  between stages. An alert is done when its `-proposal.md` exists (or intake marked it out
  of scope). The run's final response is the Telegram message = each alert's stage-04
  proposal file copied verbatim (see `shared/output-format.md`, "Telegram message"); the
  scheduler delivers it — the agent itself sends nothing. The human reviews the files afterwards.
- **Manual.** Same stages, one at a time; a human may edit any output file before the next
  stage runs, and the next stage uses the edited version.

## Reference material (Layer 3, loaded selectively per stage)
- `_config/rules-in-scope.md` — the managed rules: rule id → playbook.
- `_config/` — model in use, enabled (read-only) tools.
- `bin/run_query.py` — the only way to run a catalog query (validated, read-only, logged).
- `shared/queries/` — the parameterized query catalog, referenced by ID.
- `shared/output-format.md` — the fixed report and Telegram formats.
- `shared/uncertainty-policy.md` — what to do when data is insufficient.
- `shared/fp-known/` — shared benign entities, by category.
- `stages/02-triage/references/` — the per-rule playbooks.
- `logs/actions.log` — one line per query run (written by `bin/run_query.py`).

## Rules with a playbook
See `_config/rules-in-scope.md` (the only list; not duplicated here).
