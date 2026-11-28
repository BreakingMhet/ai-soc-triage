# Rules in scope (single source of truth)

Only alerts whose `rule.id` is listed here are fetched by the harness and triaged. A rule is
managed when, and only when, it has a row here AND its playbook exists.

To add a rule: write its playbook in `stages/02-triage/references/`, then add a row.
To stop managing a rule: remove its row (the playbook can stay).

| Rule id | Playbook | Notes |
|---------|----------|-------|
| 100200 | stages/02-triage/references/100200-net-discovery.md | Custom rule (local_rules.xml), net / net1 discovery & account commands. Playbook DRAFT. |

> Format is parsed by `~/.hermes/scripts/soc_triage_poll.py`: one rule per table row, rule id
> in the first column (digits only), playbook path in the second. Keep it that way.
