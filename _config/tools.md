# Tool configuration (read-only Phase 1)

The agent is granted ONLY read-only capabilities. This file documents the intended set; the
real enforcement is the identity's permissions and network egress outside this workspace.

## Enabled (read-only)
- **Wazuh indexer search** — ONLY through `bin/run_query.py <query-id>`: catalog queries by
  ID, validated parameters, `_search` on `wazuh-alerts-*` / `wazuh-archives-*` only, every
  call logged to `logs/actions.log`. Identity: `<indexer-ro-user>` (read-only role).
- **Terminal** — only to run `bin/run_query.py`. No other commands against Wazuh or any
  other system; no `curl` written by the agent.
- **File read/write inside this workspace** — writes to stage `output/` folders only
  (plus reading inputs, playbooks and shared references).
- No directory (AD/Entra) is connected for now.

## Delivery (not an agent tool)
- The Telegram message (each alert's stage-04 proposal file, verbatim) is the cron run's final response, delivered by the Hermes scheduler.
  The agent does not send messages itself and never chooses recipients.

## Disabled (must NOT be used in Phase 1)
- Browser automation, web access.
- Message sending by the agent (email, chat).
- Any write to Wazuh, the hosts, or any external system.
- Any directory/account WRITE scope (disable/enable user, reset password).

## Principle
Every enabled tool is attack surface. If the agent is manipulated by injected content, it
can at most read within scope — it cannot act. The folder structure (ICM) shapes what the
agent does; this config + identity permissions + network limit what it *can* do.
