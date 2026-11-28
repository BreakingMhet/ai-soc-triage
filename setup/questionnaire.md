# Setup questionnaire (one-time)

Answer once to configure the workspace ("configure the factory, not the product"). Your
answers populate `_config/`. Only environment-wide facts belong here.

> Rule-specific parameters and false positives do NOT belong here: they live in each rule's
> playbook (`stages/02-triage/references/<rule>.md`, sections "Parameters" and "Known false
> positives"). Benign entities shared across rules (admin accounts, VPN gateways, scanners)
> live in `shared/fp-known/<category>.md`.

Last reviewed: 2026-11-27

## Environment
1. SIEM/platform in use for triage queries: **Wazuh 4.14.9** (indexer + manager).

2. Wazuh endpoints and read-only accounts (self-signed TLS on both):
   - Indexer: `https://<wazuh-host>:9200` — user `<indexer-ro-user>`, role `<indexer-ro-role>`.
     Read on `wazuh-alerts-*` and `wazuh-archives-*`, `_search` only (cannot call `_cat/*`).
   - Manager API: `https://<wazuh-host>:55000` — user `<api-ro-user>`, `readonly` role
     (agent/rule lookups only).
   - Credentials: NOT stored here. Referenced by env var name only:
     `WAZUH_INDEXER_URL/USER/PASSWORD`, `WAZUH_API_URL/USER/PASSWORD` (Hermes secrets file).

   Archives (`logall_json`): **enabled**; `wazuh-archives-*` holds data from 2026-11-06.
   The monitored host is currently offline (operator-controlled), so no new events arrive
   until it is back online. Gaps in archives while it is down are expected, not a fault.

3. Directory for entity enrichment (Entra/AD): **none for now.** Hosts use local accounts
   only; no directory lookup is available. Known local accounts that matter for triage are
   recorded as shared entities in `shared/fp-known/identity.md` (e.g. `<admin-user>`).

## Governance
4. Git remote / commit signing: a **redacted copy** of this workspace (placeholders instead
   of hosts, accounts and IPs; no alert data, no logs) is published to a private GitHub
   repo by `~/.hermes/scripts/soc/publish_public.py`. The live workspace itself is not a
   git repo. No GPG signing.

5. Agent action log: **local file** `logs/actions.log` in this workspace (git-ignored).
   One line per action per run: timestamp, stage, alert-id, query ID + parameters, result
   count. Never log credentials or full raw event payloads.
