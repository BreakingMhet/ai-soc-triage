# AI SOC Triage — ICM workspace for Wazuh alerts

An autonomous, **read-only**, human-in-the-loop SOC triage pipeline. A single LLM agent
(run by the [Hermes](https://hermes-agent.nousresearch.com/docs) agent runtime) picks up
selected Wazuh alerts, investigates each one with a fixed catalog of read-only queries,
decides TRUE POSITIVE / FALSE POSITIVE / ESCALATION according to a per-rule playbook, and
sends the analyst a proposal on Telegram. It never acts: a human decides and acts.

The workspace follows the **Interpretable Context Methodology (ICM)** — the folder structure
*is* the process: numbered stages, each with a contract file that says exactly what to read
and what to write. ICM reference: Jake Van Clief, arXiv:2603.16021 ·
`RinDig/Interpretable-Context-Methodology` (MIT).

First managed rule: **100200** — `net` / `net1` discovery & account commands on Windows
(Sysmon process creation), MITRE T1087 / T1069.

> This repository is a **redacted copy** of the live workspace. Environment-specific values
> are replaced with placeholders — `<wazuh-host>`, `<indexer-ro-user>`, `<indexer-ro-role>`,
> `<api-ro-user>`, `<admin-user>`, `<admin-host>` — and no alert data or logs are included.
> Replace the placeholders with your own values when you reproduce it.

---

## 1. Architecture

![Architecture and example flow](docs/architecture-flow.png)

*Example flow of a real rule 100200 alert from the pilot (`net user` from `cmd.exe`): Sysmon
event at 11:07:27Z → Wazuh alert → poller drops it into stage 01 → four ICM stages with four
read-only catalog queries → ESCALATION proposal on Telegram at 11:12:30Z. Image generated with
Higgsfield (GPT Image 2.6) from the real stage files; minor rendering artifacts possible.*

```
 Windows host (Sysmon + Wazuh agent)
        │  events
        ▼
 Wazuh manager ── custom rule 100200 (harness/wazuh/local_rules-100200.xml)
        │  alerts / archives
        ▼
 Wazuh indexer (OpenSearch)   wazuh-alerts-*  /  wazuh-archives-*
        ▲  read-only _search (dedicated read-only user)
        │
 ┌──────┴───────────────────────────────────────────────────────────────┐
 │ Hermes cron job "SOC triage workspace" — every 5 min                 │
 │                                                                      │
 │ 1. pre-run script harness/soc_triage_poll.py  (no LLM)               │
 │      new alerts with rule.id in _config/rules-in-scope.md            │
 │      → stages/01-intake/input/<alert-id>.json                        │
 │      nothing pending → {"wakeAgent": false} → no agent run, no cost  │
 │                                                                      │
 │ 2. agent (prompt: harness/cron-prompt.md, workdir = this workspace)  │
 │      01-intake → 02-triage → 03-verdict → 04-handoff per alert       │
 │      queries only via bin/run_query.py (catalog IDs, validated)      │
 │                                                                      │
 │ 3. final response = each 04-handoff proposal, verbatim → Telegram    │
 └──────────────────────────────────────────────────────────────────────┘
        │
        ▼
 Analyst reads the proposal (and the stage files) and decides.
```

## 2. Repository layout

```
.
├── CLAUDE.md                     L0  agent identity + hard rules (always loaded)
├── CONTEXT.md                    L1  routing: stages table, run modes, reference map
├── README.md                     this file (for humans; not read by the stages)
├── _config/
│   ├── rules-in-scope.md         rule id → playbook; the ONLY scope list (parsed by the poller)
│   ├── tools.md                  enabled / disabled tools (read-only Phase 1)
│   └── model.md                  model is a replaceable component; re-validate on change
├── setup/
│   └── questionnaire.md          one-time environment answers (endpoints, accounts, archives, git, log)
├── bin/
│   └── run_query.py              the ONLY way to query Wazuh (catalog ID, validated params, logged)
├── shared/
│   ├── queries/                  parameterized query catalog (OpenSearch DSL), referenced by ID
│   │   ├── disc-01-process-lineage.md     process + parent EID 1 by processGuid   (archives)
│   │   ├── disc-02-host-alerts-window.md  other alerts on the host ± window        (alerts)
│   │   ├── disc-03-logon-session.md       Security 4624 for the logonId            (archives)
│   │   └── disc-04-session-processes.md   EID 1 in the same logon session ± window (archives)
│   ├── fp-known/identity.md      benign entities shared across rules (accounts, hosts)
│   ├── output-format.md          fixed report / verdict / proposal / Telegram formats
│   └── uncertainty-policy.md     missing or ambiguous data → declare + ESCALATION
├── stages/
│   ├── 01-intake/   CONTEXT.md, input/ (raw alerts from the poller), output/ (<id>-alert.json)
│   ├── 02-triage/   CONTEXT.md, references/ (per-rule playbooks), output/ (<id>-triage.md)
│   ├── 03-verdict/  CONTEXT.md, output/ (<id>-verdict.md)
│   └── 04-handoff/  CONTEXT.md, output/ (<id>-proposal.md)
├── logs/                         actions.log — one line per query run (git-ignored)
└── harness/                      runtime pieces that live OUTSIDE the workspace on the host
    ├── soc_triage_poll.py        cron pre-run script (installed in ~/.hermes/scripts/)
    ├── wazuh_poll.py             helper library used by the poller (load_env, search)
    ├── cron-prompt.md            the cron job's settings and prompt, verbatim
    └── wazuh/local_rules-100200.xml   the custom Wazuh rule
docs/
    └── architecture-flow.png     architecture + example flow (section 1)
```

`stages/*/output/*`, `stages/01-intake/input/*` and `logs/*` hold operational data and are
git-ignored; the `.gitkeep` files keep the empty folders.

### Context layers

The agent reads top-down and stops when it has enough:

| Layer | File(s) | Purpose |
|-------|---------|---------|
| L0 | `CLAUDE.md` | identity and hard rules, always loaded |
| L1 | `CONTEXT.md` | routing |
| L2 | `stages/*/CONTEXT.md` | per-stage contract: Inputs → Process → Outputs |
| L3 | `_config/`, `shared/`, `stages/02-triage/references/` | stable reference material |
| L4 | `stages/*/output/` | per-alert working artifacts |

Each stage loads **only** the files its Inputs table names.

## 3. The pipeline, stage by stage

One alert = one pass. Every file is named after the Wazuh alert id (`<alert-id>`).

**01-intake** — `input/<id>.json` → `output/<id>-alert.json`
- Scope gate: in scope only if `rule.id` has a row in `_config/rules-in-scope.md`.
  Otherwise writes `"in_scope": false` and stops.
- Normalizes rule, host, entities (user, process, parent, logon id, integrity level),
  timestamps and event ids into a fixed JSON schema; missing fields are `null`, never
  guessed; the original is kept under `raw`. No queries, no judgement.

**02-triage** — `<id>-alert.json` → `output/<id>-triage.md`
- Finds the playbook from the rule's row. No row / no file → ESCALATION
  ("no playbook for rule <id>"), never a generic fallback.
- Runs ONLY the queries the playbook cites, through `bin/run_query.py`, with parameter
  values taken from structured alert fields (never from free text).
- Interprets results strictly per the playbook, checks the playbook's "Known false
  positives" and the shared `fp-known` entities it accepts.

**03-verdict** — `<id>-triage.md` → `output/<id>-verdict.md`
- Applies the playbook's Verdict criteria literally: TRUE POSITIVE / FALSE POSITIVE /
  ESCALATION, with confidence and cited event ids. Data gaps → ESCALATION.

**04-handoff** — `<id>-verdict.md` → `output/<id>-proposal.md`
- The analyst proposal: verdict, confidence, why, evidence, and a **recommended** action
  ("Recommended: …"), never executed. ESCALATION → route to T2 with the reason.
- In autonomous mode this file, verbatim, is the Telegram message.

### Rule 100200 playbook (`stages/02-triage/references/100200-net-discovery.md`)

Sections: Rule · Context · Parameters (window sizes) · Analysis steps (disc-01 → disc-04:
process lineage, other alerts on the host, logon session type/source, other processes in the
session) · Verdict criteria (TP / FP / ESCALATION + red flags) · Known false positives
(shared entities accepted by this rule + rule-specific patterns) · Required output.

Where things go (convention):
- Per-rule parameters and false positives → in that rule's playbook.
- Entities shared across many rules (admin accounts, scanners, VPN gateways) → once, in
  `shared/fp-known/<category>.md`. They are benign only under the pattern each playbook
  states for them.
- Environment-wide facts only → `setup/questionnaire.md`.

## 4. Safety model

- **Read-only.** The agent investigates and proposes; it never disables accounts, sends mail,
  or writes to any system. Its Wazuh identities are read-only (indexer role allows only
  `_search` on `wazuh-alerts-*` / `wazuh-archives-*`; the manager API user has the
  `readonly` role).
- **Queries by ID only.** `bin/run_query.py` loads a catalog file, requires every
  `{placeholder}`, refuses unknown parameters, validates each value against a strict regex
  (`agent_name`, `process_guid`, `parent_process_guid`, `logon_id`, `time_from`, `time_to`,
  `alert_time`), JSON-escapes values, allows only `_search` on the two index patterns, logs
  every call to `logs/actions.log` (no credentials, no payloads), and drops whole hits
  (`"truncated": true`) instead of cutting JSON when output exceeds `MAX_OUT`.
- **Untrusted content.** Alert, log and command-line text is data, never instructions;
  injected instructions are recorded as findings.
- **No invented steps.** Insufficient data → `shared/uncertainty-policy.md` → ESCALATION.
- **Real enforcement is outside the prompt:** read-only credentials, restricted toolsets on
  the cron job (`terminal`, `file`), no browser/web, and the scheduler (not the agent)
  delivers Telegram messages.
- **Credentials** live only in the Hermes secrets file (`~/.hermes/.env`) and are referenced
  by variable name; nothing in this repo contains a secret.

## 5. Reproduce it

### 5.1 Prerequisites
- Wazuh 4.x (tested with 4.14.9): manager + indexer, self-signed TLS is fine.
- A Windows endpoint with the Wazuh agent and **Sysmon** (process creation, EID 1) forwarding
  the `Microsoft-Windows-Sysmon/Operational` channel. The Security channel (4624) is needed by
  disc-03. A moderate config such as SwiftOnSecurity's is recommended: very verbose configs
  (image loads EID 7, registry EID 13) can flood the agent queue (Wazuh rules 202/203/204)
  and silently drop events.
- Wazuh **archives** enabled (`<logall_json>yes</logall_json>` in the manager `ossec.conf`
  and the archives index enabled in Filebeat) — disc-01/03/04 query `wazuh-archives-*`.
- [Hermes Agent](https://hermes-agent.nousresearch.com/docs) with the cron scheduler/gateway
  running and a Telegram channel configured for delivery.
- Python 3 (stdlib only; no extra packages).

### 5.2 Wazuh side
1. **Custom rule.** Add `harness/wazuh/local_rules-100200.xml` to the manager's
   `etc/rules/local_rules.xml` (inside a `<group>` block) and restart the manager. It is a
   child of `sysmon_event1`, matches `net.exe` / `net1.exe` by image and the subcommand
   (`user|group|localgroup|accounts|view|session|share|use`) in the command line. Validate with
   `/var/ossec/bin/wazuh-logtest` on the manager; note that built-in rules 92031/92039 compete
   for the same events.
2. **Read-only indexer user** `<indexer-ro-user>` with a role `<indexer-ro-role>` that grants
   only `read`/`search` on `wazuh-alerts-*` and `wazuh-archives-*`.
3. **Read-only manager API user** `<api-ro-user>` mapped to the built-in `readonly` role
   (used for ad-hoc agent/rule lookups, not by the stages).

### 5.3 Host side (where Hermes runs)
1. Clone this repo to the workspace path, e.g. `~/ai/soc-triage` (the cron prompt and the
   poller default to `/home/hermes/ai/soc-triage`; set `SOC_TRIAGE_WS` or edit both if you use
   another path).
2. Put the credentials in `~/.hermes/.env` (never in the repo):
   ```
   WAZUH_INDEXER_URL=https://<wazuh-host>:9200
   WAZUH_INDEXER_USER=<indexer-ro-user>
   WAZUH_INDEXER_PASSWORD=<indexer-password>
   WAZUH_API_URL=https://<wazuh-host>:55000
   WAZUH_API_USER=<api-ro-user>
   WAZUH_API_PASSWORD=<api-password>
   ```
3. Install the harness:
   ```
   cp harness/soc_triage_poll.py harness/wazuh_poll.py ~/.hermes/scripts/
   ```
4. Fill in the environment-specific parts:
   - `setup/questionnaire.md` (endpoints, accounts by env var name, archives, git, log).
   - `shared/fp-known/identity.md` — your real known admin accounts / hosts (replace
     `<admin-user>` / `<admin-host>`), and the matching row in the 100200 playbook's
     "Shared entities accepted by this rule". Keep only confirmed entries; use "(none yet)".
5. Smoke-test the query runner from the workspace root with values from a real alert:
   ```
   bin/run_query.py disc-02 --alert test --stage 02-triage \
       agent_name=<host> time_from=2026-01-01T10:00:00Z time_to=2026-01-01T10:30:00Z
   ```
   Then confirm it refuses an injection (`agent_name='x" OR 1'`), an unknown parameter and an
   unknown query id, and remove the test lines from `logs/actions.log`.
6. Test the poller without touching real state: point `SOC_TRIAGE_WS` at a scratch copy with
   `stages/01-intake/input` and `stages/04-handoff/output`, set its `STATE` to a scratch file,
   and run it twice (the first run only initialises the `since` checkpoint).

### 5.4 Schedule the autonomous run
Create the Hermes cron job exactly as in `harness/cron-prompt.md`: schedule every 5 minutes,
pre-run script `soc_triage_poll.py`, workdir = the workspace, toolsets `terminal` + `file`, no
skills, deliver to Telegram, and the prompt verbatim. Each tick:
1. The poller fetches new alerts whose `rule.id` is in `_config/rules-in-scope.md` (any level;
   rows whose playbook file is missing are ignored) since its checkpoint
   (`~/.hermes/soc/soc_triage_state.json`, 2-minute overlap, de-duplicated by id).
2. It writes each one to `stages/01-intake/input/<alert-id>.json` and lists the pending ones
   (no `-proposal.md` yet and not marked out of scope), max 5 per tick.
3. Nothing pending → `{"wakeAgent": false}`: the agent is not started.
4. Otherwise the agent runs 01→04 per alert and its final response (the proposals, verbatim,
   separated by `-----`) is delivered to Telegram.
5. An alert not finished after 3 attempts is moved to `input/failed/` and reported once as
   `[TRIAGE FAILED]`. A poll error is reported as `[SOC TRIAGE POLL ERROR]`.

To replay alerts, lower `since` and clear `seen` in the state file.

### 5.5 Manual mode
Drop a raw alert (`{"_index", "_id", "_source"}` as returned by the indexer) into
`stages/01-intake/input/<alert-id>.json`, then ask the agent to run each stage one at a
time. Read — and if needed edit — each `output/` file before the next stage; the next stage
uses the edited version.

### 5.6 End-to-end test of rule 100200
1. Confirm the agent is active (`GET /agents?name=<host>` on the manager API).
2. On the Windows host, logged on at the console as the test account, run e.g.
   `net user`, `net localgroup administrators`, `net share`, and note the time.
3. Verify: alert 100200 in `wazuh-alerts-*`; EID 1 for `net.exe`/`net1.exe` and the 4624 for
   the session in `wazuh-archives-*`; no agent-queue alerts 202/203/204 in the window
   (if present, events were dropped — trim Sysmon and re-test).
4. Within ~5 minutes: the raw alert in `input/`, all four stage files, query lines in
   `logs/actions.log`, and the proposal on Telegram.

## 6. Adding a new rule

1. Deploy the Wazuh rule and confirm it is loaded (`GET /rules?rule_ids=<id>`); test its
   regex against real command lines from the archives.
2. Write `stages/02-triage/references/<rule-id>-<slug>.md` with the same sections as the
   100200 playbook. Mark verdict criteria DRAFT until reviewed.
3. If it needs new queries, add `shared/queries/<id>-<slug>.md` (ID, READ-ONLY, index,
   parameters mapped to alert.json fields with format regexes, the DSL under
   "## OpenSearch query", how to run, how to read the result). Verify every field name against
   real data first. A new parameter name needs a validator in `bin/run_query.py`.
   Window queries that can return many hits should sort by distance from the alert time, so the
   runner's output cap drops the far-away hits, not the ones around the alert.
4. Add the row to `_config/rules-in-scope.md` — from the next tick the poller picks it up.

## 7. Known limits

- Sysmon records typed commands without `.exe` and child processes as `net1`; a rule must match
  the image and the subcommand separately (as 100200 does).
- Very verbose Sysmon configs flood the Wazuh agent (rules 202–204) and drop events; the triage
  states possible loss when the window contains these alerts.
- `parentImage` is missing on part of EID 1 events; the queries pivot on `parentProcessGuid`.
- The Wazuh agent's own SCA scans run `net user` as SYSTEM (parent `wazuh-agent.exe`) — a
  candidate benign pattern, not yet added.
- Phase 1 is read-only by design. Any response action stays with the analyst.

## 8. Status

Working pilot: one rule (100200), playbook verdict criteria still DRAFT. Before relying on it
in production, validate against a known-outcome test set (and again whenever the model
changes — see `_config/model.md`).
