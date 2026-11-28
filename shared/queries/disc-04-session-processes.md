# Query: disc-04 — Processes run in the same logon session around the alert

- **ID:** disc-04
- **Type:** READ-ONLY
- **Target:** Wazuh indexer (OpenSearch API), index `wazuh-archives-*`
- **Parameters:**
  - `{agent_name}` ← `host.agent_name`
  - `{logon_id}` ← `entities.logon_id` — must match `^0x[0-9A-Fa-f]+$`
  - `{alert_time}` ← `time.first_seen` (ISO8601 UTC, e.g. `2026-11-28T11:07:27.601Z`)
  - `{time_from}` / `{time_to}` ← alert time minus / plus the playbook's `context_window`
- **Returns:** the Sysmon EID 1 process creations in that logon session in the window,
  **closest to the alert first** (max 200): what the user ran right before and after the
  alerted command. Hashes are not included (disc-01 has them for the alerted process).

## OpenSearch query (DSL)
`POST wazuh-archives-*/_search`
```json
{
  "size": 200,
  "sort": [
    { "_script": {
        "type": "number", "order": "asc",
        "script": {
          "lang": "painless",
          "source": "Math.abs(doc['@timestamp'].value.toInstant().toEpochMilli() - ZonedDateTime.parse(params.t).toInstant().toEpochMilli())",
          "params": { "t": "{alert_time}" }
        } } },
    { "@timestamp": { "order": "asc" } }
  ],
  "query": {
    "bool": {
      "filter": [
        { "term":  { "agent.name": "{agent_name}" } },
        { "term":  { "data.win.system.eventID": "1" } },
        { "term":  { "data.win.eventdata.logonId": "{logon_id}" } },
        { "range": { "@timestamp": { "gte": "{time_from}", "lte": "{time_to}" } } }
      ]
    }
  },
  "_source": [ "@timestamp", "data.win.system.eventRecordID",
    "data.win.eventdata.image", "data.win.eventdata.commandLine",
    "data.win.eventdata.user", "data.win.eventdata.integrityLevel",
    "data.win.eventdata.processGuid", "data.win.eventdata.parentProcessGuid",
    "data.win.eventdata.parentImage" ]
}
```

## How to run (read-only, the only allowed way)
```bash
bin/run_query.py disc-04 --alert <alert-id> --stage 02-triage agent_name=<value> logon_id=<value> alert_time=<value> time_from=<value> time_to=<value>
```
The runner validates every parameter format, allows only `_search` on
`wazuh-alerts-*` / `wazuh-archives-*`, and logs the call to `logs/actions.log`.

## Reading the result
- Hits come ordered by distance from the alert, not by time: re-order them by `@timestamp`
  to build the session timeline (what started the shell, what ran right before/after the
  discovery command: more discovery, downloads, new users, archive/exfil tools, scripting).
- If the runner sets `"truncated": true`, the dropped hits are the ones FARTHEST from the
  alert; state the time range actually covered (earliest and latest returned `@timestamp`).
- `hits.total` above 200 → only the 200 closest were returned; say so.
- `0x3e7` (SYSTEM) sessions are very noisy: if the alerted process ran as SYSTEM, report
  only processes sharing the alerted process's parent chain (from disc-01).
