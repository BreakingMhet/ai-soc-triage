# Query: disc-03 — Logon session behind the process

- **ID:** disc-03
- **Type:** READ-ONLY
- **Target:** Wazuh indexer (OpenSearch API), index `wazuh-archives-*`
- **Parameters:**
  - `{agent_name}` ← `host.agent_name`
  - `{logon_id}` ← `entities.logon_id` — must match `^0x[0-9A-Fa-f]+$`
- **Returns:** the Windows Security 4624 (successful logon) event(s) that created the logon
  session the process ran in: logon type, account, source, logon process, elevation.

## OpenSearch query (DSL)
`POST wazuh-archives-*/_search`
```json
{
  "size": 5,
  "sort": [ { "@timestamp": { "order": "desc" } } ],
  "query": {
    "bool": {
      "filter": [
        { "term": { "agent.name": "{agent_name}" } },
        { "term": { "data.win.system.eventID": "4624" } },
        { "term": { "data.win.eventdata.targetLogonId": "{logon_id}" } }
      ]
    }
  },
  "_source": [ "@timestamp", "data.win.system.eventRecordID",
    "data.win.eventdata.targetUserName", "data.win.eventdata.targetDomainName",
    "data.win.eventdata.logonType", "data.win.eventdata.ipAddress",
    "data.win.eventdata.workstationName", "data.win.eventdata.logonProcessName",
    "data.win.eventdata.authenticationPackageName", "data.win.eventdata.elevatedToken",
    "data.win.eventdata.targetLinkedLogonId", "data.win.eventdata.processName" ]
}
```

## How to run (read-only, the only allowed way)
```bash
bin/run_query.py disc-03 --alert <alert-id> --stage 02-triage agent_name=<value> logon_id=<value>
```
The runner validates every parameter format, allows only `_search` on
`wazuh-alerts-*` / `wazuh-archives-*`, and logs the call to `logs/actions.log`.

## Reading the result
- Logon types: 2 interactive (console), 7 unlock, 11 cached interactive, 3 network,
  10 RemoteInteractive (RDP), 5 service, 4 batch.
- `0x3e7` = SYSTEM session; there is no 4624 for it — empty result is expected then.
- Empty for a user session → the logon happened before archives coverage or was not
  collected: state it as a data gap, do not assume a logon type.
- An elevated (UAC) session has a linked session (`targetLinkedLogonId`). Do not re-run the
  query with other values; report the linked id from any hit and state the gap.

## Notes
- Field names verified against this environment's archives (2026-11-28). Sysmon `logonId`
  and Security `targetLogonId` share the same lowercase hex `0x...` format and join directly
  (verified: same values present in both).
