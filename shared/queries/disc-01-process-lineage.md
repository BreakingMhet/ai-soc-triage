# Query: disc-01 — Process lineage (process + parent creation events)

- **ID:** disc-01
- **Type:** READ-ONLY
- **Target:** Wazuh indexer (OpenSearch API), index `wazuh-archives-*`
- **Parameters** (all taken from structured fields of `alert.json`, never from free text):
  - `{agent_name}` ← `host.agent_name`
  - `{process_guid}` ← `entities.process.process_guid` — must match `^\{[0-9A-Fa-f-]{36}\}$`
  - `{parent_process_guid}` ← `entities.parent.process_guid` — same format
- **Returns:** the Sysmon EID 1 (process creation) events for the alerted process and its
  parent: image, command line, user, integrity level, hashes, and the parent's own parent
  (`parentImage` / `parentCommandLine` of the parent event = grandparent).

> If a parameter does not match its format, do not run the query: record it as a data gap
> (uncertainty policy).

## OpenSearch query (DSL)
`POST wazuh-archives-*/_search`
```json
{
  "size": 10,
  "sort": [ { "@timestamp": { "order": "asc" } } ],
  "query": {
    "bool": {
      "filter": [
        { "term":  { "agent.name": "{agent_name}" } },
        { "term":  { "data.win.system.eventID": "1" } },
        { "terms": { "data.win.eventdata.processGuid": [ "{process_guid}", "{parent_process_guid}" ] } }
      ]
    }
  },
  "_source": [ "@timestamp", "agent.name",
    "data.win.system.eventRecordID",
    "data.win.eventdata.processGuid", "data.win.eventdata.image",
    "data.win.eventdata.commandLine", "data.win.eventdata.user",
    "data.win.eventdata.integrityLevel", "data.win.eventdata.logonId",
    "data.win.eventdata.hashes", "data.win.eventdata.currentDirectory",
    "data.win.eventdata.parentProcessGuid", "data.win.eventdata.parentImage",
    "data.win.eventdata.parentCommandLine" ]
}
```

## How to run (read-only, the only allowed way)
```bash
bin/run_query.py disc-01 --alert <alert-id> --stage 02-triage agent_name=<value> process_guid=<value> parent_process_guid=<value>
```
The runner validates every parameter format, allows only `_search` on
`wazuh-alerts-*` / `wazuh-archives-*`, and logs the call to `logs/actions.log`.

## Reading the result
- Up to 2 hits: the alerted process and its parent. Report image, command line, user,
  integrity level, hashes of each, plus the grandparent from the parent's `parentImage`.
- Parent hit missing → parent started before archives coverage or was not logged; use the
  `parent.*` fields already in `alert.json` and state the gap.
- `parentProcessGuid` of all zeros `{00000000-...}` = parent unknown to Sysmon (data gap,
  not by itself malicious).

## Notes
- Verified field names against this environment's archives (2026-11-28). `parentImage` /
  `parentCommandLine` are absent on ~28% of EID 1 events (parent unknown to Sysmon).
