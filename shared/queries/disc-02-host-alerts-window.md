# Query: disc-02 — Other alerts on the host around the alert

- **ID:** disc-02
- **Type:** READ-ONLY
- **Target:** Wazuh indexer (OpenSearch API), index `wazuh-alerts-*`
- **Parameters:**
  - `{agent_name}` ← `host.agent_name`
  - `{time_from}` / `{time_to}` ← `time.first_seen` minus / `time.last_seen` plus the
    playbook's `context_window` (ISO8601 UTC, e.g. `2026-11-28T09:00:00Z`)
- **Returns:** every alert on the host in the window, grouped by rule (count, level,
  description, users, command lines), plus the 50 most recent alerts in time order.

## OpenSearch query (DSL)
`POST wazuh-alerts-*/_search`
```json
{
  "size": 50,
  "sort": [ { "@timestamp": { "order": "asc" } } ],
  "query": {
    "bool": {
      "filter": [
        { "term":  { "agent.name": "{agent_name}" } },
        { "range": { "@timestamp": { "gte": "{time_from}", "lte": "{time_to}" } } }
      ]
    }
  },
  "aggs": {
    "by_rule": {
      "terms": { "field": "rule.id", "size": 50 },
      "aggs": {
        "level":  { "max":   { "field": "rule.level" } },
        "desc":   { "terms": { "field": "rule.description", "size": 1 } },
        "users":  { "terms": { "field": "data.win.eventdata.user", "size": 10 } },
        "cmds":   { "terms": { "field": "data.win.eventdata.commandLine", "size": 20 } }
      }
    }
  },
  "_source": [ "@timestamp", "id", "rule.id", "rule.level", "rule.description",
    "rule.groups", "data.win.eventdata.user", "data.win.eventdata.image",
    "data.win.eventdata.commandLine", "data.win.eventdata.processGuid",
    "data.win.eventdata.parentProcessGuid" ]
}
```

## How to run (read-only, the only allowed way)
```bash
bin/run_query.py disc-02 --alert <alert-id> --stage 02-triage agent_name=<value> time_from=<value> time_to=<value>
```
The runner validates every parameter format, allows only `_search` on
`wazuh-alerts-*` / `wazuh-archives-*`, and logs the call to `logs/actions.log`.

## Reading the result
- Several distinct discovery commands (rule 100200 or others in group `discovery`) in the
  window = enumeration burst, not a single admin command.
- Any other alert of level >= 10 on the host in the window is reported as related activity.
- Alerts index holds rule matches only (level > 0); for every process run, use disc-04.
