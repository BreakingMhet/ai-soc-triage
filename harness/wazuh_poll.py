#!/usr/bin/env python3
"""Wazuh poller for the SOC cron job (read-only).

Fetches NEW alerts whose rule.groups contains RULE_GROUP (default "custom"; any level)
since the last checkpoint, enriches each group with 24h context, and prints JSON for the
triage agent. Prints {"wakeAgent": false} when there is nothing new, so no LLM run happens.

State: ~/.hermes/soc/wazuh_state.json  (checkpoint timestamp + recently seen alert ids)
Creds: WAZUH_INDEXER_* / WAZUH_API_* read directly from ~/.hermes/.env (never printed).
"""
import json, os, ssl, sys, base64, urllib.request, datetime as dt
from collections import OrderedDict

RULE_GROUP = os.environ.get("WAZUH_RULE_GROUP", "custom")  # intake = this rule group, any level
MAX_ALERTS = 200          # per tick fetch cap
MAX_GROUPS = 15           # groups handed to the agent per tick
HOME = os.path.expanduser("~/.hermes")
STATE = os.path.join(HOME, "soc", "wazuh_state.json")
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE  # Wazuh self-signed


def load_env():
    env = {}
    with open(os.path.join(HOME, ".env")) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def req(url, user, pw, body=None, method=None, headers=None):
    h = {"Content-Type": "application/json", **(headers or {})}
    if user is not None:
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    r = urllib.request.Request(url, data=data, headers=h, method=method or ("POST" if data else "GET"))
    with urllib.request.urlopen(r, context=CTX, timeout=30) as resp:
        return resp.read().decode()


def search(env, q):
    return json.loads(req(env["WAZUH_INDEXER_URL"] + "/wazuh-alerts-*/_search",
                          env["WAZUH_INDEXER_USER"], env["WAZUH_INDEXER_PASSWORD"], q))


def get(d, path, default=None):
    for p in path.split("."):
        if not isinstance(d, dict) or p not in d:
            return default
        d = d[p]
    return d


def _trim_data(data):
    """Drop the verbose duplicate Windows message text and cap field sizes."""
    data = json.loads(json.dumps(data or {}))
    sysd = get(data, "win.system")
    if isinstance(sysd, dict):
        sysd.pop("message", None)
    def cap(o):
        if isinstance(o, dict):
            return {k: cap(v) for k, v in o.items()}
        if isinstance(o, list):
            return [cap(v) for v in o[:20]]
        if isinstance(o, str) and len(o) > 1000:
            return o[:1000] + "…"
        return o
    return cap(data)


def main():
    env = load_env()
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        state = json.load(open(STATE))
    except (OSError, ValueError):
        # First run: start from now (don't flood with history)
        state = {"since": now.isoformat(), "seen": []}
        json.dump(state, open(STATE, "w"))
        print(json.dumps({"wakeAgent": False}))
        return

    seen = set(state.get("seen", []))
    q = {"size": MAX_ALERTS, "sort": [{"timestamp": "asc"}],
         "query": {"bool": {"filter": [
             {"term": {"rule.groups": RULE_GROUP}},
             {"range": {"timestamp": {"gte": state["since"]}}}]}}}
    hits = [h for h in search(env, q)["hits"]["hits"] if h["_id"] not in seen]
    if not hits:
        print(json.dumps({"wakeAgent": False}))
        return

    # Group identical detections (rule + agent + srcip) to keep reports focused
    groups = OrderedDict()
    for h in hits:
        s = h["_source"]
        key = (get(s, "rule.id"), get(s, "agent.name"), get(s, "data.srcip"))
        g = groups.setdefault(key, {"count": 0, "first": s.get("timestamp"), "sample": s, "ids": [], "variants": {}})
        g["count"] += 1; g["last"] = s.get("timestamp"); g["ids"].append(h["_id"])
        for f in ("image", "targetFilename", "commandLine", "parentImage", "hashes", "queryName", "destinationIp"):
            v = get(s, "data.win.eventdata." + f)
            if v:
                vs = g["variants"].setdefault(f, [])
                if v not in vs and len(vs) < 10:
                    vs.append(v)

    out = []
    for (rid, agent, srcip), g in list(groups.items())[:MAX_GROUPS]:
        s = g["sample"]
        # 24h context: how often this rule fired on this agent, and other high alerts on the agent
        flt = [{"range": {"timestamp": {"gte": "now-24h"}}}]
        ctx_rule = search(env, {"size": 0, "query": {"bool": {"filter": flt + [
            {"term": {"rule.id": rid}}]}}, "aggs": {"agents": {"terms": {"field": "agent.name", "size": 5}}}})
        ctx_agent = search(env, {"size": 0, "query": {"bool": {"filter": flt + [
            {"term": {"agent.name": agent}}, {"range": {"rule.level": {"gte": 7}}}]}},
            "aggs": {"rules": {"terms": {"field": "rule.description", "size": 10}}}}) if agent else {}
        src_ctx = None
        if srcip:
            src_ctx = search(env, {"size": 0, "query": {"bool": {"filter": flt + [{"term": {"data.srcip": srcip}}]}},
                                   "aggs": {"rules": {"terms": {"field": "rule.description", "size": 10}},
                                            "agents": {"terms": {"field": "agent.name", "size": 10}}}})
        for k in ("previous_output",):
            s.pop(k, None)
        out.append({
            "rule": {k: get(s, "rule." + k) for k in ("id", "level", "description", "groups", "mitre", "firedtimes")},
            "agent": s.get("agent"), "srcip": srcip, "dstuser": get(s, "data.dstuser"),
            "count_this_tick": g["count"], "distinct_values_in_group": g["variants"], "first_seen": g["first"], "last_seen": g["last"],
            "location": s.get("location"),
            "full_log": (s.get("full_log") or "")[:2000],
            "data": _trim_data(s.get("data", {})),
            "syscheck": s.get("syscheck"),
            "context_24h": {
                "rule_hits_by_agent": [(b["key"], b["doc_count"]) for b in get(ctx_rule, "aggregations.agents.buckets", [])],
                "agent_alerts_lvl7plus": [(b["key"], b["doc_count"]) for b in get(ctx_agent, "aggregations.rules.buckets", [])],
                "srcip_activity": None if not src_ctx else {
                    "rules": [(b["key"], b["doc_count"]) for b in get(src_ctx, "aggregations.rules.buckets", [])],
                    "agents": [(b["key"], b["doc_count"]) for b in get(src_ctx, "aggregations.agents.buckets", [])]},
            },
            "alert_ids": g["ids"][:5],
        })

    # Advance checkpoint (keep a 2-minute overlap; dedupe via seen ids)
    last_ts = hits[-1]["_source"]["timestamp"]
    since = (dt.datetime.fromisoformat(last_ts.replace("Z", "+00:00")) - dt.timedelta(minutes=2)).isoformat()
    seen.update(h["_id"] for h in hits)
    state = {"since": since, "seen": list(seen)[-5000:]}
    json.dump(state, open(STATE, "w"))

    print(json.dumps({"rule_group": RULE_GROUP, "new_alerts": len(hits), "groups": len(groups),
                      "groups_shown": len(out), "alerts": out}, default=str))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # surface failures to the agent/operator, never secrets
        print(json.dumps({"poll_error": f"{type(e).__name__}: {e}"[:500]}))
        sys.exit(1)
