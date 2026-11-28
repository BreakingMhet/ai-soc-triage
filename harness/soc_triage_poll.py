#!/usr/bin/env python3
"""Harness poller for the ICM SOC triage workspace (read-only against Wazuh).

Each tick:
  1. Fetch NEW Wazuh alerts whose rule.id is listed in <WS>/_config/rules-in-scope.md (and
     whose playbook file exists) since the checkpoint, and drop each one as a raw alert file
     into the workspace inbox:
         <WS>/stages/01-intake/input/<alert-id>.json
  2. List the inbox alerts that are still pending (no stage-04 proposal yet).
  3. Print JSON for the cron agent, or {"wakeAgent": false} when nothing is pending.

An alert that is not completed after MAX_ATTEMPTS ticks is moved to input/failed/ and
reported once, so a broken alert cannot loop forever.

State: ~/.hermes/soc/soc_triage_state.json. Creds: ~/.hermes/.env (never printed).
"""
import json, os, re, sys, datetime as dt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wazuh_poll import load_env, search  # noqa: E402  (shared read-only helpers)

WS = os.environ.get("SOC_TRIAGE_WS", "/home/hermes/ai/soc-triage")
RULES_FILE = os.path.join(WS, "_config", "rules-in-scope.md")
INBOX = os.path.join(WS, "stages", "01-intake", "input")
FAILED = os.path.join(INBOX, "failed")
PROPOSALS = os.path.join(WS, "stages", "04-handoff", "output")
STATE = os.path.expanduser("~/.hermes/soc/soc_triage_state.json")
MAX_FETCH = 100
MAX_PER_TICK = 5      # alerts handed to the agent per run; the rest wait for the next tick
MAX_ATTEMPTS = 3


def safe_id(s):
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(s))[:80]


def save(state):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE)


def rules_in_scope():
    """Rule ids from the rules-in-scope table whose playbook file exists."""
    ids = []
    for line in open(RULES_FILE):
        m = re.match(r"^\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|", line)
        if m and os.path.isfile(os.path.join(WS, m.group(2))):
            ids.append(m.group(1))
    if not ids:
        raise RuntimeError(f"no rule with an existing playbook in {RULES_FILE}")
    return ids


def out_of_scope(aid):
    """Intake already ran and marked the alert out of scope -> nothing more to do."""
    p = os.path.join(WS, "stages", "01-intake", "output", f"{aid}-alert.json")
    try:
        return json.load(open(p)).get("in_scope") is False
    except (OSError, ValueError, AttributeError):
        return False


def main():
    env = load_env()
    os.makedirs(INBOX, exist_ok=True)
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    try:
        state = json.load(open(STATE))
    except (OSError, ValueError):
        state = {"since": now.isoformat(), "seen": [], "attempts": {}}
        save(state)
        print(json.dumps({"wakeAgent": False}))
        return

    # 1. fetch new alerts into the inbox
    seen = set(state.get("seen", []))
    rule_ids = rules_in_scope()
    q = {"size": MAX_FETCH, "sort": [{"timestamp": "asc"}],
         "query": {"bool": {"filter": [
             {"terms": {"rule.id": rule_ids}},
             {"range": {"timestamp": {"gte": state["since"]}}}]}}}
    hits = [h for h in search(env, q)["hits"]["hits"] if h["_id"] not in seen]
    for h in hits:
        src = h["_source"]
        src.pop("previous_output", None)
        aid = safe_id(src.get("id") or h["_id"])
        path = os.path.join(INBOX, aid + ".json")
        if not os.path.exists(path):
            with open(path, "w") as f:
                json.dump({"_index": h["_index"], "_id": h["_id"], "_source": src}, f, indent=1)
        seen.add(h["_id"])
    if hits:
        last_ts = hits[-1]["_source"]["timestamp"]
        state["since"] = (dt.datetime.fromisoformat(last_ts.replace("Z", "+00:00"))
                          - dt.timedelta(minutes=2)).isoformat()
    state["seen"] = list(seen)[-5000:]

    # 2. pending = inbox files without a stage-04 proposal
    attempts = state.setdefault("attempts", {})
    pending, failed = [], []
    for fn in sorted(os.listdir(INBOX)):
        if not fn.endswith(".json"):
            continue
        aid = fn[:-5]
        if os.path.exists(os.path.join(PROPOSALS, f"{aid}-proposal.md")) or out_of_scope(aid):
            attempts.pop(aid, None)
            continue
        if attempts.get(aid, 0) >= MAX_ATTEMPTS:
            os.makedirs(FAILED, exist_ok=True)
            os.replace(os.path.join(INBOX, fn), os.path.join(FAILED, fn))
            attempts.pop(aid, None)
            failed.append(aid)
            continue
        pending.append(aid)

    batch = pending[:MAX_PER_TICK]
    for aid in batch:
        attempts[aid] = attempts.get(aid, 0) + 1
    save(state)

    if not batch and not failed:
        print(json.dumps({"wakeAgent": False}))
        return

    out = []
    for aid in batch:
        s = json.load(open(os.path.join(INBOX, aid + ".json")))["_source"]
        out.append({"alert_id": aid,
                    "raw_alert_file": f"stages/01-intake/input/{aid}.json",
                    "rule_id": s.get("rule", {}).get("id"),
                    "rule_description": (s.get("rule", {}).get("description") or "")[:200],
                    "agent": s.get("agent", {}).get("name"),
                    "timestamp": s.get("timestamp"),
                    "attempt": attempts[aid]})
    print(json.dumps({"workspace": WS, "rules_in_scope": rule_ids,
                      "pending_alerts": out, "still_queued": len(pending) - len(batch),
                      "failed_alerts": failed}, default=str))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # surface failures, never secrets
        print(json.dumps({"poll_error": f"{type(e).__name__}: {e}"[:500]}))
        sys.exit(1)
