#!/usr/bin/env python3
"""Run a catalog query by ID — the ONLY way the agent queries Wazuh.

    bin/run_query.py <query-id> --alert <alert-id> --stage <stage> name=value [name=value ...]

- Loads shared/queries/<query-id>-*.md, takes the `POST <index>/_search` line and the first
  ```json block after "## OpenSearch query".
- Every {placeholder} must be supplied and must pass its validator below; unknown
  parameters are refused. Values are JSON-escaped before substitution.
- Read-only: only `_search` on wazuh-alerts-* / wazuh-archives-* is allowed.
- Appends one line per run to logs/actions.log (no credentials, no payloads).
- Prints the OpenSearch response JSON (hits + aggregations) to stdout. If it would exceed
  MAX_OUT, the last hits are dropped and "truncated": true is set — say so in the report.
"""
import argparse, base64, datetime as dt, glob, json, os, re, ssl, sys, urllib.request

WS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_FILE = os.path.expanduser("~/.hermes/.env")
LOG = os.path.join(WS, "logs", "actions.log")
ALLOWED_INDEX = re.compile(r"^wazuh-(alerts|archives)-\*$")
ISO = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$"
GUID = r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$"
VALIDATORS = {
    "agent_name": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
    "process_guid": GUID,
    "parent_process_guid": GUID,
    "logon_id": r"^0x[0-9A-Fa-f]{1,16}$",
    "time_from": ISO,
    "time_to": ISO,
    "alert_time": ISO,
}
MAX_OUT = 100000


def load_env():
    env = {}
    with open(ENV_FILE) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def log(entry):
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a") as f:
        f.write(json.dumps(entry, default=str) + "\n")


def fail(msg, entry):
    entry["result"] = "refused: " + msg
    log(entry)
    print(json.dumps({"error": msg}))
    sys.exit(2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("query_id")
    ap.add_argument("--alert", required=True)
    ap.add_argument("--stage", default="02-triage")
    ap.add_argument("params", nargs="*")
    a = ap.parse_args()
    entry = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             "stage": a.stage, "alert_id": a.alert, "query_id": a.query_id}

    if not re.fullmatch(r"[a-z0-9]+-\d{2}", a.query_id):
        fail("bad query id", entry)
    files = glob.glob(os.path.join(WS, "shared", "queries", f"{a.query_id}-*.md"))
    if len(files) != 1:
        fail(f"query {a.query_id} not found in catalog", entry)
    text = open(files[0]).read()

    m = re.search(r"`POST\s+(\S+)/_search`", text)
    body = re.search(r"## OpenSearch query.*?```json\n(.*?)```", text, re.S)
    if not m or not body:
        fail("query file has no POST line or json block", entry)
    index, template = m.group(1), body.group(1)
    if not ALLOWED_INDEX.match(index):
        fail(f"index {index} not allowed", entry)

    params = {}
    for p in a.params:
        if "=" not in p:
            fail(f"bad parameter {p!r}", entry)
        k, v = p.split("=", 1)
        params[k] = v
    entry["params"] = params
    needed = set(re.findall(r"\{([a-z_]+)\}", template))
    unknown = set(params) - needed
    missing = needed - set(params)
    if unknown:
        fail(f"unknown parameters: {sorted(unknown)}", entry)
    if missing:
        fail(f"missing parameters: {sorted(missing)}", entry)
    for k, v in params.items():
        rx = VALIDATORS.get(k)
        if not rx:
            fail(f"no validator for parameter {k}", entry)
        if not re.fullmatch(rx, v):
            fail(f"parameter {k} has invalid format", entry)
        template = template.replace("{" + k + "}", json.dumps(v)[1:-1])
    try:
        q = json.loads(template)
    except ValueError as e:
        fail(f"query json invalid after substitution: {e}", entry)

    env = load_env()
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    auth = base64.b64encode(f"{env['WAZUH_INDEXER_USER']}:{env['WAZUH_INDEXER_PASSWORD']}".encode()).decode()
    req = urllib.request.Request(f"{env['WAZUH_INDEXER_URL']}/{index}/_search",
                                 data=json.dumps(q).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Basic " + auth})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
            res = json.loads(r.read().decode())
    except Exception as e:
        entry["result"] = f"error: {type(e).__name__}"
        log(entry)
        print(json.dumps({"error": f"{type(e).__name__}: {e}"[:300]}))
        sys.exit(1)

    total = res.get("hits", {}).get("total", {})
    entry["result"] = {"hits": total.get("value"), "relation": total.get("relation"), "took_ms": res.get("took")}
    log(entry)
    hits = res.get("hits") or {}
    result = {"query_id": a.query_id, "index": index, "truncated": False,
              "hits": hits, "aggregations": res.get("aggregations")}
    out = json.dumps(result, separators=(",", ":"))
    while len(out) > MAX_OUT and hits.get("hits"):
        hits["hits"] = hits["hits"][:max(0, len(hits["hits"]) * 3 // 4)]
        result["truncated"] = True
        result["hits_returned"] = len(hits["hits"])
        out = json.dumps(result, separators=(",", ":"))
    print(out)


if __name__ == "__main__":
    main()
