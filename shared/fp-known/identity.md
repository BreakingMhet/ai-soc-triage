# Known false positives — Identity category

Benign sources and patterns that should NOT be escalated on their own. Keep this current;
it is where the agent's quality shows. Each entry: what it is, why it's benign, how to match.

> Only real, confirmed entries for this environment. Add new ones as they are confirmed.

## Benign sources (by IP/host)
| Source | What it is | Benign because | Match hint |
|--------|-----------|----------------|------------|
| (none yet) | | | |

## Known accounts
| Account | Host | Role | Expected behavior | Still judge on its own |
|---------|------|------|-------------------|------------------------|
| <admin-user> (local) | <admin-host> | Local administrator — troubleshooting, helpdesk admin operations | Works 24/7 shifts, so time of day is NOT a signal. Logs on locally at the console of that machine (interactive logon types 2 / 7 unlock / 11 cached). Admin/helpdesk tooling on that host. | Logon from the network or RDP (types 3 / 10), or any logon to another host; failed-logon bursts; creating or elevating other accounts; credential dumping; log clearing / audit tampering; disabling security tools; unsigned or unknown binaries run under his session. |

## Benign patterns
| Pattern | Benign because | Caution |
|---------|----------------|---------|
| (none yet) | | |

## Important
- A source here is benign ONLY when the behavior matches the described pattern. A known VPN
  IP suddenly spraying 500 distinct accounts is NOT automatically benign — judge the pattern,
  not just the source.
- When in doubt, do not mark FP from this list alone; apply the uncertainty policy.
