"""SentinelOne STAR single-event rule AIA-01 (sentinelone/aia_star_rules.md, ### AIA-01): marker / sentinel echo under a web
worker (VERIFY step signal, Medium, alert only). S1QL 2.0 body evaluated by _s1.evaluate (documented S1QL semantics:
matches:matchcase keeps the MARKER's case rules; in:anycase / contains / starts_with are case-insensitive).
Approximations: see _s1.py (event mapping from the lab's Defender rows; storyline)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-01"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-01)"
RULES = ["AIA-01"]
QUERY = _s1.r_aia01()
RULE_TEXT = [QUERY, "| `queryType` | `events` (single event, streaming) |", "| `treatAsThreat` | `UNDEFINED` |"]


def detect(tables, ctx):
    out, q = [], _s1.fill(QUERY, ctx)
    for e in _s1.events(tables):
        if _s1.evaluate(q, e):
            hk = e["endpoint.name"]
            out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-01",
                        "via": "edr", "step": "VERIFY", "title": "AIA-01 Medium: marker echo under a web worker on %s" % hk,
                        "summary": "marker echo: %s" % (e.get("tgt.process.cmdline") or "")[:120]})
    return out
