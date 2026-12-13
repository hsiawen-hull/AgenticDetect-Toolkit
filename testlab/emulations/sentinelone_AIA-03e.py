"""SentinelOne STAR single-event rule AIA-03e (sentinelone/aia_star_rules.md, ### AIA-03e): KEY EXPRESSION (review 11,
design decision 2026-12-13) - the PowerShell key expression, never an output-only literal, worker lineage. High severity,
PAGE ONLY: networkQuarantine false on every copy (notify_only in action_model/sentinelone.yaml; S12 / S14); treatAsThreat
UNDEFINED. A KEY step for AIA-SEQ."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-03e)"
RULES = ["AIA-03e"]
QUERY = _s1.r_aia03e()
RULE_TEXT = [QUERY, "| `treatAsThreat` | `UNDEFINED` |",
             "| Response | page only: `networkQuarantine` false on every copy in every mode (KEY EXPRESSION never acts alone; review 11) |"]


def detect(tables, ctx):
    out, q = [], _s1.fill(QUERY, ctx)
    for e in _s1.events(tables):
        if _s1.evaluate(q, e):
            hk = e["endpoint.name"]
            out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-03e",
                        "confidence": "High", "via": "edr", "step": "KEY", "key_tier": "expression",
                        "steps": [{"step": "KEY", "t": iso(e["t"]), "via": "edr", "ev": (e.get("tgt.process.cmdline") or "")[:120]}],
                        "title": "AIA-03e High: machineKey / config-secret expression under a web worker (KEY EXPRESSION, page only) on %s" % hk,
                        "summary": "KEY: %s" % (e.get("tgt.process.cmdline") or "")[:120]})
    return out
