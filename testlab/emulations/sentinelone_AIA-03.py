"""SentinelOne STAR single-event rule AIA-03 (sentinelone/aia_star_rules.md, ### AIA-03): KEY PROVEN (review 11,
design decision 2026-12-13) - the aspnet_regiis.exe process image (tgt.process.name, never a command-line string) with a
decrypt / export switch and worker lineage. High on its own. Copies per class group; Network Quarantine only on the C / D
/ E copies in Full; treatAsThreat UNDEFINED on every copy (never Treat as Threat). PowerShell key expressions are AIA-03e
(sentinelone_AIA-03e.py, page only)."""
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
RULE_REF = "sentinelone/aia_star_rules.md (AIA-03)"
RULES = ["AIA-03"]
QUERY = _s1.r_aia03()
RULE_TEXT = [QUERY, "| `treatAsThreat` | `UNDEFINED` |",
             "| Response | Full: `networkQuarantine: true` on the C, D and E copies only; A, B (+ Default Group) copies alert only; Audit / Contain-light: alert only |"]


def detect(tables, ctx):
    out, q = [], _s1.fill(QUERY, ctx)
    for e in _s1.events(tables):
        if _s1.evaluate(q, e):
            hk = e["endpoint.name"]
            out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-03",
                        "confidence": "High", "via": "edr", "step": "KEY", "key_tier": "proven",
                        "steps": [{"step": "KEY", "t": iso(e["t"]), "via": "edr", "ev": (e.get("tgt.process.cmdline") or "")[:120]}],
                        "title": "AIA-03 High: aspnet_regiis decrypts config under a web worker (KEY PROVEN) on %s" % hk,
                        "summary": "KEY: %s" % (e.get("tgt.process.cmdline") or "")[:120]})
    return out
