"""SentinelOne STAR single-event rules AIA-02v / 02r / 02d / 02x / 02p / 02i (sentinelone/aia_star_rules.md, ### AIA-02):
one rule per step signal under a web worker (VERIFY by whoami / hostname, RECON, DOWNLOAD, PRIVESC, PERSIST, lineage
IMPAIR), Medium, alert only. Each body carries the SPEC precedence as NOT clauses of the steps ranked above it, so one
event raises one step (the page steps DECODE / WRITE are excluded through the AIA-04b branch superset, _s1.P_EXCL).
Evaluated by _s1.evaluate over the lab's process events."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-02)"
RULES = sorted(_s1.STEP_SIGNAL_RULES)
Q_02V, Q_02R, Q_02D = _s1.r_aia02("AIA-02v"), _s1.r_aia02("AIA-02r"), _s1.r_aia02("AIA-02d")
Q_02X, Q_02P, Q_02I = _s1.r_aia02("AIA-02x"), _s1.r_aia02("AIA-02p"), _s1.r_aia02("AIA-02i")
Q_02K = _s1.r_aia02("AIA-02k")      # review 10: KEY SEARCH step signal (alert only)
QUERIES = {"AIA-02k": Q_02K, "AIA-02v": Q_02V, "AIA-02r": Q_02R, "AIA-02d": Q_02D, "AIA-02x": Q_02X, "AIA-02p": Q_02P, "AIA-02i": Q_02I}
RULE_TEXT = [Q_02K, Q_02V, Q_02R, Q_02D, Q_02X, Q_02P, Q_02I]


def detect(tables, ctx):
    out = []
    for e in _s1.events(tables):
        for rid, q in sorted(QUERIES.items()):
            if _s1.evaluate(_s1.fill(q, ctx), e):
                hk, step = e["endpoint.name"], _s1.STEP_SIGNAL_RULES[rid]
                out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": rid,
                            "via": "edr", "step": step,
                            "title": "%s Medium: %s step under a web worker on %s" % (rid, step, hk),
                            "summary": "%s: %s" % (step, (e.get("tgt.process.cmdline") or "")[:120])})
    return out
