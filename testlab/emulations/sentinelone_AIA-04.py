"""SentinelOne STAR single-event rules AIA-04a (page written into a web root: File Creation / Modification / Rename) and
AIA-04b (decode / write into the PARSED page destination of the command line, quote-aware; the Defender DEST regex split
in two pieces under the 1,000-byte regex limit) - sentinelone/aia_star_rules.md, ### AIA-04. WRITE / DECODE step
signals, Medium, alert only."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _kql  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-04"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-04)"
RULES = ["AIA-04a", "AIA-04b"]
Q_04A, Q_04B = _s1.r_aia04a(), _s1.r_aia04b()
DECODE_VERB = _s1.m("tgt.process.cmdline", _kql.STEP_DECODE_VERB)
RULE_TEXT = [Q_04A, Q_04B, DECODE_VERB]


def detect(tables, ctx):
    out = []
    for e in _s1.events(tables):
        hk = e["endpoint.name"]
        if _s1.evaluate(_s1.fill(Q_04A, ctx), e):
            out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-04a",
                        "via": "edr", "step": "WRITE", "title": "AIA-04a Medium: page written into a web root on %s" % hk,
                        "summary": "%s wrote %s" % (e.get("src.process.name"), e.get("tgt.file.path"))})
        elif _s1.evaluate(_s1.fill(Q_04B, ctx), e):
            dec = _s1.evaluate(DECODE_VERB, e)
            out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-04b",
                        "via": "edr", "step": "DECODE" if dec else "WRITE",
                        "title": "AIA-04b Medium: decode / write into a page on %s" % hk,
                        "summary": "%s" % (e.get("tgt.process.cmdline") or "")[:120]})
    return out
