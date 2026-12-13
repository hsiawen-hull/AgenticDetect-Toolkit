"""Defender XDR hunting query AIA-SCORE (microsoft/defender/aia_custom_detections.kql, "---- HUNTING (not a detection rule) |
AIA-SCORE per host, last 30 min").

Mirrors: AlertEvidence titles -> AIA_ID (^AIA-11o -> "AIA-11o", else ^(AIA-\\d\\d)); distinct (device, AIA_ID); the
weight datatable verbatim; HighN = weight-40 IDs; TIPaired = HighN > 0 and (AIA-11 or AIA-11o); Score = Base + 35 if
paired AIA-11 + 20 if paired AIA-11o; bands >= 60 / 30-59. The alerts are those of the other Defender emulations
(titles as the rule headers require; 11o alerts carry title "AIA-11o"). The 30-min window: the score is taken per
device over every 30-min window that starts at an alert (sliding), the best window reported - the hunting query run
at that moment would return it.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import ts, iso, run_platform  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-SCORE"
CONFIDENCE = "Booster"
VIA = ["edr"]
TABLES = ["AlertEvidence"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (HUNTING AIA-SCORE)"
RULES = ['AIA-SCORE']
W = {"AIA-SEQ": 40, "AIA-01": 20, "AIA-02": 20, "AIA-03": 40, "AIA-04": 20, "AIA-05": 40, "AIA-06": 20, "AIA-07": 20, "AIA-08": 20,
     "AIA-09": 20, "AIA-10": 5, "AIA-11": 5, "AIA-11o": 20, "AIA-12": 20}
RULE_TEXT = ['let W = datatable(AIA_ID: string, Weight: int) ["AIA-SEQ", 40, "AIA-01", 20, "AIA-02", 20, "AIA-03", 40, "AIA-04", 20, "AIA-05", 40, "AIA-06", 20, "AIA-07", 20, "AIA-08", 20, "AIA-09", 20, "AIA-10", 5, "AIA-11", 5, "AIA-11o", 20, "AIA-12", 20];',
             '| extend AIA_ID = iff(Title matches regex @"^AIA-11o\\b", "AIA-11o", extract(@"^(AIA-\\d\\d|AIA-SEQ)", 1, Title))',
             '| extend Weight = iff(TitleW > 0, min_of(TitleW, Weight), Weight)',   # review 1 (title confidence caps the weight;
             # the Defender rules' own alerts carry their catalogue confidence, so nothing changes for them here)
             '| extend Score = Base + iff(TIPaired and set_has_element(IDs, "AIA-11"), 35, 0) + iff(TIPaired and set_has_element(IDs, "AIA-11o"), 20, 0)']


def score_ids(ids):
    base = sum(W[i] for i in ids)
    high = sum(1 for i in ids if W[i] == 40)
    paired = high > 0 and ("AIA-11" in ids or "AIA-11o" in ids)
    return base + (35 if paired and "AIA-11" in ids else 0) + (20 if paired and "AIA-11o" in ids else 0)


def detect(tables, ctx):
    by_dev = {}
    for a in run_platform(PLATFORM, tables, ctx):
        aid = "AIA-11o" if a.get("title") == "AIA-11o" else a["AIA"]
        if aid in W:
            by_dev.setdefault(a["host"], []).append((ts(a["Timestamp"]), aid))
    out = []
    for host, items in by_dev.items():
        best = (0, set(), None)
        for t0, _ in items:
            ids = {i for t, i in items if t0 <= t <= t0 + 1800}
            s = score_ids(ids)
            if s > best[0]:
                best = (s, ids, t0)
        s, ids, t0 = best
        band = "agent intrusion likely" if s >= 60 else "agent activity" if s >= 30 else "noise"
        out.append({"Timestamp": iso(t0), "host": host, "key": host, "score": s, "band": band,
                    "summary": "host %s score %d (%s): %s" % (host, s, band, ",".join(sorted(ids)))})
    return out
