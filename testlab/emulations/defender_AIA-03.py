"""Defender XDR custom detection AIA-03 (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-03"): KEY PROVEN, over
DeviceProcessEvents, NRT. review 11 (design decision 2026-12-13): the aspnet_regiis.exe PROCESS IMAGE (FileName,
never a command-line string) with web-worker lineage (parent or grandparent) and a decrypt / export switch on its own
command line. High; the only KEY rule with device actions (action_model/defender.yaml). Every PowerShell key expression is
AIA-03e (defender_AIA-03e.py: High, page only). Alerts carry steps [{step: KEY}] for S11.
Approximation: has_any of the java branch = substring (see _kql.py).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-03)"
RULES = ['AIA-03']
# KEY PROVEN: the process image (FileName), then the switch on its own command line
FN_LINE = '| where FileName =~ "' + _kql.KEY_PROVEN_FN + '"'
SW_LINE = '| where tolower(ProcessCommandLine) matches regex @"' + _kql.KEY_PROVEN_SW + '"'
RULE_TEXT = [FN_LINE + "\n" + SW_LINE, "review 2: EVERY branch needs web-worker lineage",
             "STRICT (default): actions only on -ACT-<class> (hourly, ACTION GATE)."]
RFN = _kql.KEY_PROVEN_FN
RSW = kql_regex(SW_LINE.split('@"', 1)[1][:-1])


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        cmd = r.get("ProcessCommandLine") or ""
        # review 2: every branch needs web-worker lineage; review 11: the IMAGE, never a command-line string
        if not (worker_context(r) and (r.get("FileName") or "").lower() == RFN and RSW.search(cmd.lower())):
            continue
        hk = host_key(r.get("DeviceName"))
        a = _kql.alert(r, "Timestamp", hk, ctx, "KEY PROVEN aspnet_regiis: %s" % cmd[:120], rule="AIA-03", via="edr",
                       step="KEY", key_tier="proven")
        a["steps"] = [{"step": "KEY", "t": a["Timestamp"], "via": "edr", "ev": cmd[:120]}]
        out.append(a)
    return out
