"""Defender XDR custom detection AIA-08b (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-08b"): AV exploit
detection inside the web worker, NRT, over DeviceEvents.

Mirrors: ActionType == "AntivirusDetection"; ThreatName = AdditionalFields.ThreatName; ThreatName has
"SuspVbBreakOut" or InitiatingProcessFileName =~ "w3wp.exe" or FolderPath has \\Temporary ASP.NET Files\\.
`has "SuspVbBreakOut"` is a term match in KQL ("Exploit:Script/SuspVbBreakOut.A" splits into terms, so it matches);
emulated as case-insensitive substring.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-08"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-08b)"
RULES = ['AIA-08b']
RULE_TEXT = ['| where ThreatName has "SuspVbBreakOut" or InitiatingProcessFileName =~ "w3wp.exe" or FolderPath has @"\\Temporary ASP.NET Files\\"']


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceEvents", []):
        if r.get("ActionType") != "AntivirusDetection":
            continue
        threat = str(_kql.additional(r).get("ThreatName") or "")
        if not ("suspvbbreakout" in threat.lower() or (r.get("InitiatingProcessFileName") or "").lower() == "w3wp.exe"
                or "\\temporary asp.net files\\" in (r.get("FolderPath") or "").lower()):
            continue
        hk = host_key(r.get("DeviceName"))
        out.append(_kql.alert(r, "Timestamp", hk, ctx, "AV detection in the worker: %s %s" % (threat, r.get("FileName")),
                              rule="AIA-08b"))
    return out
