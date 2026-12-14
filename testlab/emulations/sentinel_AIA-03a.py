"""Sentinel NRT rule AIA-03a (microsoft/sentinel/rules/AIA-03a_MachineKeyExtraction_Process.yaml): KEY PROVEN (review 11,
design decision 2026-12-13) - the aspnet_regiis.exe PROCESS IMAGE (FileName, never a command-line string) with web-worker
lineage (parent or grandparent) and a decrypt / export switch on its own command line, plus AllowHosts / ClassByHost. High
on its own. PowerShell key expressions are AIA-03e (sentinel_AIA-03e.py: High, page only).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex, ts, iso  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-03a_MachineKeyExtraction_Process.yaml"
RULES = ['AIA-03a']
FN_LINE = '  | where FileName =~ "' + _kql.KEY_PROVEN_FN + '"'
SW_LINE = '  | where Cmd matches regex @"' + _kql.KEY_PROVEN_SW + '"'
RULE_TEXT = [FN_LINE + "\n  | extend Cmd = tolower(ProcessCommandLine)\n" + SW_LINE, S.LINEAGE_LINE,
             'AIA_Rule = "AIA-03a", KeyTier = "PROVEN"']
RFN = _kql.KEY_PROVEN_FN
RSW = kql_regex(_kql.KEY_PROVEN_SW)


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        cmd = r.get("ProcessCommandLine") or ""
        # review 2: every branch needs web-worker lineage; review 11: the image, never a command-line string
        if not (worker_context(r) and (r.get("FileName") or "").lower() == RFN and RSW.search(cmd.lower())):
            continue
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        t = ts(r.get("TimeGenerated"))
        out.append(S.alert("AIA-03a", t, hk, ctx, "KEY PROVEN aspnet_regiis: %s" % cmd[:120], rule="AIA-03a", key_tier="proven",
                           steps=[{"step": "KEY", "t": iso(t), "via": "edr", "ev": cmd[:120]}]))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("endpoint") + ['| extend AIA_Title = strcat(AIA_Rule, ']
ALERT_FILTER = S.pilot_ok
