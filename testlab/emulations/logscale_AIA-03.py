"""LogScale query "AIA-03 High: machineKey / secret extraction" (crowdstrike/aia_logscale.md, ## AIA-03): 03p = KEY PROVEN
(review 11, design decision 2026-12-13) - ProcessRollup2 FileName aspnet_regiis.exe (the process image, never a
command-line string) with CommandLine =~ the decrypt / export switch and web-worker lineage (parent or grandparent join).
The NG-SIEM correlation `AIA-03 High` is the only KEY Fusion containment trigger. PowerShell key expressions are
`AIA-03e High` (logscale_AIA-03e.py: page only).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["falcon:ProcessRollup2"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-03)"
RULES = ["AIA-03"]
FN_RX = r"^aspnet_regiis\.exe$"
RULE_TEXT = ["| FileName=/" + FN_RX + "/i\n| CommandLine=/" + L.KEY_PROVEN_SW + "/i\n| join(",
             "// H-03n (HUNTING ONLY, no alert; 2026-12-13)",
             "field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[GrandParentBaseFileName], mode=left",
             "Label `AIA-High`, `AIA-KeyProven`."]
RF, RW = L.ls_regex(FN_RX, re.I), L.ls_regex(L.KEY_PROVEN_SW, re.I)


def detect(tables, ctx):
    out = []
    for e in L.falcon(tables, "ProcessRollup2"):
        cl = e.get("CommandLine") or ""
        # review 11: the process IMAGE (FileName), never a command-line string; worker lineage (parent or grandparent)
        if e.get("event_platform") == "Win" and RF.search(e.get("FileName") or "") and RW.search(cl) and L.worker_lineage(tables, e):
            out.append(L.alert("AIA-03 High", e["@t"], e.get("ComputerName"), ctx, "03p KEY PROVEN %s: %s" % (
                e.get("FileName"), cl[:100]), rule="AIA-03", key_tier="proven",
                steps=[{"step": "KEY", "t": L.iso(e["@t"]), "via": "edr", "ev": cl[:120]}]))
    return out
