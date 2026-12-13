"""Falcon custom IOA supporting rule AIA-02s (crowdstrike/falcon_custom_ioa.md, "Supporting rules"): Network Connection
(Win), Grandparent WEBWORKER, Parent SHELL, Image (powershell|pwsh|certutil|curl|bitsadmin|cmd).exe, Remote IP
excluding private ranges. Medium, Detect only. It is the "download" STAGE of AIA-02, not AIA-02 itself (which needs
>= 3 stages), so it is SUPPORTING: reported as info, never a PASS for AIA-02. Lineage comes from the ProcessRollup2
of the connecting process (ContextProcessId = TargetProcessId).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _falcon_ioa as F  # noqa: E402

PLATFORM = "falcon"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon:NetworkConnectIP4", "falcon:ProcessRollup2"]
RULE_REF = "crowdstrike/falcon_custom_ioa.md (AIA-02s)"
RULES = ["AIA-02s"]
SUPPORTING = True
IMG = r'.*\\(powershell|pwsh|certutil|curl|bitsadmin|cmd)\.exe'
EXCL = r'(10\..*|192\.168\..*|172\.(1[6-9]|2\d|3[01])\..*|127\..*|169\.254\..*)'
RULE_TEXT = [IMG, EXCL]


def detect(tables, ctx):
    procs = {(e.get("aid"), e.get("TargetProcessId")): e for e in tables.get("falcon:ProcessRollup2", [])}
    out = []
    for e in tables.get("falcon:NetworkConnectIP4", []):
        p = procs.get((e.get("aid"), e.get("ContextProcessId")))
        if not p or e.get("event_platform") != "Win":
            continue
        f = F.proc_fields(p)
        if F.full(F.WEBWORKER, f["gp"]) and F.full(F.SHELL, f["parent"]) and F.full(IMG, f["image"]) and \
                not F.full(EXCL, e.get("RemoteAddressIP4")):
            out.append(F.alert("AIA-02s Medium: web-shell child connects to internet", e, ctx, "%s -> %s" % (
                p.get("ImageFileName"), e.get("RemoteAddressIP4"))))
    return out
