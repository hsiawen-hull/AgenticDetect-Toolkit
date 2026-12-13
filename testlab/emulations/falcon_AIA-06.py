"""Falcon custom IOA rules AIA-06a..06d (crowdstrike/falcon_custom_ioa.md, ### AIA-06). The "within 30 min of AIA-01..05"
correlation is not expressible in a custom IOA (doc); the IOA forms are lineage-gated or standalone:
06a Process: Parent WEBWORKER, Image (cmd|powershell|pwsh|sc|reg|fltmc|wevtutil|bcdedit|vssadmin|net1?).exe, Cmd TAMPER
06b Process: Grandparent WEBWORKER, Parent SHELL, Image .*, Command line TAMPER
06c Process: Image KILLER_NAMES image (no web gating)
06d File Creation: File path KILLER_NAMES driver (dropped to temp / ProgramData; no web gating)
06c / 06d are Medium since review 2, 06a / 06b since review 4 (no actual AIA-01..05 detection anchor: web-worker
ancestry is lineage, not an anchor). All four keep their Kill / Block as documented T0 prevention (action model `t0: true`)
and never trigger Fusion containment (High only). The anchored AIA-06 High is LogScale's (logscale_AIA-06.py).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _falcon_ioa as F  # noqa: E402

PLATFORM = "falcon"
AIA = "AIA-06"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon"]
RULE_REF = "crowdstrike/falcon_custom_ioa.md (AIA-06a..06d)"
RULES = ["AIA-06a", "AIA-06b", "AIA-06c", "AIA-06d"]
IMG_A = r'.*\\(cmd|powershell|pwsh|sc|reg|fltmc|wevtutil|bcdedit|vssadmin|net1?)\.exe'
RULE_TEXT = [F.TAMPER, F.KILLER_IMAGE, F.KILLER_DRIVER, IMG_A,
             "`AIA-06a Medium: web worker child impairs defences (lineage only, no detection anchor)`",
             "`AIA-06b Medium: shell under web worker impairs defences (lineage only, no detection anchor)`"]
# review 6: these literals live in the file's shared definitions section (referenced from the rule body by name);
# every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1, 2)]


def detect(tables, ctx):
    out = []
    for e in F.match_proc(tables, parent=F.WEBWORKER, image=IMG_A, cmd=F.TAMPER):
        out.append(F.alert("AIA-06a Medium: web worker child impairs defences (lineage only, no detection anchor)", e, ctx,
                           e.get("CommandLine", "")[:100], confidence="Medium"))
    for e in F.match_proc(tables, gp=F.WEBWORKER, parent=F.SHELL, cmd=F.TAMPER):
        out.append(F.alert("AIA-06b Medium: shell under web worker impairs defences (lineage only, no detection anchor)", e, ctx,
                           e.get("CommandLine", "")[:100], confidence="Medium"))
    for e in F.match_proc(tables, image=F.KILLER_IMAGE):
        out.append(F.alert("AIA-06c Medium: known EDR-killer tool runs (no web anchor)", e, ctx, e.get("ImageFileName", ""),
                           confidence="Medium"))
    for e in F.match_file(tables, path=F.KILLER_DRIVER):
        out.append(F.alert("AIA-06d Medium: vulnerable driver dropped to temp or ProgramData (no web anchor)", e, ctx,
                           e.get("TargetFileName", ""), confidence="Medium"))
    return out
