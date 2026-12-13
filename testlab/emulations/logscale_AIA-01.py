"""LogScale query "AIA-01 High: web worker command echoes a marker" (crowdstrike/aia_logscale.md, ## AIA-01).

Mirrors: ProcessRollup2 Win; CommandLine =~ MARKER (case-sensitive, no /i, verbatim); left join for the grandparent
(ParentProcessId -> TargetProcessId of a ProcessRollup2 whose parent is a web worker); ParentBaseFileName or
GrandParentBaseFileName =~ WEBWORKER /i; class lookup (default B). Standard alert, 1-min interval / 5-min window:
a single-event match, so the schedule only delays it.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-01"
CONFIDENCE = "Medium"   # 2026-12-13: VERIFY step signal
VIA = ["edr"]
TABLES = ["falcon:ProcessRollup2"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-01)"
RULES = ["AIA-01"]
RULE_TEXT = [L.MARKER, L.WEBWORKER, "| <STEPCASE>          // review 9: SPEC precedence", '| step="VERIFY"']
RX = L.ls_regex(L.MARKER, re.S)   # re.S (MARKER has no "."): a distinct Pattern key - the KQL MARKER compiles to an equal Pattern and its _SOURCES entry would shadow ours


def detect(tables, ctx):
    out = []
    for e in L.falcon(tables, "ProcessRollup2"):
        if e.get("event_platform") != "Win" or not RX.search(e.get("CommandLine") or ""):
            continue
        if not L.worker_lineage(tables, e):
            continue
        if L.process_step(e) != "VERIFY":       # review 9: <STEPCASE> | step="VERIFY" (SPEC precedence)
            continue
        out.append(L.alert("AIA-01 Medium", e["@t"], e.get("ComputerName"), ctx, "%s > %s: %s" % (
            e.get("ParentBaseFileName"), e.get("FileName"), (e.get("CommandLine") or "")[:100]), confidence="Medium", step="VERIFY"))
    return out
