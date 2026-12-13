"""LogScale query "AIA-08 Medium: reached the code without execution" (crowdstrike/aia_logscale.md, ## AIA-08).

Mirrors (rule revised 2026-12-12 after this emulation fired on the benign bn02 / bn03 compiles): compile =
NewScriptWritten with TargetFileName =~ Temporary ASP.NET Files\\...\\App_Web_*.vb|cs /i (the generated source);
child = ProcessRollup2 whose parent is w3wp.exe, any FileName but conhost / WerFault (compilers count); detect
= DetectName =~ Script Written Under IIS Tree|Webshell|SuspVbBreakOut /i (the lab's DetectionSummaryEvent is an
approximation of Falcon's own detections). 2026-12-13 (design decision A): per aid, SLIDING - no w3wp child within 2 min
before or after the compile / detection (was a fixed 2-minute bucket); throttle 60 min per aid.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-08"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-08)"
RULES = ["AIA-08"]
COMPILE_EV = ("NewScriptWritten",)
APPWEB = r'Temporary ASP\.NET Files\\.*\\App_Web_[^\\]+\.(vb|cs)$'
COMPILERS = r'^(conhost|WerFault)\.exe$'
DETECT = r'Script Written Under IIS Tree|Webshell|SuspVbBreakOut'
RULE_TEXT = [APPWEB, COMPILERS, DETECT, '| kind!="child" children_before = 0 children_after = 0',
             # 2026-12-13 (design decision A): per host, sliding 2 min before AND after (no fixed bucket)
             '| groupBy([aid], function=slidingTimeWindow([{kind="child" | count(as=children_before)}], span=2m), limit=max)',
             '| groupBy([aid], function=slidingTimeWindow([{kind="child" | count(as=children_after)}], span=2m), limit=max)']
RULE_TEXT = RULE_TEXT + ["(#event_simpleName=NewScriptWritten event_platform=Win", "ParentBaseFileName=/^w3wp\\.exe$/i"]   # review 6: bind the event type and the worker parent
EMU_ONLY = {"w3wp.exe": "ParentBaseFileName=/^w3wp\\.exe$/i (RULE_TEXT) as an exact lower-case compare",
            "SPAN": "span=2m in both slidingTimeWindow() passes (RULE_TEXT)"}
SPAN = 120
RA, RC, RD = (L.ls_regex(x, re.I) for x in (APPWEB, COMPILERS, DETECT))


def kind(e):
    n = e.get("event_simpleName")
    if n in COMPILE_EV and e.get("event_platform") == "Win" and RA.search(e.get("TargetFileName") or ""):
        return "compile"
    if n == "ProcessRollup2" and e.get("event_platform") == "Win" and \
            (e.get("ParentBaseFileName") or "").lower() == "w3wp.exe" and not RC.search(e.get("FileName") or ""):
        return "child"
    if RD.search(e.get("DetectName") or ""):
        return "detect"
    return None


def reached(tables):
    """(event, kind) rows of compile / detect with NO w3wp child of the same aid within 2 min before or after (sliding,
    per host). 2026-12-13: also the EDR FINGERPRINT form for AIA-SEQ."""
    rows = [(e, kind(e)) for e in L.falcon(tables)]
    rows = [(e, k) for e, k in rows if k]
    kids = {}
    for e, k in rows:
        if k == "child":
            kids.setdefault(e.get("aid"), []).append(e["@t"])
    return [(e, k) for e, k in rows if k != "child" and
            not any(e["@t"] - SPAN <= t <= e["@t"] + SPAN for t in kids.get(e.get("aid"), []))]


def detect(tables, ctx):
    out, last = [], {}
    for e, k in reached(tables):
        a = e.get("aid")
        if a in last and e["@t"] - last[a] < 3600:       # throttle 60 min per aid (rolling)
            continue
        last[a] = e["@t"]
        out.append(L.alert("AIA-08", e["@t"], e.get("ComputerName"), ctx, "%s reached, no w3wp child within 2 min" % k))
    return out
