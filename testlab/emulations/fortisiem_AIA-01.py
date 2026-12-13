"""FortiSIEM rule "AIA-01 Medium: web worker command echoes a marker [step=VERIFY]" (fortinet/fortisiem/aia_rules_fortisiem.md,
### AIA-01): <PROC> AND command REGEXP MARKER (case-sensitive) AND <LINEAGE> (review 3: parent / grandparent
worker image, never the app-pool identity) AND NOT <ABOVE:VERIFY> (2026-12-13: one event = one step; a marker on a
RECON / DOWNLOAD / DECODE ... line is that step's incident); AIA-01g = the grandchild form via the ProcessGuid join
(review 4) to a worker shell; COUNT(*) >= 1 / hostName, procName, parentProcName, user; 120 s. Medium step
signal since 2026-12-13 (SPEC "High = sequence"); the step is carried as `step` (incident attribute aiaStep).
The FortiEDR variant has no lab events.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-01"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["sysmon:1"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-01)"
RULES = ["AIA-01", "AIA-01g"]
RULE_TEXT = [F.MARKER, '`<PROC> AND command REGEXP "<MARKER>" AND <LINEAGE> AND NOT <ABOVE:VERIFY>`', "copy `AIA-01g Medium`",
             "`AIA-01 Medium: marker-echo command from web worker on $hostName [step=VERIFY]`", "`aiaStep` = `VERIFY`",
             "| Time window | 120 s, sliding per host"]
LIN_TEXT = 'LINEAGE    ( parentProcName REGEXP "<WEBWORKER_PAGE>" OR parentProcName REGEXP "<JAVAAPP>" OR grandparentProcName REGEXP "<WEBWORKER_PAGE>" OR grandparentProcName REGEXP "<JAVAAPP>" )'
RULE_TEXT = RULE_TEXT + [LIN_TEXT]
SHARED_TEXT = [LIN_TEXT] + [RULE_TEXT[0]]


def detect(tables, ctx):
    evs_all = F.events(tables, ctx)
    mk = [e for e in evs_all if F.proc(e) and F.m(F.MARKER, e["command"]) and F.host_step(e) == "VERIFY"]
    hits = [e for e in mk if F.lineage(e)]
    out = [F.alert("AIA-01 Medium: marker-echo command from web worker [step=VERIFY]", evs, ctx, evs[0]["command"][:100],
                   step="VERIFY")
           for evs in F.windowed(hits, lambda e: (e["hostName"], e["procName"], e["parentProcName"], e["user"]))]
    g = [e for e in mk if not F.lineage(e) and F.lineage_join(e, evs_all)]
    out += [F.alert("AIA-01g Medium: marker-echo command from a worker shell's child [step=VERIFY]", evs, ctx,
                    evs[0]["command"][:100], step="VERIFY")
            for evs in F.windowed(g, lambda e: (e["hostName"], e["procName"]))]
    return out
