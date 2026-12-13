"""FortiSIEM rule "AIA-03a High: aspnet_regiis decrypts config under the web worker (KEY PROVEN) [step=KEY]" (### AIA-03;
review 11, design decision 2026-12-13): <PROC> AND <STEP:KEYPROVEN> (= procName REGEXP STP_REGIIS - the process
image, never a command-line string - AND command REGEXP STP_KEYSW) AND <LINEAGE>. High on its own; the only KEY rule in
the AIA-High-Endpoint policy set (EDR containment key). PowerShell key expressions are AIA-03e (fortisiem_AIA-03e.py,
page only). The round-1 CREDKEY alternation is the hunting report AIA-03n Hunt (no incident). review 4: AIA-03b
(4104 script block joined by PID) is a hunting report (INVENTORY exempt). The IIS rule 03c (= AIA-03w) is
fortisiem_AIA-03c.py.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["sysmon:1"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-03a)"
RULES = ["AIA-03a"]
PROVEN_DEF = '`<STEP:KEYPROVEN>` = `procName REGEXP "<STP_REGIIS>" AND command REGEXP "<STP_KEYSW>"`'
RULE_TEXT = ['`<PROC> AND <STEP:KEYPROVEN> AND ( <LINEAGE> OR <LINEAGE-JOIN> )`', PROVEN_DEF, F.STP_REGIIS, F.STP_KEYSW,
             "`AIA-03a High: aspnet_regiis decrypts config under the web worker (KEY PROVEN) [step=KEY]`",
             "| `AIA-03b Hunt: script block reflects MachineKeySection (hunting report, review 4)` | Scheduled report, **no incident",
             '`AIA-03n Hunt: key-name substring under a web worker (hunting report, 2026-12-13)` | Scheduled report, **no incident, no remediation**']
LIN_TEXT = 'LINEAGE    ( parentProcName REGEXP "<WEBWORKER_PAGE>" OR parentProcName REGEXP "<JAVAAPP>" OR grandparentProcName REGEXP "<WEBWORKER_PAGE>" OR grandparentProcName REGEXP "<JAVAAPP>" )'
RULE_TEXT = RULE_TEXT + [LIN_TEXT]
SHARED_TEXT = [LIN_TEXT] + [RULE_TEXT[1], RULE_TEXT[2], RULE_TEXT[3]]


def detect(tables, ctx):
    evs = F.events(tables, ctx)
    # review 11: the process IMAGE (procName), never a command-line string
    hits = [e for e in evs if F.proc(e) and F.m(F.STP_REGIIS, e.get("procName") or "") and F.m(F.STP_KEYSW, e["command"])
            and (F.lineage(e) or F.lineage_join(e, evs))]     # Sysmon has no grandparent: the ProcessGuid join
    out = []
    for g in F.windowed(hits, lambda e: (e["hostName"], e["command"])):
        out.append(F.alert("AIA-03a High: aspnet_regiis decrypts config under the web worker (KEY PROVEN) [step=KEY]", g, ctx,
                           g[0]["command"][:100], step="KEY", key_tier="proven",
                           steps=[{"step": "KEY", "t": F.iso(g[0]["t"]), "via": "edr", "ev": g[0]["command"][:120]}]))
    return out
