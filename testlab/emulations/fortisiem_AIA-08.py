"""FortiSIEM rule "AIA-08 Medium: reached the code without execution" (fortinet/fortisiem/aia_rules_fortisiem.md, ### AIA-08):
Rule revised 2026-12-12 after this emulation fired on the benign bn02 / bn03 compiles:
Reached = (FileCreate by w3wp AND fileName REGEXP Temporary ASP.NET Files\\...\\App_Web_*.(vb|cs)) OR
(Win-Defender-111[67] AND virusName SuspVbBreakOut|Exploit:.*(IIS|ASPNET|NemesIIS));
Child = <PROC> AND parent w3wp AND NOT procName conhost|WerFault (compilers count); Reached AND NOT Child on hostName,
300 s window (no Child within 300 s either side of the Reached event).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-08"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["sysmon", "windows_defender"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-08)"
RULES = ["AIA-08"]
APPWEB = r'(?i)Temporary ASP\.NET Files\\.*\\App_Web_[^\\]+\.(vb|cs)$'
W3WP = r'(?i)w3wp\.exe$'
W3WPP = r'(?i)\\w3wp\.exe$'
NOTCHILD = r'(?i)\\(conhost|WerFault)\.exe$'
DEF = r'^Win-Defender-111[67]'
VIRUS = r'(?i)SuspVbBreakOut|Exploit:.*(IIS|ASPNET|NemesIIS)'
RULE_TEXT = [APPWEB, W3WPP, NOTCHILD, VIRUS, "Relationship | `Reached AND NOT Child`"]
RULE_TEXT = RULE_TEXT + ['parentProcName REGEXP "' + W3WP + '"', 'eventType REGEXP "' + DEF + '"']   # review 6: bind every implemented predicate


def reached(e):
    return (e["eventType"] == "Win-Sysmon-11-FileCreate" and F.m(W3WPP, e["procName"]) and F.m(APPWEB, e["fileName"])) or \
        (F.m(DEF, e["eventType"]) and F.m(VIRUS, e.get("virusName")))


def child(e):
    return F.proc(e) and F.m(W3WP, e["parentProcName"]) and not F.m(NOTCHILD, e["procName"])


def detect(tables, ctx):
    out = []
    for host, g in F.group([e for e in F.events(tables, ctx) if e.get("hostName")], lambda e: e["hostName"]).items():
        ch = [e["t"] for e in g if child(e)]
        r = [e for e in g if reached(e) and not any(abs(c - e["t"]) <= 300 for c in ch)]
        if r:
            out.append(F.alert("AIA-08 Medium: reached the code without execution", r, ctx, "%d reached event(s), no child: %s" % (
                len(r), (r[0].get("fileName") or r[0].get("virusName") or r[0].get("procName") or "")[-60:])))
    return out
