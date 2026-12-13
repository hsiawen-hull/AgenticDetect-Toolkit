"""FortiSIEM rules "AIA-06 Medium: defences impaired after a step signal on the host [step=IMPAIR]" (Anchor FOLLOWED_BY
Tamper, same hostName, 1800 s) and "AIA-06s Medium: EDR-killer tool or unsigned driver dropped" (standalone, 300 s,
not a step) (fortinet/fortisiem/aia_rules_fortisiem.md, ### AIA-06; 2026-12-13 SPEC "High = sequence": AIA-06 is the
host-scoped IMPAIR step, Medium; the round-2 AIA-06 High / AIA-06w Medium split is gone).
Anchor = ANY step incident of the host: the other FortiSIEM step emulations' alerts (AIA-01/01g, 02v/r/d/x/p/i, 03a,
         04a/04b/04b2/04c; ruleName = title) and the AIA-SEQ-w* web step rules of that host (_fortisiem.web_steps, tied
         to the IIS reporting server). The anchor's rule name is carried (provenance).
Tamper = (<PROC> AND (command TAMPER OR procName KILLER)) OR (Driver-Load AND fileName BADDRV) OR (7045 AND fileName
         in ProgramData/Temp/Users\\Public AND <UNSIGNED>) OR (Win-Defender-5001/5010/5012). Windows 7045 carries no
         signature, so in the lab the service branch never matches (<UNSIGNED> needs positive signature evidence).
FOLLOWED_BY: the anchor incident (its first event) strictly before the Tamper event, within 1800 s.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402
from _framework import run_platform, ts  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-06"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["sysmon", "windows_system", "windows_defender"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-06)"
SVC = r'(?i)\\(ProgramData|Temp|Users\\Public)\\'
DEF = r'^Win-Defender-50(01|10|12)'
ANCHOR = r'^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|SEQ-[we][A-Z]+) '
ANCHOR14 = r'^AIA-14[cspl] '      # 2026-12-13: the endpoint NETRECON incidents anchor too (never 14f / 14a / FINGERPRINT)
RULE_TEXT = [F.TAMPER, F.KILLER, F.BADDRV, 'ruleName REGEXP "%s"' % ANCHOR, 'AND <UNSIGNED> )',
             "Relationship | `Anchor FOLLOWED_BY Tamper`", "`AIA-06s Medium: EDR-killer tool or unsigned driver dropped`",
             "never a raw worker file write or shell child", "| Time window | 1800 s, sliding per host",
             '(OR `ruleName REGEXP "^AIA-14[cspl] "` into the Anchor filter)',
             "`AIA-06 Medium: defences impaired after a step signal on $hostName [step=IMPAIR]`",
             'eventType = "Win-System-Service-Control-Manager-7045" AND fileName REGEXP "' + SVC + '" AND <UNSIGNED>',
             'eventType REGEXP "' + DEF + '"']
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1, 2)]
RULES = ["AIA-06", "AIA-06s"]
RULE_TEXT = RULE_TEXT + ["`AND NOT ( <PROC> AND ( <LINEAGE> OR <LINEAGE-JOIN> ) AND <ABOVE:IMPAIR> )`"]
EMU_ONLY = {"_HIGHER": "<ABOVE:IMPAIR> = the steps ranked above IMPAIR (F.host_step, the STEP filters' precedence)"}
_HIGHER = ("KEY", "PRIVESC", "PERSIST")


def counted_higher(e, evs):
    """review 9: a worker-lineage process event that a step rule already counts as KEY / PRIVESC / PERSIST."""
    return F.proc(e) and (F.lineage(e) or bool(F.lineage_join(e, evs))) and F.host_step(e) in _HIGHER


def is_tamper(e):
    return (F.proc(e) and (F.m(F.TAMPER, e["command"]) or F.m(F.KILLER, e["procName"]))) or \
        (e["eventType"] == "Win-Sysmon-6-Driver-Load" and F.m(F.BADDRV, e["fileName"])) or \
        (e["eventType"] == "Win-System-Service-Control-Manager-7045" and F.m(SVC, e["fileName"]) and F.unsigned(e)) or \
        bool(re.search(DEF, e["eventType"]))


def anchors(tables, ctx):
    """[(host, t_first, ruleName)] of every step incident: endpoint step alerts + the AIA-SEQ-w web step rules."""
    out = [(a["host"], ts(a.get("first_ts") or a["Timestamp"]), a["title"])
           for a in run_platform(PLATFORM, tables, ctx, only={"AIA-01", "AIA-02", "AIA-03", "AIA-04", "AIA-14"})
           if a.get("host") and (re.search(ANCHOR, (a.get("title") or "") + " ") or re.search(ANCHOR14, (a.get("title") or "") + " "))]
    out += [(e["hostName"], e["t"], "AIA-SEQ-w%s Step" % s) for e, s in F.web_steps(tables, ctx)]
    return out


def detect(tables, ctx):
    evs = F.events(tables, ctx)
    an_all = anchors(tables, ctx)
    out = []
    for host, g in F.group([e for e in evs if e.get("hostName")], lambda e: e["hostName"]).items():
        an = [a for a in an_all if a[0] == host]
        for t in [e for e in g if is_tamper(e) and not counted_higher(e, evs)]:
            prior = [a for a in an if a[1] < t["t"] <= a[1] + 1800]
            if prior:
                a = max(prior, key=lambda x: x[1])
                out.append(F.alert("AIA-06 Medium: defences impaired after a step signal [step=IMPAIR]", [t], ctx,
                                   "%s after %s" % ((t.get("command") or t.get("fileName") or "")[:80], a[2].split(":")[0]),
                                   confidence="Medium", via="edr", anchor=a[2], step="IMPAIR"))
        s = [e for e in g if (F.proc(e) and F.m(F.KILLER, e["procName"])) or
             (e["eventType"] == "Win-Sysmon-6-Driver-Load" and F.m(F.BADDRV, e["fileName"]) and F.unsigned(e))]
        if s:
            out.append(F.alert("AIA-06s Medium: EDR-killer tool or unsigned driver dropped", s[:1], ctx,
                               (s[0].get("procName") or s[0].get("fileName")), confidence="Medium", via="edr"))
    return out
