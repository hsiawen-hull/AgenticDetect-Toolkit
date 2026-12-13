"""FortiSIEM rule "AIA-03e High: web worker child runs a machine key expression (KEY EXPRESSION, page only) [step=KEY]"
(### AIA-03; review 11, design decision 2026-12-13): <PROC> AND <STEP:KEYEXPR> (= command REGEXP STP_KEYEXPR AND
NOT command REGEXP STP_KEYLIT) AND <LINEAGE>. High severity, PAGE ONLY: rule set AIA-High-Page, never AIA-High-Endpoint,
never a containment key (notify_only; S14). A KEY step for AIA-SEQ (<STEPRULES> 03[ae]).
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
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-03e)"
RULES = ["AIA-03e"]
EXPR_DEF = '`<STEP:KEYEXPR>` = `command REGEXP "<STP_KEYEXPR>" AND NOT command REGEXP "<STP_KEYLIT>"`'
TITLE = "AIA-03e High: web worker child runs a machine key expression (KEY EXPRESSION, page only) [step=KEY]"
RULE_TEXT = ['`<PROC> AND <STEP:KEYEXPR> AND <LINEAGE>`', EXPR_DEF, F.STP_KEYEXPR, F.STP_KEYLIT, "`" + TITLE + "`",
             "**never** in `AIA-High-Endpoint`, never a containment key"]
LIN_TEXT = 'LINEAGE    ( parentProcName REGEXP "<WEBWORKER_PAGE>" OR parentProcName REGEXP "<JAVAAPP>" OR grandparentProcName REGEXP "<WEBWORKER_PAGE>" OR grandparentProcName REGEXP "<JAVAAPP>" )'
RULE_TEXT = RULE_TEXT + [LIN_TEXT]
SHARED_TEXT = [LIN_TEXT, EXPR_DEF, F.STP_KEYEXPR, F.STP_KEYLIT]


def detect(tables, ctx):
    evs = F.events(tables, ctx)
    hits = [e for e in evs if F.proc(e) and F.m(F.STP_KEYEXPR, e["command"]) and not F.m(F.STP_KEYLIT, e["command"])
            and F.lineage(e)]
    out = []
    for g in F.windowed(hits, lambda e: (e["hostName"], e["command"])):
        out.append(F.alert(TITLE, g, ctx, g[0]["command"][:100], step="KEY", key_tier="expression",
                           steps=[{"step": "KEY", "t": F.iso(g[0]["t"]), "via": "edr", "ev": g[0]["command"][:120]}]))
    return out
