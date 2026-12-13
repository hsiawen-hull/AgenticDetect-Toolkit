"""FortiSIEM rule "AIA-08w Medium: injected page code reached, no execution (IIS web view)" (### AIA-08): IIS-Web-*
AND (uriStem|uriQuery CODE) AND httpStatusCode IN (200, 500) AND NOT (uriStem|uriQuery EXECW) AND NOT (uriStem|uriQuery
SECRETW) <NOT_ALLOW>; COUNT >= 1 / srcIpAddr, hostName; 300 s. Counted as AIA-08 (web view).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-08w"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-08w)"
RULES = ["AIA-08w"]
RULE_TEXT = [F.CODE, F.EXECW, F.SECRETW, 'AND httpStatusCode IN (200, 500) AND NOT uriStem REGEXP "<EXECW>"',
             "`COUNT(*) >= 1` / `srcIpAddr, hostName, httpStatusCode`", "| Time window | 300 s, sliding per source + host |"]
# review 6: these literals live in the file's shared definitions section (paste-in regexes), referenced from the
# rule body by name; every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1, 2)]


def detect(tables, ctx):
    hits = [e for e in F.events(tables, ctx) if F.iis(e) and (F.m(F.CODE, e["uriStem"]) or F.m(F.CODE, e["uriQuery"]))
            and e["httpStatusCode"] in (200, 500) and not (F.m(F.EXECW, e["uriStem"]) or F.m(F.EXECW, e["uriQuery"]))
            and not (F.m(F.SECRETW, e["uriStem"]) or F.m(F.SECRETW, e["uriQuery"])) and F.not_allow(ctx, e)]
    return [F.alert("AIA-08w Medium: injected page code answered %s" % g[0]["httpStatusCode"], g, ctx, "%s x%d" % (
        g[0]["srcIpAddr"], len(g))) for g in F.group(hits, lambda e: (e["srcIpAddr"], e["hostName"], e["httpStatusCode"])).values()]
