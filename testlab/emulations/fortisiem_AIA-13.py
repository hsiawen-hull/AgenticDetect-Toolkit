"""FortiSIEM rule "AIA-13 Booster: agent user agent on exploit-like path" (### Boosters): IIS-Web-* AND httpUserAgent
AGENTUA AND (uriStem EXPLOIT | SCRIPTPAGE | LLMPATH) <NOT_ALLOW>; COUNT >= 1 / srcIpAddr; 300 s. Severity 1, no
notification: feeds the score only; counted when it fires.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-13"
CONFIDENCE = "Booster"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-13)"
RULES = ["AIA-13"]
RULE_TEXT = [F.AGENTUA, "`AIA-13 Booster: agent user agent on exploit-like path`"]
# review 6: these literals live in the file's shared definitions section (paste-in regexes), referenced from the
# rule body by name; every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0,)]


def detect(tables, ctx):
    hits = [e for e in F.events(tables, ctx) if F.iis(e) and F.m(F.AGENTUA, e["httpUserAgent"]) and (
        F.m(F.EXPLOIT, e["uriStem"]) or F.m(F.SCRIPTPAGE, e["uriStem"]) or F.m(F.LLMPATH, e["uriStem"])) and F.not_allow(ctx, e)]
    return [F.alert("AIA-13 Booster: agent user agent on exploit-like path", g, ctx, "%s %s" % (g[0]["srcIpAddr"], g[0]["httpUserAgent"][:40]))
            for g in F.group(hits, lambda e: e["srcIpAddr"]).values()]
