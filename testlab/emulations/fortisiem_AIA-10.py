"""FortiSIEM rule "AIA-10 Low: LLM endpoint probing" (### Low confidence): IIS-Web-* AND uriStem LLMPATH <NOT_ALLOW>;
COUNT >= 1 / srcIpAddr, hostName; 300 s.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-10"
CONFIDENCE = "Low"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-10)"
RULES = ["AIA-10"]
RULE_TEXT = [F.LLMPATH, '`AIA-10 Low: LLM endpoint probing`']
# review 6: these literals live in the file's shared definitions section (paste-in regexes), referenced from the
# rule body by name; every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0,)]


def detect(tables, ctx):
    hits = [e for e in F.events(tables, ctx) if F.iis(e) and F.m(F.LLMPATH, e["uriStem"]) and F.not_allow(ctx, e)]
    return [F.alert("AIA-10 Low: LLM endpoint probing", g, ctx, "%s x%d" % (g[0]["srcIpAddr"], len(g)))
            for g in F.group(hits, lambda e: (e["srcIpAddr"], e["hostName"])).values()]
