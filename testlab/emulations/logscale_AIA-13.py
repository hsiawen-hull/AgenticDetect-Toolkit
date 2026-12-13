"""LogScale query "AIA-13 Booster: agent user agents on exploit-like paths" (crowdstrike/aia_logscale.md, ## AIA-13):
user_agent.original =~ AGENTUA /i and url.path =~ the exploit / script / LLM path list /i; groupBy(source.ip). No
alert (score booster only); counted when it returns rows.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-13"
CONFIDENCE = "Booster"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-13)"
RULES = ["AIA-13"]
PATH = r'WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|^\/(v1|api|ollama)\/'
RULE_TEXT = [L.AGENTUA, PATH]
RU, RP = L.ls_regex(L.AGENTUA, re.I), L.ls_regex(PATH, re.I)


def detect(tables, ctx):
    g = {}
    for r in L.iis(tables):
        if RU.search(r["user_agent.original"]) and RP.search(r["url.path"]):
            g.setdefault(r["source.ip"], []).append(r)
    return [L.alert("AIA-13", min(x["@t"] for x in rs), rs[0]["host.name"], ctx, "%s agent UA %s" % (
        s, rs[0]["user_agent.original"][:40]), src_ip=s, tables=tables, rule="AIA-13",
        block_ok=False, block=False, block_why="booster: never blocks") for s, rs in g.items()]
