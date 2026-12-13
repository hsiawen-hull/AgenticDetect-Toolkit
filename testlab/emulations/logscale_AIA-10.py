"""LogScale query "AIA-10 Low: LLM / agent-endpoint probing" (crowdstrike/aia_logscale.md, ## AIA-10): <IIS> url.path =~
LLMPATH /i; groupBy(source.ip, host.name). No alert of its own (Low digest + score); counted when it returns rows.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-10"
CONFIDENCE = "Low"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-10)"
RULES = ["AIA-10"]
RULE_TEXT = [L.LLMPATH]
RX = L.ls_regex(L.LLMPATH, re.I)


def detect(tables, ctx):
    g = {}
    for r in L.iis(tables):
        if RX.search(r["url.path"]):
            g.setdefault((r["source.ip"], r["host.name"]), []).append(r)
    return [L.alert("AIA-10", min(x["@t"] for x in rs), h, ctx, "%s %d LLM probe(s)" % (s, len(rs)), src_ip=s, tables=tables, rule="AIA-10",
                    block_ok=False, block=False, block_why="not in the automated block set (Low digest)")
            for (s, h), rs in g.items()]
