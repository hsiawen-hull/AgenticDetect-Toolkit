"""LogScale query "AIA-12 Medium: internal server talks to LLM APIs / resellers" (crowdstrike/aia_logscale.md, ## AIA-12):
DnsRequest DomainName =~ LLMDOMAIN /i; aid_master_main ProductType 2|3 (DC / server) - the lab has no aid_master, so
ProductType comes from the asset class (A-D = server, E = workstation, untagged = B = server); groupBy(aid).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-12"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon:DnsRequest"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-12)"
RULES = ["AIA-12"]
RULE_TEXT = [L.LLMDOMAIN, "| ProductType=/^[23]$/"]
RX = L.ls_regex(L.LLMDOMAIN, re.I)


def detect(tables, ctx):
    g = {}
    for e in L.falcon(tables, "DnsRequest"):
        if e.get("event_platform") == "Win" and RX.search(e.get("DomainName") or "") and \
                ctx.asset_class(e.get("ComputerName")) in "ABCD":
            g.setdefault((e.get("aid"), e.get("ComputerName")), []).append(e)
    return [L.alert("AIA-12", min(x["@t"] for x in es), c, ctx, "%d LLM lookups: %s" % (
        len(es), ",".join(sorted({x.get("DomainName") for x in es})))) for (a, c), es in g.items()]
