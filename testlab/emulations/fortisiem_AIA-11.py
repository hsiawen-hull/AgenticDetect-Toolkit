"""FortiSIEM rules "AIA-11 Low: known agentic infrastructure at the edge (inbound)" (srcIpAddr IN
Group:AIA-Agentic-Infrastructure <NOT_ALLOW>, any firewall / IIS event type; COUNT >= 1 / srcIpAddr, destIpAddr; 300 s)
and "AIA-11n Low: non-server host contacts known agentic infrastructure" (review 1: FortiGate/PAN traffic with
destIpAddr listed AND NOT srcIpAddr IN Group:AIA-Servers, where AIA-Servers = positive class A-D members only; an
untagged host is not a server). Server -> listed is AIA-11o (fortisiem_AIA-11o.py).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-11"
CONFIDENCE = "Low"
VIA = ["fw", "web"]
TABLES = ["iis", "fw_fortigate"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-11)"
ET = r'^(FortiGate-traffic|FortiGate-webfilter|PAN-OS-TRAFFIC)'
RULES = ["AIA-11", "AIA-11n"]
RULE_TEXT = ["**Inbound AIA-11 (Low) is never blockable**", '`srcIpAddr IN Group:AIA-Agentic-Infrastructure <NOT_ALLOW>`',
             'destIpAddr IN Group:AIA-Agentic-Infrastructure AND NOT srcIpAddr IN Group:AIA-Servers`']
RULE_TEXT = RULE_TEXT + ['eventType REGEXP "' + ET + '"']   # review 6: bind every implemented predicate


def detect(tables, ctx):
    evs = F.events(tables, ctx)
    hits = [e for e in evs if (F.iis(e) or e["eventType"].startswith("FortiGate")) and
            ctx.is_ti(e.get("srcIpAddr")) and F.not_allow(ctx, e)]
    out = [F.alert("AIA-11 Low: known agentic infrastructure at the edge", g, ctx, "%s -> %s x%d" % (
        g[0]["srcIpAddr"], g[0].get("destIpAddr"), len(g)), block_ok=False) for g in F.group(hits, lambda e: (e["srcIpAddr"], e.get("destIpAddr"))).values()]
    servers = ctx.server_ips()
    n = [e for e in evs if re.search(ET, e["eventType"]) and ctx.is_ti(e.get("destIpAddr")) and
         e.get("srcIpAddr") not in servers]
    for g in F.group(n, lambda e: (e["srcIpAddr"], e["destIpAddr"])).values():
        a = F.alert("AIA-11n Low: non-server host contacts known agentic infrastructure", g, ctx, "%s -> %s x%d" % (
            g[0]["srcIpAddr"], g[0]["destIpAddr"], len(g)))
        a.pop("src_ip", None)   # srcIpAddr is our own host: never a block target
        out.append(a)
    return out
