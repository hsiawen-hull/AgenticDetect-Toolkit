"""FortiSIEM rule "AIA-11o Medium: server connects out to known agentic infrastructure" (### Low confidence, 11o
paragraph): eventType FortiGate-traffic|FortiGate-webfilter|PAN-OS-TRAFFIC AND srcIpAddr IN Group:AIA-Servers (class
A-D IPs) AND destIpAddr IN Group:AIA-Agentic-Infrastructure; COUNT >= 1 / srcIpAddr, destIpAddr; 300 s. Counted under
AIA-11 in the matrix.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-11o"
CONFIDENCE = "Medium"
VIA = ["fw"]
TABLES = ["fw_fortigate"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-11o)"
ET = r'^(FortiGate-traffic|FortiGate-webfilter|PAN-OS-TRAFFIC)'
RULES = ["AIA-11o"]
RULE_TEXT = ["only the copy `AIA-11o [block]` carries `[D]`; it adds `<PUBLIC>` on `destIpAddr`", ET, "srcIpAddr IN\nGroup:AIA-Servers AND destIpAddr IN Group:AIA-Agentic-Infrastructure"]


def detect(tables, ctx):
    servers = ctx.server_ips()
    hits = [e for e in F.events(tables, ctx) if re.search(ET, e["eventType"]) and e.get("srcIpAddr") in servers and
            ctx.is_ti(e.get("destIpAddr"))]
    out = []
    for g in F.group(hits, lambda e: (e["srcIpAddr"], e["destIpAddr"])).values():
        host = F.host_key(next((h for h, ip in ctx.host_ip.items() if ip == g[0]["srcIpAddr"]), ""))
        dst = g[0]["destIpAddr"]
        # review 3: [D] blocks the DESTINATION (src_ip = the block target here); AIA-11o [block] validates it
        out.append(F.alert("AIA-11o Medium: server connects out to known agentic infrastructure", g, ctx, "%s -> %s" % (
            g[0]["srcIpAddr"], dst), host=host, asset_class=ctx.asset_class(host or g[0]["srcIpAddr"]),
            confidence="Medium", src_ip=dst, dst_ip=dst, server_ip=g[0]["srcIpAddr"], direction="outbound",
            block_ok=F.blockable(dst, ctx)))
    return out
