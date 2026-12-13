"""LogScale queries "AIA-11 Low / AIA-11o Medium: known agentic infrastructure" (crowdstrike/aia_logscale.md, ## AIA-11).
11   (<FW>) or (<IIS>) with source.ip in aia_agentic_infra.csv (mode=cidr) -> Low.
11o  <FW> with destination.ip listed, source.ip inside the internal cidr() list, class (lookup on source.ip,
     strict=true, NO default) A-D -> Medium (review 1: positive server classification).
11n  the same with no positive A-D class (unlisted / untagged / E) -> Low, reported as AIA-11. The query's cidr() lists RFC 1918 only and says "add your own internal ranges"; the
     lab's servers sit in 192.0.2.0/24 (as run_tests.py tells the analyzer), so that range is added here as a district
     would. Both count as AIA-11 in the matrix.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402
from _framework import ip_in  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-11"
EMITS = ["AIA-11", "AIA-11o"]   # titles "AIA-11o" for the server-outbound branch
CONFIDENCE = "Low"
VIA = ["fw", "web"]
TABLES = ["iis", "fw_fortigate"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-11)"
INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
LAB_INTERNAL = ["192.0.2.0/24"]
EMU_ONLY = {"LAB_INTERNAL": "the lab's documentation-range servers stand in for the district's internal networks (production: the class lookup / INTERNAL ranges)"}
RULE_TEXT = ['| cidr(source.ip, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])', '| class=/^[A-D]$/',
             '| class!=/^[A-D]$/', 'include=[class], strict=true)',
             '| block_ok := "false" | block_why := "inbound list hit (Low): never blocked automatically"',
             '// + ATTACKERIP with attacker_ip := destination.ip']
RULES = ["AIA-11", "AIA-11n", "AIA-11o"]


def detect(tables, ctx):
    g = {}
    for r in L.fw(tables) + L.iis(tables):
        if ctx.is_ti(r["source.ip"]):
            g.setdefault(("11", r["source.ip"], r.get("destination.ip") or r.get("host.name")), []).append(r)
    for r in L.fw(tables):
        if ctx.is_ti(r["destination.ip"]) and ip_in(r["source.ip"], INTERNAL + LAB_INTERNAL):
            # explicit row only: untagged = B is not a server; a class conflict (e.g. C+D) is still a server
            k = "11o" if ctx.is_classified_server(r["source.ip"]) else "11"
            g.setdefault((k, r["source.ip"], r["destination.ip"]), []).append(r)
    out = []
    for (k, a, b), rs in g.items():
        if k == "11":
            # review 3: inbound / non-server list hits are Low and never in the automated block set
            out.append(L.alert("AIA-11", min(x["@t"] for x in rs), "", ctx, "11 listed %s -> %s (%d)" % (a, b, len(rs)), src_ip=a,
                               via="fw", evidence="fw", rule="AIA-11", block_ok=False, block=False,
                               block_why="inbound list hit (Low): never blocked automatically"))
        else:
            # review 3: the LISTED REMOTE address is the block candidate (ATTACKERIP with attacker_ip :=
            # destination.ip): one public unicast address, not own / exclusion / allowlisted; the SERVER's class is
            # resolved over all memberships (X = conflict = no block; A = human-release hold); block_from = newest
            # supporting connection
            ok, why = L.block_check(b, ctx)
            cls = ctx.asset_class(a)
            if cls == "X" and ok:
                ok, why = False, "class conflict on the server"
            al = L.alert("AIA-11o", min(x["@t"] for x in rs), a, ctx, "11o server %s -> listed %s (%d)" % (a, b, len(rs)),
                         dst_ip=b, confidence="Medium", via="fw", evidence="fw", rule="AIA-11o")
            al.update({"src_ip": b, "attacker_ip": b, "block_ok": ok, "block": ok, "asset_class": cls,
                       "block_mode": "hold" if cls == "A" else "expire", "block_from": L.iso(max(x["@t"] for x in rs)),
                       "allowlisted": bool(ctx.allowlisted(b))})
            if why:
                al["block_why"] = why
            out.append(al)
    return out
