"""FortiSIEM rules "AIA-14c/14s/14p/14l/14f/14a Medium: the server conducts internal network / identity reconnaissance
[step=NETRECON]" (fortinet/fortisiem/aia_rules_fortisiem.md, ### AIA-14; design addition 2026-12-13, SPEC steps table NETRECON).
Notification only (the source is our own server: never [R] / [D]); every incident carries aiaStep = NETRECON and feeds
AIA-SEQ (only the endpoint forms 14c / 14s / 14p / 14l can be its Edr step).

  14c  <PROC> AND <STEP:NETRECON> AND <LINEAGE> (command form; _fortisiem.host_step precedence, one event = one step)
  14s  Win-Sysmon-3-Network-Connect outbound to AIA-Internal-Nets, COUNT(DISTINCT destIpAddr) >= 20 / hostName, 300 s
  14p  the same, COUNT(DISTINCT destIpPort) >= 15 / hostName, destIpAddr, 300 s
  14l  LDAP (389/636/3268/3269) connections of a process the web worker started (ProcessGuid join to its Sysmon 1 event:
       Shell.procGuid = Ldap.procGuid), COUNT >= 30 / hostName, 300 s (the worker's own binds never count)
  14f  FortiGate traffic with an A-D server as the SOURCE to AIA-Internal-Nets, COUNT(DISTINCT destIpAddr) >= 20 /
       srcIpAddr (copy 14fp: COUNT(DISTINCT destIpPort) >= 15 / srcIpAddr, destIpAddr), 300 s; hostName = the ONE CMDB
       device of srcIpAddr
  14a  Win-Security-4625 / 4771 on the DC, COUNT(DISTINCT user) >= 10 / srcIpAddr, 600 s; hostName = the ONE CMDB device
       of srcIpAddr
<NETEXEMPT> = AIA-NetRecon-Exempt (scanner / management / DC roles) + AIA-Allowlist: ctx.netrecon_excluded.
Windows are per host, sliding (_seq.scan_bursts / spray_bursts: one incident at the event that crosses the threshold,
the next only after a full window).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402
import _seq  # noqa: E402
from _framework import ip_in, iso  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-14"
CONFIDENCE = "Medium"
VIA = ["edr", "fw", "auth"]
TABLES = ["sysmon", "fw_fortigate", "windows_security"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-14)"
RULES = ["AIA-14c", "AIA-14s", "AIA-14p", "AIA-14l", "AIA-14f", "AIA-14a"]
N14C = "AIA-14c Medium: web worker ran network / AD reconnaissance [step=NETRECON]"
N14S = "AIA-14s Medium: server connects to many internal hosts (endpoint) [step=NETRECON]"
N14P = "AIA-14p Medium: server probes many ports on one internal host (endpoint) [step=NETRECON]"
N14L = "AIA-14l Medium: LDAP burst from a child of the web worker [step=NETRECON]"
N14F = "AIA-14f Medium: server scans internal hosts (FortiGate east-west) [step=NETRECON]"
N14A = "AIA-14a Medium: authentication spray from a server [step=NETRECON]"
SYSMON3 = 'eventType = "Win-Sysmon-3-Network-Connect" AND <INTERNAL> AND <NETEXEMPT>'
LDAPPORTS = "destIpPort IN (389, 636, 3268, 3269)"
AUTHEV = 'eventType IN ("Win-Security-4625", "Win-Security-4771") AND <NETEXEMPT>'
FWEV = 'eventType REGEXP "^(FortiGate-traffic|PAN-OS-TRAFFIC)" AND srcIpAddr IN Group:AIA-Servers AND <INTERNAL> AND <NETEXEMPT>'
RULE_TEXT = ["`%s`" % n for n in (N14C, N14S, N14P, N14L, N14F, N14A)] + [
    "`<PROC> AND <STEP:NETRECON> AND <LINEAGE>`", SYSMON3, "**`COUNT(DISTINCT destIpAddr) >= 20`** / `hostName` | 300 s, sliding per host",
    "**`COUNT(DISTINCT destIpPort) >= 15`** / `hostName, destIpAddr` | 300 s, sliding per host", LDAPPORTS,
    "`Shell.hostName = Ldap.hostName AND Shell.procGuid = Ldap.procGuid`", "**`COUNT(*) >= 30`** (Ldap) / `hostName` | 300 s, sliding per host",
    FWEV, "**`COUNT(DISTINCT destIpAddr) >= 20`** / `srcIpAddr` (or **`COUNT(DISTINCT destIpPort) >= 15`** / `srcIpAddr, destIpAddr`, copy `AIA-14fp`) | 300 s, sliding per host",
    AUTHEV, "**`COUNT(DISTINCT user) >= 10`** / `srcIpAddr` | **600 s**, sliding per host",
    "`<NETEXEMPT>` = `NOT hostName IN Group:AIA-NetRecon-Exempt AND NOT srcIpAddr IN\nGroup:AIA-Allowlist`",
    "**never `[R]` / `[D]`**",
    # the step regexes (paste-in definitions)
    "STP_NETRECON " + F.STP_NETRECON, "STP_NETRIMG " + F.STP_NETRIMG,
    '`<STEP:NETRECON>` = `( command REGEXP "<STP_NETRECON>" OR procName REGEXP "<STP_NETRIMG>" ) AND NOT <ABOVE:NETRECON>`']
SHARED_TEXT = ["STP_NETRECON " + F.STP_NETRECON, "STP_NETRIMG " + F.STP_NETRIMG,
               '`<STEP:NETRECON>` = `( command REGEXP "<STP_NETRECON>" OR procName REGEXP "<STP_NETRIMG>" ) AND NOT <ABOVE:NETRECON>`']
EMU_ONLY = {"NAMES": "the six rule names (each bound in RULE_TEXT) passed to F.alert",
            "LDAP": "the LDAP ports of LDAPPORTS (bound literal) as integers"}
NAMES = (N14C, N14S, N14P, N14L, N14F, N14A)
LDAP = (389, 636, 3268, 3269)


def internal(ip):
    return ip_in(ip or "", F.INTERNAL_NETS)


def _alert(name, e, ctx, why, via, host, full):
    a = F.alert(name, [e], ctx, why, step="NETRECON", confidence="Medium", block_ok=False)
    a["host"], a["hostFull"], a["via"] = host, full or host, via
    a["asset_class"] = ctx.asset_class(host)
    return a


def detect(tables, ctx):
    evs = F.events(tables, ctx)
    out = []
    # 14c: the command form under the worker lineage, one event = one step
    for g in F.windowed([e for e in evs if F.proc(e) and F.lineage(e) and F.host_step(e) == "NETRECON"],
                        lambda e: (e["hostName"], e["command"])):
        out.append(F.alert(N14C, g, ctx, g[0]["command"][:100], step="NETRECON", confidence="Medium", block_ok=False))
    # 14s / 14p / 14l: Sysmon 3 outbound to internal addresses from a non-exempt host
    s3 = [e for e in evs if e["eventType"] == "Win-Sysmon-3-Network-Connect" and internal(e.get("destIpAddr")) and
          e.get("destIpAddr") != e.get("srcIpAddr") and not ctx.netrecon_excluded(e["hostName"])]
    starts = {e.get("procGuid"): e for e in evs if F.proc(e) and F.lineage(e) and e.get("procGuid")}
    conns = [{"host": e["hostName"], "ident": e["hostName"], "t": e["t"], "dst": e["destIpAddr"], "port": e["destIpPort"],
              "lineage": e.get("procGuid") in starts, "via": "edr", "_e": e} for e in s3]
    byt = {(c["host"], c["t"]): c["_e"] for c in conns}
    for name, kw in ((N14S, {"n_ports": 10 ** 9, "ldap_burst": 0}), (N14P, {"n_ips": 10 ** 9, "ldap_burst": 0}),
                     (N14L, {"n_ips": 10 ** 9, "n_ports": 10 ** 9, "ldap_burst": 30})):
        for b in _seq.scan_bursts(conns, window=300, **kw):
            e = byt[(b["host"], b["t"])]
            out.append(_alert(name, e, ctx, b["ev"], "edr", e["hostName"], e.get("hostFull")))
    # 14f: FortiGate east-west, the server is the SOURCE (srcIpAddr -> exactly one CMDB device)
    fw = []
    for e in evs:
        if not e["eventType"].startswith("FortiGate-traffic"):
            continue
        h = ctx.host_of_ip(e.get("srcIpAddr"))
        if h and e.get("srcIpAddr") in ctx.server_ips() and internal(e.get("destIpAddr")) and \
                not ctx.netrecon_excluded(h) and not ctx.allowlisted(e.get("srcIpAddr")):
            fw.append({"host": h, "ident": h, "t": e["t"], "dst": e["destIpAddr"], "port": 0, "via": "fw", "_e": e})
    for b in _seq.scan_bursts(fw, window=300, n_ports=10 ** 9, ldap_burst=0):
        e = next(x["_e"] for x in fw if x["host"] == b["host"] and x["t"] == b["t"])
        out.append(_alert(N14F, e, ctx, b["ev"], "fw", b["host"], ""))
    # 14a: 4625 / 4771 on the DC, the source address -> exactly one CMDB device
    fails = []
    for e in evs:
        if e["eventType"] in ("Win-Security-4625", "Win-Security-4771"):
            h = ctx.host_of_ip(e.get("srcIpAddr"))
            if h and not ctx.netrecon_excluded(h) and not ctx.allowlisted(e.get("srcIpAddr")):
                fails.append({"host": h, "ident": h, "t": e["t"], "account": e.get("user"), "via": "auth", "_e": e})
    for b in _seq.spray_bursts(fails, window=600, n_accounts=10):
        e = next(x["_e"] for x in fails if x["host"] == b["host"] and x["t"] == b["t"])
        out.append(_alert(N14A, e, ctx, b["ev"], "auth", b["host"], ""))
    for a in out:
        a["Timestamp"] = a.get("Timestamp") or iso(0)
    return out
