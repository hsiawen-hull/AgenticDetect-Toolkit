"""FortiSIEM rules "AIA-03c1 Medium" (single secret-reading page-code request) and "AIA-03c High" (corroborated)
(### AIA-03, reviews 1-2). <SECRETREQ> = IIS-Web-* AND (uriStem|uriQuery CODE) AND (uriStem|uriQuery SECRETW)
AND httpStatusCode = 200 <NOT_ALLOW>. 03c1: COUNT >= 1 / srcIpAddr, hostName, 300 s. 03c High (review 2): Any =
<WEBREQ> = <SECRETREQ> OR <CMDREQ> (each request once) COUNT >= 2 AND Secret COUNT >= 1, same srcIpAddr, sliding
1800 s. <CMDREQ> is shared with fortisiem_AIA-05.py.
"""
import importlib.util
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

_sp = importlib.util.spec_from_file_location("fsm05", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                   "fortisiem_AIA-05.py"))
F05 = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(F05)

PLATFORM = "fortisiem"
AIA = "AIA-03w"
CONFIDENCE = "High"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-03c)"
RULES = ["AIA-03c1", "AIA-03c"]
RULE_TEXT = [F.CODE, F.SECRETW, 'AND httpStatusCode = 200 <NOT_ALLOW>',
             "SubPattern `Any` = `<WEBREQ>` = `<SECRETREQ> OR <CMDREQ>`", "`Any AND Secret`",
             "`Any.srcIpAddr = Secret.srcIpAddr AND Any.hostName = Secret.hostName`",
             "| — / `srcIpAddr, hostName` | 1800 s (sliding per source + host) | as 03c1 |"]
# review 6: these literals live in the file's shared definitions section (paste-in regexes), referenced from the
# rule body by name; every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1)]


secret_req = F05.secret_req


def detect(tables, ctx):
    w = [e for e in F.events(tables, ctx) if F.iis(e) and F.not_allow(ctx, e)]
    sec = [e for e in w if secret_req(e)]
    out = []
    for (src, host), g in F.group(sec, lambda e: (e["srcIpAddr"], e["hostName"])).items():
        out.append(F.alert("AIA-03c1 Medium: exploit request reads keys (single request)", g[:1], ctx, "%s -> %s" % (
            src, g[0]["uriStem"][:80]), confidence="Medium"))
    for (src, host), g in F.group(sec, lambda e: (e["srcIpAddr"], e["hostName"])).items():   # 2026-12-13: per source + host
        anyreq = [e for e in w if e["srcIpAddr"] == src and e["hostName"] == host and (F05.cmd_req(e) or secret_req(e))]
        pair = next(([s, e] for s in g for e in anyreq if e is not s and abs(e["t"] - s["t"]) <= 1800), None)
        if pair:
            out.append(F.alert("AIA-03c High: exploit requests read keys, corroborated", pair[:1], ctx, "%s: a secret "
                               "request + another secret/command request within 30 min" % src, confidence="High"))
    return out
