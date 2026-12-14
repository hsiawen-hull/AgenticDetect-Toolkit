"""LogScale query "AIA-08w Medium: injected page code reached, no execution" (crowdstrike/aia_logscale.md, ### AIA-08w).
Mirrors: status 200 or 500; CODESHAPE /i on the decoded u (WEBNORM, review 1); u !~ the exec+secret list /i
(verbatim); groupBy(source.ip, host.name). Counted as AIA-08 (web view).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-08w"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-08w)"
RULES = ["AIA-08w"]
NOT = r'WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell|MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config'
RULE_TEXT = [L.CODESHAPE, NOT, '| u := format("%s?%s", field=[upath, uquery])',
             '// + ATTACKERIP with attacker_ip := source.ip, TARGETS, block_from := last (alert conventions)']
RC, RN = L.ls_regex(L.CODESHAPE, re.I), L.ls_regex(NOT, re.I)


def detect(tables, ctx):
    g = {}
    for r in L.iis(tables):
        if r["http.response.status_code"] not in (200, 500):
            continue
        if not RC.search(r["u"]) or RN.search(r["u"]):     # decoded path?query (WEBNORM, review 1)
            continue
        g.setdefault((r["source.ip"], r["host.name"]), []).append(r)
    return [L.alert("AIA-08w", min(x["@t"] for x in rs), h, ctx, "%d inline-code request(s) from %s" % (len(rs), s), src_ip=s, tables=tables, rule="AIA-08w",
                    block_from=max(x["@t"] for x in rs),
                    _ev_ips=sorted({x.get("destination.ip") for x in rs} - {None, ""}))
            for (s, h), rs in g.items()]
