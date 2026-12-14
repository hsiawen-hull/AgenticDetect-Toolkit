"""Sentinel scheduled rule AIA-08w (microsoft/sentinel/rules/AIA-08w_InlineCodeReachedWeb.yaml, every 10 min over 40 min):
inline page code answered 200/500 with no exec or secret token (host still vulnerable).

Mirrors: scStatus in (200, 500); ReqText = request + url_decode(request) matches CodeShape and neither ExecTok nor
SecretTok (all verbatim); summarize per (cIP, Computer, sSiteName); AllowNets / AllowHosts; class by host then sIP.
Matrix ID AIA-08w (web view). review 1: (?i) code shape, '+' decoded as space.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-08w"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["W3CIISLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-08w_InlineCodeReachedWeb.yaml"
CODESHAPE = r'(?i)End[+ ]Sub|Sub[+ ]New|__ctrl|#If[+ ]|#Const|HttpContext|<%[@=#$:\s+]|runat=|Response\.Write|System\.(IO|Diagnostics|Net|Web|Reflection)\.'
EXECTOK = r'(?i)WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Response\.(WriteFile|TransmitFile)|WebClient|DownloadFile|DownloadString|FromBase64String|Request\.Headers\(|Server\.MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories|Enumerate)|cmd(\.exe)?(\s|\+)*/c|powershell'
SECRETTOK = r'(?i)MachineKey|ValidationKey|DecryptionKey|MachineKeySection|ConnectionStrings|web\.config'
RULES = ["AIA-08w"]
RULE_TEXT = S.BLOCK_RULE_TEXT + [CODESHAPE, EXECTOK, SECRETTOK, "| where scStatus in (200, 500)",
             '| extend ReqText = strcat(Req, " ", url_decode(replace_string(Req, "+", " ")))']
RC, RE, RS = kql_regex(CODESHAPE), kql_regex(EXECTOK), kql_regex(SECRETTOK)


def detect(tables, ctx):
    groups = {}
    for r in S.iis(tables):
        if r["_status"] not in (200, 500):
            continue
        req = "%s?%s" % (r.get("csUriStem") or "", r.get("csUriQuery") or "")
        text = req + " " + S.url_decode_plus(req)
        if not RC.search(text) or RE.search(text) or RS.search(text):
            continue
        groups.setdefault((r.get("cIP"), r.get("Computer"), r.get("sSiteName")), []).append(r)
    out = []
    for (src, comp, site), rs in groups.items():
        hk = host_key(comp)
        if S.suppressed(ctx, src, hk):
            continue
        out.append(S.alert("AIA-08w", max(r["_t"] for r in rs), hk, ctx, "%d inline-code request(s) from %s answered %s" % (
            len(rs), src, sorted({r["_status"] for r in rs})), src_ip=src, target_ip=sorted({r.get("sIP") for r in rs if r.get("sIP")}),
            first_ts=S.iso(min(r["_t"] for r in rs))))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
