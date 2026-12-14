"""Sentinel NRT rule AIA-04 (decode) (microsoft/sentinel/rules/AIA-04b_DecodeIntoScriptPage.yaml): certutil / base64 decode or
echo into a script page, over DeviceProcessEvents. Same three OR branches as Defender AIA-04b (verbatim), plus
AllowHosts / ClassByHost.
v0.1.2-test (easy import): no placeholders - the destination may also be under an AIA_Config WebRoot (each configured root
is replaced by the built-in token \\wwwroot\\ in the lower-cased line before the unchanged destination regex decides:
_sentinel.rooted_search), and approved deployment tools / staging folders come from AIA_Config DeployTool / DeployFolder
(_sentinel.deploy_excluded). Title = AIA-04b; pilot scope = ALERT_FILTER.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex, ts  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-04"
CONFIDENCE = "Medium"     # 2026-12-13: WRITE / DECODE step signal (SPEC "High = sequence")
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-04b_DecodeIntoScriptPage.yaml"
RULES = ['AIA-04b']
CERTUTIL = r'(?i)[-/]decode(hex)?\b.*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
DECODE = r'(?i)(frombase64string|base64\s+(-d|--decode)|[-/]decode).*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
WRITE = r'(?i)\b(echo|set-content|out-file|add-content|writeallbytes|writealltext)\b.*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
# review 6: the page must be the PARSED OUTPUT DESTINATION (certutil -decode output argument, > / >> target,
# Set-Content / Out-File / Add-Content -Path, File.WriteAll* / AppendAllText first argument) - replaces the web-root-anywhere check
DEST = r'''(?i)^(([^""'^]|\^.|""[^""]*""|'[^']*')*|[^""']*\s[-/](c|command)\s+""([^""']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?(""[^""]*""|'[^']*'|[^\s""']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&""']|""[^""]*""|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)(""[^""]*(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/)[^""]*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)""|'[^']*(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/)[^']*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)'|[^\s""'<>|&;]*(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/)[^\s""'<>|&;]*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx))([\s""');&|,]|$)'''
CERT_IMG = 'FileName =~ "certutil.exe" and ProcessCommandLine matches regex'
DEST_LINE = '| mv-apply R = WebRoots to typeof(string) on (summarize DestOK = countif(' + S.ROOTED_CMD + ' matches regex @"' + DEST + '") > 0)'
RULE_TEXT = [CERTUTIL, DECODE, WRITE, '| extend Cmd = tolower(ProcessCommandLine)\n  ' + DEST_LINE + '\n  | where DestOK', CERT_IMG,
             S.DEPLOY_WHERE, S.DEPLOY_TOOLS, S.DEPLOY_FOLDERS, S.DCMD, S.DEPLOY_APPLY, S.LINEAGE_LINE] + S.CFG_TEXT
RWR = kql_regex(DEST)
RC, RD, RW = kql_regex(CERTUTIL), kql_regex(DECODE), kql_regex(WRITE)


STEPEXPR = '| extend AIA_ID = "AIA-04", AIA_Rule = "AIA-04b", Step = iff(tolower(ProcessCommandLine) matches regex @"' + _kql.STEP_DECODE_VERB + '", "DECODE", "WRITE")'
RULE_TEXT = RULE_TEXT + [STEPEXPR, '| extend AIA_Title = strcat(AIA_Rule, '] + S.pilot_text("endpoint")
ALERT_FILTER = S.pilot_ok
RDV = kql_regex(_kql.STEP_DECODE_VERB)


def hit(r, ctx=None):
    """The full AIA-04b predicate on one DeviceProcessEvents row (allowlist excluded); reused by AIA-SEQ (ProcSteps IsPage
    carries the same destination / deployment text). ctx = the AIA_Config rows (WebRoot / DeployTool / DeployFolder)."""
    cmd = r.get("ProcessCommandLine") or ""
    # review 2: worker lineage on every branch; round 6: the page is the parsed output destination (DEST); deployment tools/folders excluded
    if not worker_context(r):
        return False
    if not (((r.get("FileName") or "").lower() == "certutil.exe" and RC.search(cmd)) or RD.search(cmd) or RW.search(cmd)):
        return False
    if not S.rooted_search(cmd.lower(), S.web_roots(ctx), RWR):
        return False
    if S.deploy_excluded(ctx, r.get("InitiatingProcessFileName"), cmd, r.get("FileName")):
        return False
    return True


def step_of(r):
    return "DECODE" if RDV.search((r.get("ProcessCommandLine") or "").lower()) else "WRITE"


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not hit(r, ctx):
            continue
        cmd = r.get("ProcessCommandLine") or ""
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-04b", ts(r.get("TimeGenerated")), hk, ctx, "decode/write into a page: %s" % cmd[:120],
                           step=step_of(r)))
    return out
