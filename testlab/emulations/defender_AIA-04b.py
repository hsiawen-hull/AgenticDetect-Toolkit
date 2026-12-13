"""Defender XDR custom detection AIA-04b (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-04b"): certutil /
base64 decode, or an echo / Set-Content write, into a script page, over DeviceProcessEvents (NRT).

Mirrors (review 2 form): web-worker lineage first (worker or worker's child), then the three OR branches verbatim
(certutil -decode ... .<ext>; FromBase64String / base64 -d / -decode ... .<ext>; echo / set-content / ... .<ext>), a
web-root destination on the command line, deployment-tool / deployment-folder placeholders and the host allowlist. (defender_AIA-04.py covers AIA-04a.)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-04"
CONFIDENCE = "Medium"     # 2026-12-13: DECODE / WRITE step signal (High only through AIA-SEQ)
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-04b)"
RULES = ['AIA-04b']
CERTUTIL = r'(?i)[-/]decode(hex)?\b.*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
DECODE = r'(?i)(frombase64string|base64\s+(-d|--decode)|[-/]decode).*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
WRITE = r'(?i)\b(echo|set-content|out-file|add-content|writeallbytes|writealltext)\b.*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
# review 6: the page must be the PARSED OUTPUT DESTINATION (certutil -decode output argument, > / >> target,
# Set-Content / Out-File / Add-Content -Path, File.WriteAll* / AppendAllText first argument) - replaces the web-root-anywhere check
DEST = r'''(?i)^(([^""'^]|\^.|""[^""]*""|'[^']*')*|[^""']*\s[-/](c|command)\s+""([^""']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?(""[^""]*""|'[^']*'|[^\s""']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&""']|""[^""]*""|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)(""[^""]*(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)[^""]*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)""|'[^']*(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)[^']*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)'|[^\s""'<>|&;]*(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)[^\s""'<>|&;]*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx))([\s""');&|,]|$)'''
CERT_IMG = 'FileName =~ "certutil.exe" and ProcessCommandLine matches regex'
DEPLOY = '| where InitiatingProcessFileName !in~ ("__AIA_DEPLOY_TOOL_1__", "__AIA_DEPLOY_TOOL_2__") and not(ProcessCommandLine has_any ("__AIA_EXCLUDE_DEPLOY_FOLDER_1__", "__AIA_EXCLUDE_DEPLOY_FOLDER_2__"))'
ALLOW = '| where tolower(tostring(split(DeviceName, ".")[0])) !in ("__aia_allow_host_1__", "__aia_allow_host_2__")'
RULE_TEXT = [CERTUTIL, DECODE, WRITE, '| where ProcessCommandLine matches regex @"' + DEST + '"', CERT_IMG, DEPLOY, ALLOW]
RWR = kql_regex(DEST)
DEPLOY_TOOLS = ("__aia_deploy_tool_1__", "__aia_deploy_tool_2__")
DEPLOY_FOLDERS = ("__aia_exclude_deploy_folder_1__", "__aia_exclude_deploy_folder_2__")
RC, RD, RW = kql_regex(CERTUTIL), kql_regex(DECODE), kql_regex(WRITE)


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        cmd = r.get("ProcessCommandLine") or ""
        # review 2: web-worker lineage on EVERY branch; round 6: the page is the parsed output destination (DEST); deployment tools/folders excluded
        if not worker_context(r):
            continue
        hit = ((r.get("FileName") or "").lower() == "certutil.exe" and RC.search(cmd)) or RD.search(cmd) or RW.search(cmd)
        if not hit or not RWR.search(cmd):
            continue
        if (r.get("InitiatingProcessFileName") or "").lower() in DEPLOY_TOOLS or any(x in cmd.lower() for x in DEPLOY_FOLDERS):
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):
            continue
        out.append(_kql.alert(r, "Timestamp", hk, ctx, "decode/write into a script page: %s" % cmd[:120], rule="AIA-04b", via="edr",
                              step="DECODE" if _kql._SRX["decode_verb"].search(cmd.lower()) else "WRITE"))
    return out
