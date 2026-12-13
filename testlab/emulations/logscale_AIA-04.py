"""LogScale queries "AIA-04 High: web worker writes a script page, or something decodes one into a web root"
(crowdstrike/aia_logscale.md): 04a NewScriptWritten|WebScriptFileWritten by a web worker (ContextImageFileName), script
extension under a web root (review 1), not Temporary ASP.NET Files, not App_Data / aspnet_client; 04b ProcessRollup2 certutil|powershell|pwsh|cmd with a decode into a web-root
script page with a web-worker parent or grandparent (review 2) and not into App_Data / aspnet_client. Regexes
verbatim, /i. review 4: 04a writer identity verified - native workers by image; java / javaw only when the
writing JVM's command line (ProcessRollup2 joined on ContextProcessId = TargetProcessId) names an app server; Tomcat
work/Catalina excluded.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-04"
CONFIDENCE = "Medium"   # 2026-12-13: WRITE / DECODE step signals
VIA = ["edr"]
TABLES = ["falcon"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-04)"
RULES = ["AIA-04a", "AIA-04b"]
CTX = r'\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$'
JCTX = r'\\(java|javaw)\.exe$'
JAPP = r'org\.apache\.catalina\.startup\.Bootstrap|-Dcatalina\.base=|jboss-modules\.jar|weblogic\.Server|com\.ibm\.ws\.runtime'
JWORK = r'[\\\/]work[\\\/]Catalina[\\\/]'
EXT = r'\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$'
EXCL = r'\\(App_Data|aspnet_client)\\'
FN = r'^(certutil|powershell|pwsh|cmd)\.exe$'
CMD = r'-decode(hex)?\s|FromBase64String|base64\s+-d'
# review 6: DESTPAGE - the page is the PARSED OUTPUT DESTINATION of the decode (second CommandLine filter)
DEST = L.DEST04B
CMDEXCL = r'\\(App_Data|aspnet_client)\\'
RULE_TEXT = [CTX, EXT, EXCL, FN, "| CommandLine=/" + CMD + "/i\n// review 6", "| CommandLine=/" + DEST + "/i", "| TargetFileName!=/Temporary ASP\\.NET Files/i", "| CommandLine!=/" + CMDEXCL + "/i",
             "// 04b: certutil / base64 decode into a web root, WEB-WORKER LINEAGE REQUIRED (review 2)",
             "// H-04b (HUNTING ONLY, no alert)", "| ContextImageFileName=/" + CTX + "/i or (ContextImageFileName=/" + JCTX + "/i WriterCommandLine=/" + JAPP + "/)",
             "| TargetFileName!=/" + JWORK + "/i"]
RCTX, REXT, RFN, RCMD, REXCL, RCMDX, RJCTX, RJWORK, RDEST = (L.ls_regex(x, re.I) for x in (CTX, EXT, FN, CMD, EXCL, CMDEXCL, JCTX, JWORK, DEST))
RJAPP = L.ls_regex(JAPP)


def writer_ok(tables, e):
    ci = e.get("ContextImageFileName") or ""
    if RCTX.search(ci):
        return True
    if RJCTX.search(ci):
        procs = {(p.get("aid"), p.get("TargetProcessId")): p for p in L.falcon(tables, "ProcessRollup2")}
        w = procs.get((e.get("aid"), e.get("ContextProcessId"))) or {}
        return bool(RJAPP.search(w.get("CommandLine") or ""))
    return False


def detect(tables, ctx):
    out = []
    for e in L.falcon(tables, ("NewScriptWritten", "WebScriptFileWritten")):
        tf = e.get("TargetFileName") or ""
        if e.get("event_platform") == "Win" and writer_ok(tables, e) and REXT.search(tf) \
                and not re.search(r"Temporary ASP\.NET Files", tf, re.I) and not REXCL.search(tf) and not RJWORK.search(tf):
            out.append(L.alert("AIA-04 Medium", e["@t"], e.get("ComputerName"), ctx, "04a %s wrote %s" % (
                e.get("ContextBaseFileName"), tf), confidence="Medium", step="WRITE"))
            out[-1]["_event"] = e       # the Falcon event (host identity for AIA-SEQ, review 9)
    for e in L.falcon(tables, "ProcessRollup2"):
        cl = e.get("CommandLine") or ""
        # review 2: web-worker parent or grandparent required; approved write folders excluded (<DEPLOY_IDENTITY>
        # has no lab value); no lineage = H-04b hunting, no alert
        if e.get("event_platform") == "Win" and RFN.search(e.get("FileName") or "") and RCMD.search(cl) and RDEST.search(cl) \
                and not RCMDX.search(cl) and L.worker_lineage(tables, e):
            out.append(L.alert("AIA-04 Medium", e["@t"], e.get("ComputerName"), ctx, "04b %s" % cl[:100], confidence="Medium",
                               step="DECODE" if RCMD.search(cl) else "WRITE"))
    return out
