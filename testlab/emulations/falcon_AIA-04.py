"""Falcon custom IOA rules AIA-04a..04d (crowdstrike/falcon_custom_ioa.md, ### AIA-04):
04a File Creation (Win): Image WEBWORKER, File path WEBROOT_PAGE, exclude TEMP_ASPNET
04b1 Process Creation (Win): Parent WEBWORKER, Image (certutil|powershell|pwsh|cmd).exe, Command line decode-into-web-root
    regex, exclude APP_WRITE_PATHS        (review 2: decoders need web-worker lineage)
04b2 Process Creation (Win): Grandparent WEBWORKER, Parent SHELL, same image / command line / exclude
04c1 File Creation (Win): Parent WEBWORKER, Grandparent exclude DEPLOY_PARENTS, Image (certutil|cmd|powershell|pwsh).exe,
    File path WEBROOT_PAGE, exclude TEMP_ASPNET + APP_WRITE_PATHS
04c2 File Creation (Win): Grandparent WEBWORKER, Parent SHELL, same image / path / excludes
04c3 removed in review 2 (decode without web-worker lineage = LogScale hunting H-04b, never High / Block)
Parent / Grandparent / Command line of a File Creation event = the writing process (ContextProcessId).
04d File Creation (Linux): Image WEBWORKER_PAGE (Linux), File path /var/www|srv/www|usr/share/nginx|opt/tomcat*/webapps page
review 4: the page-write rules (04a, 04c1, 04c2, 04d) use WEBWORKER_PAGE (no java: a Java build tool writes .jsp
files into webapps routinely). 04a2 (Win) / 04d2 (Linux): JAVA_WORKER image whose own Command line matches
JAVA_APPSERVER (Tomcat Bootstrap / JBoss / WebLogic / WebSphere), exclude TEMP_ASPNET + APP_WRITE_PATHS + JAVA_WORK.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _falcon_ioa as F  # noqa: E402

PLATFORM = "falcon"
AIA = "AIA-04"
CONFIDENCE = "Medium"   # 2026-12-13: WRITE / DECODE step signals; page-write Block = T0, 04b Detect
VIA = ["edr"]
TABLES = ["falcon"]
RULE_REF = "crowdstrike/falcon_custom_ioa.md (AIA-04a..04d)"
IMG_B = r'.*\\(certutil|powershell|pwsh|cmd)\.exe'
# review 6: DECODE_TO_PAGE - the page is the PARSED OUTPUT DESTINATION of the decode (shared building block)
CMD_B = r'''((([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-/](c|command)\s+"([^"']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)|(([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-/](c|command)\s+"([^"']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$).*(FromBase64String|base64\s+-d)|(([^"'^]|\^.|"[^"]*"|'[^']*')*(FromBase64String|base64\s+-d)([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-/](c|command)\s+"([^"']|'[^']*')*(FromBase64String|base64\s+-d)([^"']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)).*'''
IMG_C = r'.*\\(certutil|cmd|powershell|pwsh)\.exe'
DEPLOY = r'.*\\(msdeploy|WMSvc|Agent\.Worker|Agent\.Listener|Tentacle|TeamCity[^\\]*|BuildAgent[^\\]*|octo|devenv|MSBuild|robocopy|ccmexec|IntuneManagementExtension)\.exe'
APPW = r'.*\\(App_Data|aspnet_client)\\.*'
PATH_D = r'.*/(var/www|srv/www|usr/share/nginx|opt/tomcat[^/]*/webapps)/.*\.(php|phtml|jsp|jspx)'
RULE_TEXT = [F.WEBROOT_PAGE, F.TEMP_ASPNET, IMG_B, IMG_C, DEPLOY, APPW, PATH_D,
             "WEBWORKER_PAGE (Win)  " + F.WEBWORKER_PAGE, "WEBWORKER_PAGE (Lin)  " + F.WEBWORKER_PAGE_LIN,
             "JAVA_APPSERVER        " + F.JAVA_APPSERVER, "JAVA_WORK (exclude)   " + F.JAVA_WORK,
             "| — | — | JAVA_WORKER (Win) | JAVA_APPSERVER | include WEBROOT_PAGE, **exclude** TEMP_ASPNET + APP_WRITE_PATHS + JAVA_WORK |",
             "`AIA-04b1 Medium: web-worker child decodes into web root` | Process Creation (Win) | — | WEBWORKER (Win)",
             "`AIA-04b2 Medium: shell under web worker decodes into web root` | Process Creation (Win) | WEBWORKER (Win) | SHELL (Win)",
             "| WEBWORKER_PAGE (Win) | — | include WEBROOT_PAGE, **exclude** TEMP_ASPNET + APP_WRITE_PATHS + JAVA_WORK (review 6",
             "DECODE_TO_PAGE        " + CMD_B,
             "| DECODE_TO_PAGE (review 6: the page is the parsed output destination), **exclude** APP_WRITE_PATHS | — | Detect (step signal"]
# review 6: these literals live in the file's shared definitions section (referenced from the rule body by name);
# every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [F.WEBROOT_PAGE, F.TEMP_ASPNET, "DECODE_TO_PAGE        " + CMD_B] + [l for l in RULE_TEXT if l.startswith(("WEBWORKER_PAGE (", "JAVA_APPSERVER ", "JAVA_WORK ("))]
RULES = ["AIA-04a", "AIA-04a2", "AIA-04b1", "AIA-04b2", "AIA-04c1", "AIA-04c2", "AIA-04d", "AIA-04d2"]
EXCL_C = "(%s)|(%s)" % (F.TEMP_ASPNET, APPW)
EMU_ONLY = {"EXCL_C": "the TEMP_ASPNET and APP_WRITE_PATHS excludes combined into one regex (each is drift-checked in RULE_TEXT); the console applies them as separate excludes"}


def detect(tables, ctx):
    out = []
    # review 3: + APP_WRITE_PATHS; review 6: + JAVA_WORK (the Tomcat service image writes its JSP compile output)
    for e in F.match_file(tables, image=F.WEBWORKER_PAGE, path=F.WEBROOT_PAGE, exclude_path="(%s)|(%s)" % (EXCL_C, F.JAVA_WORK)):
        out.append(F.alert("AIA-04a Medium: web worker writes script page in web root", e, ctx, e.get("TargetFileName", ""), confidence="Medium", step="WRITE"))
    excl_j = "(%s)|(%s)" % (EXCL_C, F.JAVA_WORK)
    for e in F.match_file(tables, image=F.JAVA_WORKER, path=F.WEBROOT_PAGE, exclude_path=excl_j, cmd=F.JAVA_APPSERVER):
        out.append(F.alert("AIA-04a2 Medium: Java app server writes script page in web root", e, ctx, e.get("TargetFileName", ""), confidence="Medium", step="WRITE"))
    for name, kw in (("AIA-04b1 Medium: web-worker child decodes into web root", dict(parent=F.WEBWORKER)),
                     ("AIA-04b2 Medium: shell under web worker decodes into web root", dict(gp=F.WEBWORKER, parent=F.SHELL))):
        for e in F.match_proc(tables, image=IMG_B, cmd=CMD_B, **kw):
            if F.full(APPW, e.get("CommandLine")):           # Command line exclude APP_WRITE_PATHS
                continue
            out.append(F.alert(name, e, ctx, e.get("CommandLine", "")[:100], confidence="Medium", step="DECODE"))
    seen = set()
    for name, kw in (("AIA-04c1 Medium: web-worker child writes script page in web root",
                      dict(image=IMG_C, parent=F.WEBWORKER_PAGE, exclude_gp=DEPLOY)),
                     ("AIA-04c2 Medium: shell under web worker writes script page in web root",
                      dict(image=IMG_C, gp=F.WEBWORKER_PAGE, parent=F.SHELL))):
        for e in F.match_file(tables, path=F.WEBROOT_PAGE, exclude_path=EXCL_C, **kw):
            if id(e) not in seen:
                seen.add(id(e))
                out.append(F.alert(name, e, ctx, e.get("TargetFileName", ""), confidence="Medium", step="WRITE"))
    for e in F.match_file(tables, image=F.WEBWORKER_PAGE_LIN, path=PATH_D, platform="Lin"):
        out.append(F.alert("AIA-04d Medium: Linux web worker writes script page", e, ctx, e.get("TargetFileName", ""), confidence="Medium", step="WRITE"))
    for e in F.match_file(tables, image=F.JAVA_WORKER_LIN, path=PATH_D, platform="Lin", cmd=F.JAVA_APPSERVER,
                          exclude_path="(%s)|(%s)" % (F.JAVA_WORK, APPW)):
        out.append(F.alert("AIA-04d2 Medium: Linux Java app server writes script page", e, ctx, e.get("TargetFileName", ""), confidence="Medium", step="WRITE"))
    return out
