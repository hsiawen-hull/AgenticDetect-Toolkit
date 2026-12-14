"""Sentinel NRT rule AIA-04 (microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml): web worker (or a download /
decode tool into a web root) wrote a script page, over DeviceFileEvents. Same where-clauses as Defender AIA-04a
(verbatim regexes), CMS placeholders unset, plus AllowHosts / ClassByHost. review 1: web roots only
(inetpub/wwwroot/htdocs/webapps/var/www + __AIA_WEBROOT_n__ placeholders, unset here).
2026-12-13: the writer branch carries the __AIA_WEBROOT_n__ placeholders too (it is a subset of the parent-is-worker branch,
so detection is unchanged); the CMS-folder exclusion is a BOUNDED path prefix (was has_any = a term match).
v0.1.2-test (easy import): no placeholders - extra web roots (AIA_Config WebRoot, path prefix) and CMS folders (CmsExclude,
bounded folder prefix) come from the AIA_Config watchlist (ctx.config, _sentinel.site_dirs / under_dirs); the alert title
names the exact rule (AIA-04a); the pilot scope is ALERT_FILTER (_sentinel.pilot_ok).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex, ts, WEB_WORKERS  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-04"
CONFIDENCE = "Medium"     # 2026-12-13: WRITE step signal (SPEC "High = sequence")
VIA = ["edr"]
TABLES = ["DeviceFileEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml"
RULES = ['AIA-04a']
EXT = r'(?i)\.(aspx|ashx|asmx|asp|asa|cer|cshtml|vbhtml|svc|php[0-9]?|phtml|phar|jsp|jspx|jspf)$'
WEBROOT = r'(?i)(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/)'
CMS_KEY = '| extend CmsKey = strcat(replace_string(FolderPath, "/", @"\\"), @"\\")'
CMS_LINE = S.CMS_APPLY + '\n  | where not(InCms)'
WRITERS = ("certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "expand.exe", "extrac32.exe", "esentutl.exe")
WEBROOT_ONLY = '| where InRoot\n  | mv-apply C = CmsDirs'   # review 1 (v0.1.2-test: InRoot = built-in roots or AIA_Config WebRoot)
IN_ROOT = '| extend InRoot = CfgRoot or FolderPath matches regex @"' + WEBROOT + '"'
RULE_TEXT = [EXT, "\n          and InRoot)\n", IN_ROOT, S.CFG_ROOT, '(InitiatingProcessFileName in~ (' + ", ".join('"%s"' % w for w in WRITERS) + ")",
             '| where not(FolderPath has @"\\Temporary ASP.NET Files\\")', WEBROOT_ONLY]
# review 6: bind every implemented predicate (writer-branch worker parents, CMS placeholders, Tomcat compile output)
JWORK_LINE = '| where not(FolderPath matches regex @"(?i)[\\\\/]work[\\\\/]Catalina[\\\\/]")'
RULE_TEXT = RULE_TEXT + [
    'and (InitiatingProcessParentFileName in~ ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe") or InitiatingProcessParentFileName startswith "php-fpm")',
    CMS_KEY, CMS_LINE, JWORK_LINE]
RULE_TEXT = RULE_TEXT + S.CFG_TEXT + [S.CMS_DIRS, '| extend AIA_ID = "AIA-04", AIA_Rule = "AIA-04a", Step = "WRITE"',
                         '| extend AIA_Title = strcat(AIA_Rule, '] + S.pilot_text("endpoint")
ALERT_FILTER = S.pilot_ok
RJWORK = kql_regex(JWORK_LINE.split('@"', 1)[1][:-2])
RE, RW = kql_regex(EXT), kql_regex(WEBROOT)


def hit(r, ctx=None):
    """The full AIA-04a predicate on one DeviceFileEvents row (allowlist excluded); reused by AIA-SEQ (WRITE)."""
    fp = r.get("FolderPath") or ""
    if r.get("ActionType") not in ("FileCreated", "FileModified", "FileRenamed") or not RE.search(r.get("FileName") or ""):
        return False
    if "\\temporary asp.net files\\" in fp.lower() or RJWORK.search(fp):   # review 6: + Tomcat work\Catalina
        return False
    par = (r.get("InitiatingProcessParentFileName") or "").lower()
    # v0.1.2-test: InRoot = a built-in web root or under an AIA_Config WebRoot (path prefix, CfgRoot)
    in_root = bool(RW.search(fp)) or S.under_dirs(fp, S.web_roots(ctx))
    # review 2: the writer branch needs the worker as the downloader/decoder's parent
    if not (worker_context(r) or ((r.get("InitiatingProcessFileName") or "").lower() in WRITERS and in_root
                                  and (par in WEB_WORKERS or par.startswith("php-fpm")))):
        return False
    if not in_root:      # web roots only (review 1)
        return False
    if S.under_dirs(fp, S.cms_dirs(ctx)):     # bounded folder prefix (2026-12-13), AIA_Config CmsExclude (v0.1.2-test)
        return False
    return True


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceFileEvents", []):
        if not hit(r, ctx):
            continue
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-04a", ts(r.get("TimeGenerated")), hk, ctx, "%s wrote %s" % (
            r.get("InitiatingProcessFileName"), r.get("FolderPath") or ""), step="WRITE"))
    return out
