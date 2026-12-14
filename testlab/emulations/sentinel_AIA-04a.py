"""Sentinel NRT rule AIA-04 (microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml): web worker (or a download /
decode tool into a web root) wrote a script page, over DeviceFileEvents. Same where-clauses as Defender AIA-04a
(verbatim regexes), CMS placeholders unset, plus AllowHosts / ClassByHost. review 1: web roots only
(inetpub/wwwroot/htdocs/webapps/var/www + __AIA_WEBROOT_n__ placeholders, unset here).
2026-12-13: the writer branch carries the __AIA_WEBROOT_n__ placeholders too (it is a subset of the parent-is-worker branch,
so detection is unchanged); the CMS-folder exclusion is a BOUNDED path prefix (_framework.cms_folder_excluded, was has_any
= a term match), filled from the scenario's placeholders (ctx.placeholders).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex, ts, WEB_WORKERS, cms_folder_excluded  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-04"
CONFIDENCE = "Medium"     # 2026-12-13: WRITE step signal (SPEC "High = sequence")
VIA = ["edr"]
TABLES = ["DeviceFileEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml"
RULES = ['AIA-04a']
EXT = r'(?i)\.(aspx|ashx|asmx|asp|asa|cer|cshtml|vbhtml|svc|php[0-9]?|phtml|phar|jsp|jspx|jspf)$'
WEBROOT = r'(?i)(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)'
CMS_EXCLUDES = ("__AIA_EXCLUDE_CMS_FOLDER_1__", "__AIA_EXCLUDE_CMS_FOLDER_2__")
CMS_KEY = '| extend CmsKey = strcat(replace_string(FolderPath, "/", @"\\"), @"\\")'
CMS_LINE = '| where not(CmsKey startswith strcat(trim_end(@"[\\\\/]+", replace_string(@"__AIA_EXCLUDE_CMS_FOLDER_1__", "/", @"\\")), @"\\") or CmsKey startswith strcat(trim_end(@"[\\\\/]+", replace_string(@"__AIA_EXCLUDE_CMS_FOLDER_2__", "/", @"\\")), @"\\"))'
WRITERS = ("certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "expand.exe", "extrac32.exe", "esentutl.exe")
WEBROOT_ONLY = '| where FolderPath matches regex @"(?i)(\\\\inetpub\\\\|\\\\wwwroot\\\\|\\\\htdocs\\\\|\\\\webapps\\\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)"'   # review 1
RULE_TEXT = [EXT, "and FolderPath matches regex @\"" + WEBROOT + "\")", '(InitiatingProcessFileName in~ (' + ", ".join('"%s"' % w for w in WRITERS) + ")",
             '| where not(FolderPath has @"\\Temporary ASP.NET Files\\")', WEBROOT_ONLY]
# review 6: bind every implemented predicate (writer-branch worker parents, CMS placeholders, Tomcat compile output)
JWORK_LINE = '| where not(FolderPath matches regex @"(?i)[\\\\/]work[\\\\/]Catalina[\\\\/]")'
RULE_TEXT = RULE_TEXT + ['| extend AIA_ID = "AIA-04", Step = "WRITE", Confidence = "Medium"',
    'and (InitiatingProcessParentFileName in~ ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe") or InitiatingProcessParentFileName startswith "php-fpm")',
    CMS_KEY, CMS_LINE, JWORK_LINE]
RJWORK = kql_regex(JWORK_LINE.split('@"', 1)[1][:-2])
RE, RW = kql_regex(EXT), kql_regex(WEBROOT)
RWO = kql_regex(WEBROOT_ONLY.split('@"', 1)[1][:-1])


def hit(r, ctx=None):
    """The full AIA-04a predicate on one DeviceFileEvents row (allowlist excluded); reused by AIA-SEQ (WRITE)."""
    fp = r.get("FolderPath") or ""
    if r.get("ActionType") not in ("FileCreated", "FileModified", "FileRenamed") or not RE.search(r.get("FileName") or ""):
        return False
    if "\\temporary asp.net files\\" in fp.lower() or RJWORK.search(fp):   # review 6: + Tomcat work\Catalina
        return False
    par = (r.get("InitiatingProcessParentFileName") or "").lower()
    # review 2: the writer branch needs the worker as the downloader/decoder's parent
    if not (worker_context(r) or ((r.get("InitiatingProcessFileName") or "").lower() in WRITERS and RW.search(fp)
                                  and (par in WEB_WORKERS or par.startswith("php-fpm")))):
        return False
    if not RWO.search(fp):      # web roots only (review 1)
        return False
    if cms_folder_excluded(fp, CMS_EXCLUDES, ctx):     # 2026-12-13: bounded folder prefix (was a term match)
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
        out.append(S.alert("AIA-04", ts(r.get("TimeGenerated")), hk, ctx, "%s wrote %s" % (
            r.get("InitiatingProcessFileName"), r.get("FolderPath") or ""), step="WRITE"))
    return out
