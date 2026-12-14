"""Worked example 2: Defender XDR custom detection AIA-04a (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-04a"):
web worker writes a script page, over DeviceFileEvents. (Written first against the identical Sentinel
AIA-04a_WebWorkerWritesScriptPage.yaml; the 04b half moved to defender_AIA-04b.py on 2026-12-12 so each Defender rule
has its own emulation; the Sentinel copies are sentinel_AIA-04a.py / sentinel_AIA-04b.py.)
The CMS-folder exclusion placeholders (__AIA_EXCLUDE_CMS_FOLDER_n__) are unset, as in an undeployed rule, unless the scenario
sets them (2026-12-13: ctx.placeholders; the exclusion is a BOUNDED folder prefix, _framework.cms_folder_excluded).
review 1: the production rule now carries the host allowlist (__aia_allow_host_n__, filled from AIA_Allowlist Host
entries) that this emulation always applied (ctx.allowlisted), and the web-root restriction.
Approximations: `has` / `has_any` -> case-insensitive substring; `in~` -> lower-case compare.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import worker_context, host_key, kql_regex, WEB_WORKERS, cms_folder_excluded  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-04"
CONFIDENCE = "Medium"     # 2026-12-13: WRITE step signal (High only through AIA-SEQ)
VIA = ["edr"]
TABLES = ["DeviceFileEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-04a)"
RULES = ['AIA-04a']

WRITERS = {"certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "expand.exe", "extrac32.exe", "esentutl.exe"}
CMS_EXCLUDES = ("__AIA_EXCLUDE_CMS_FOLDER_1__", "__AIA_EXCLUDE_CMS_FOLDER_2__")
WEBROOT_ONLY = '| where FolderPath matches regex @"(?i)(\\\\inetpub\\\\|\\\\wwwroot\\\\|\\\\htdocs\\\\|\\\\webapps\\\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)"'
ALLOW = '| where tolower(tostring(split(DeviceName, ".")[0])) !in ("__aia_allow_host_1__", "__aia_allow_host_2__")'
WRITER_PARENT = 'and (InitiatingProcessParentFileName in~ ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe") or InitiatingProcessParentFileName startswith "php-fpm")'
# review 6: EVERY implemented predicate is a drift-checked literal of the AIA-04a body (the extension filter, the
# Temporary ASP.NET / work\Catalina exclusions, the writer list and the CMS placeholders, not only three literals)
EXT_LINE = '| where FileName matches regex @"(?i)\\.(aspx|ashx|asmx|asp|asa|cer|cshtml|vbhtml|svc|php[0-9]?|phtml|phar|jsp|jspx|jspf)$"'
TEMP_LINE = '| where not(FolderPath has @"\\Temporary ASP.NET Files\\")'
JWORK_LINE = '| where not(FolderPath matches regex @"(?i)[\\\\/]work[\\\\/]Catalina[\\\\/]")'
WRITERS_LINE = 'or (InitiatingProcessFileName in~ ("certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "expand.exe", "extrac32.exe", "esentutl.exe")'
WRITER_ROOT = 'and FolderPath matches regex @"(?i)(\\\\inetpub\\\\|\\\\wwwroot\\\\|\\\\htdocs\\\\|\\\\webapps\\\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)")'
# 2026-12-13: the CMS-folder exclusion is a BOUNDED folder prefix (normalised separators + trailing separator), was has_any
CMS_KEY = '| extend CmsKey = strcat(replace_string(FolderPath, "/", @"\\"), @"\\")'
CMS_LINE = '| where not(CmsKey startswith strcat(trim_end(@"[\\\\/]+", replace_string(@"__AIA_EXCLUDE_CMS_FOLDER_1__", "/", @"\\")), @"\\") or CmsKey startswith strcat(trim_end(@"[\\\\/]+", replace_string(@"__AIA_EXCLUDE_CMS_FOLDER_2__", "/", @"\\")), @"\\"))'
ACTIONS = '| where ActionType in ("FileCreated", "FileModified", "FileRenamed")'
RULE_TEXT = [WEBROOT_ONLY, ALLOW, WRITER_PARENT, EXT_LINE, TEMP_LINE, JWORK_LINE, WRITERS_LINE, WRITER_ROOT, CMS_KEY, CMS_LINE, ACTIONS]
RWO = kql_regex(WEBROOT_ONLY.split('@"', 1)[1][:-1])
SCRIPT_EXT = kql_regex(EXT_LINE.split('@"', 1)[1][:-1])
WEB_ROOT = kql_regex(WRITER_ROOT.split('@"', 1)[1][:-2])
RJWORK = kql_regex(JWORK_LINE.split('@"', 1)[1][:-2])


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceFileEvents", []):
        if r.get("ActionType") not in ("FileCreated", "FileModified", "FileRenamed"):
            continue
        if not SCRIPT_EXT.search(r.get("FileName") or ""):
            continue
        fp = r.get("FolderPath") or ""
        if "\\temporary asp.net files\\" in fp.lower() or RJWORK.search(fp):   # review 6: + Tomcat work\Catalina
            continue
        # review 2: the downloader/decoder writer branch needs the worker as that tool's parent (an admin's
        # cmd -> certutil -decode deployment into the web root is not this rule)
        par = (r.get("InitiatingProcessParentFileName") or "").lower()
        by_writer = (r.get("InitiatingProcessFileName") or "").lower() in WRITERS and WEB_ROOT.search(fp) and \
            (par in WEB_WORKERS or par.startswith("php-fpm"))
        if not (worker_context(r) or by_writer):
            continue
        if not RWO.search(fp):      # review 1: web roots only
            continue
        if cms_folder_excluded(fp, CMS_EXCLUDES, ctx):     # 2026-12-13: bounded folder prefix (was has_any)
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):     # production: __aia_allow_host_n__ = the AIA_Allowlist Host entries (review 1 parity)
            continue
        out.append({"Timestamp": r["Timestamp"], "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-04a", "via": "edr", "step": "WRITE",
                    "summary": "%s wrote %s" % (r.get("InitiatingProcessFileName"), fp)})
    return out
