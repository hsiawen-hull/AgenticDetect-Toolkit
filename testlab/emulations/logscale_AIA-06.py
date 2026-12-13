"""LogScale query "AIA-06 Medium: defence impairment within 30 min of a step on the same host" (crowdstrike/aia_logscale.md,
## AIA-06), 2026-12-13 (SPEC "High = sequence": AIA-06 = the IMPAIR step signal, Medium, never contains).

case{} in order (first match wins; tamper branches first): tamper = TAMPER command line, EDR-killer image, ProgramData /
Users\\Public exe started by services|cmd|powershell AND <UNSIGNED>, DriverLoad from temp/ProgramData, ServiceStarted /
ModifyServiceBinary image in ProgramData / Temp / Users\\Public AND <UNSIGNED>; anchor = ANY step signal of the host:
an AIA-01..04 IOA detection of any confidence (the Falcon IOA emulations), a STEPCASE step on a web-worker-lineage
ProcessRollup2, the full AIA-04a page-write predicate; web anchor = the LogScale AIA-03w / AIA-05 detections.
slidingTimeWindow(span=30m): each tamper event is joined to the latest anchor in the 30 min before it. Both anchor kinds
give Medium (endpoint anchor: via edr; web anchor: via web). <UNSIGNED>: the lab has no signature field, so those
branches never fire here (as the doc says for a tenant without one).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402
from _framework import run_platform, ts  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-06"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-06)"
TAMPER = r'Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion|sc(\.exe)?\s+(stop|delete|config)\s+\S*(WinDefend|Sense|MsMpSvc|WdFilter|CSFalcon|SentinelAgent|ekrn|SAVService)|type=\s*kernel|fltmc(\.exe)?\s+unload|wevtutil(\.exe)?\s+cl'
KILLER = r'\\(EDRKillShifter|edrsandblast|RealBlindingEDR|AuKill|Terminator|spyboy|Backstab|KillAV|Blackout|gmer)[^\\]*\.exe$'
PDEXE = r'\\(ProgramData|Users\\Public)\\[^\\]+\\[^\\]+\.exe$'
PDPARENT = r'^(services|cmd|powershell)\.exe$'
DRV = r'\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public)\\'
SVC = r'\\(ProgramData|Temp|Users\\Public)\\'
WEBPAGE = r'\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$'
RULE_TEXT = [TAMPER, KILLER, PDEXE, PDPARENT, DRV, SVC, WEBPAGE, "<UNSIGNED> | kind := \"tamper\"",
             "DetectName=/^AIA-0(3w|5)/i | kind := \"anchor_web\"", "DetectName=/^AIA-0[1-4][a-z0-9]* (High|Medium)/i | kind := \"anchor\"",
             "#event_simpleName=ProcessRollup2 lineage=1 step=* | kind := \"anchor\"",
             "slidingTimeWindow([max(edrts, as=last_edr_anchor), max(webts, as=last_web_anchor)",
             "d_edr >= 0 d_edr <= 1800 | aia_confidence := \"Medium\" | evidence := \"endpoint\"", "d_web >= 0 d_web <= 1800 | aia_confidence := \"Medium\"",
             "TargetFileName!=/\\\\(App_Data|aspnet_client)\\\\/i TargetFileName!=/[\\\\\\/]work[\\\\\\/]Catalina[\\\\\\/]/i | kind := \"anchor\" | edrts := @timestamp | anchor_detect := \"AIA-04a\"",
             # review 6: every implemented anchor predicate bound to the anchor text
             "ContextImageFileName=/\\\\(w3wp|tomcat\\d*w?|php-cgi|httpd)\\.exe$/i", "TargetFileName!=/Temporary ASP\\.NET Files/i",
             ]
RULES = ["AIA-06"]
RT, RK, RPD, RPP, RD, RS, RWP = (L.ls_regex(x, re.I) for x in (TAMPER, KILLER, PDEXE, PDPARENT, DRV, SVC, WEBPAGE))
APPWRITE = r'\\(App_Data|aspnet_client)\\'
RAPPW = L.ls_regex(APPWRITE, re.I)
RCTX = L.ls_regex(r"\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$", re.I)   # review 4: native workers (java anchors via its AIA-04a detection)
RJWORK = L.ls_regex(r"[\\\/]work[\\\/]Catalina[\\\/]", re.I)   # review 6: AIA-04a's Tomcat compile-output exclusion


def unsigned(e):
    """<UNSIGNED>: the tenant's signature test. The lab's Falcon events carry no signature state -> never true."""
    return str(e.get("SignInfoFlags", "")).lower() == "unsigned"


def kind(e, tables):
    n = e.get("event_simpleName")
    img = e.get("ImageFileName") or ""
    if n == "ProcessRollup2" and RT.search(e.get("CommandLine") or ""):
        return "tamper"
    if n == "ProcessRollup2" and RK.search(img):
        return "tamper"
    if n == "ProcessRollup2" and RPD.search(img) and RPP.search(e.get("ParentBaseFileName") or "") and unsigned(e):
        return "tamper"
    if n == "DriverLoad" and RD.search(img):
        return "tamper"
    if n in ("ServiceStarted", "ModifyServiceBinary") and RS.search(img) and unsigned(e):
        return "tamper"
    if n == "ProcessRollup2" and L.worker_lineage(tables, e) and L.process_step(e):
        return "anchor"      # 2026-12-13: any STEPCASE step under the web worker anchors (SPEC: any step signal)
    if n in ("NewScriptWritten", "WebScriptFileWritten") and RCTX.search(e.get("ContextImageFileName") or "") and \
            RWP.search(e.get("TargetFileName") or "") and \
            not re.search(r"Temporary ASP\.NET Files", e.get("TargetFileName") or "", re.I) and \
            not RAPPW.search(e.get("TargetFileName") or "") and not RJWORK.search(e.get("TargetFileName") or ""):
        return "anchor"      # review 3: the FULL AIA-04a predicate incl. the approved write-folder exclusions; round 6: + work\Catalina
    return None


def detect(tables, ctx):
    evs = []
    for e in L.falcon(tables):
        if e.get("event_platform") != "Win" or e.get("event_simpleName") not in (
                "ProcessRollup2", "NewScriptWritten", "WebScriptFileWritten", "DriverLoad", "ServiceStarted",
                "ModifyServiceBinary"):
            continue
        k = kind(e, tables)
        if k:
            evs.append((e["@t"], e.get("aid") or e.get("ComputerName"), e.get("ComputerName"), k, "%s shape" % k))
    aid_of = {e.get("ComputerName"): e.get("aid") for e in L.falcon(tables) if e.get("ComputerName")}
    # DetectName=/^AIA-0[1-4]... High/: the custom IOA detections (Falcon IOA emulations) on the same host
    for a in run_platform("falcon", tables, ctx, only={"AIA-01", "AIA-03", "AIA-04"}):   # any confidence (2026-12-13)
        comp = a.get("host_raw")
        evs.append((ts(a["Timestamp"]), aid_of.get(comp) or comp, comp, "anchor", a.get("title")))
    # DetectName=/^AIA-0(3w|5)/: web-only correlation detections (the LogScale web emulations) on the same host
    for a in run_platform("logscale", tables, ctx, only={"AIA-03w", "AIA-05"}):
        comp = a.get("host_raw") or ""
        # IIS host.name is the log folder (lower case); Falcon ComputerName is upper case: same host key
        cand = [c for c in aid_of if L.host_key(c) == L.host_key(comp)]
        comp = cand[0] if cand else comp
        evs.append((ts(a["Timestamp"]), aid_of.get(comp) or comp, comp, "anchor_web", a.get("title")))
    out, done = [], {}
    for t, aid, comp, k, _ in sorted(evs, key=lambda x: x[0]):
        if k != "tamper" or done.get(aid) == "edr":
            continue
        edr = [(u, n) for u, a2, _, k2, n in evs if a2 == aid and k2 == "anchor" and 0 <= t - u <= 1800]
        web = [(u, n) for u, a2, _, k2, n in evs if a2 == aid and k2 == "anchor_web" and 0 <= t - u <= 1800]
        if edr:
            u, n = max(edr)
            done[aid] = "edr"
            out.append(L.alert("AIA-06 Medium", t, comp, ctx, "tamper %.0f s after endpoint anchor %s" % (t - u, n),
                               confidence="Medium", anchor_kind="endpoint", anchor_detect=n, step="IMPAIR"))
        elif web and aid not in done:
            u, n = max(web)
            done[aid] = "web"
            out.append(L.alert("AIA-06 Medium", t, comp, ctx, "tamper %.0f s after WEB anchor %s" % (t - u, n),
                               confidence="Medium", via="web", evidence="web", anchor_kind="web", anchor_detect=n,
                               step="IMPAIR"))
    return out
