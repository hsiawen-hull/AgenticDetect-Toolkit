"""Sentinel scheduled rule AIA-08 (microsoft/sentinel/rules/AIA-08_ReachedCodeWithoutExecution.yaml, every 30 min over 2 h):
exploit reached the vulnerable code without execution - union of three branches, one alert per device.

Mirrors: CompileNoShell (revised 2026-12-12, as Defender AIA-08a: App_Web_*.vb|cs FileCreated under \\Temporary ASP.NET
Files\\ by w3wp, no w3wp child at all - compilers included, conhost/WerFault excepted - within +-30 s; per file); AvOnWorker (AntivirusDetection
with ThreatName has SuspVbBreakOut, or by w3wp, or in Temporary ASP.NET Files); ReqThenCompile (an exploit-shaped
W3CIISLog request on the same HostKey, then an App_Web_*.dll within -2 s .. +10 s). AllowHosts / ClassByHost.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, ts  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-08"
CONFIDENCE = "Medium"
VIA = ["edr", "web"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents", "DeviceEvents", "W3CIISLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-08_ReachedCodeWithoutExecution.yaml"
RULES = ['AIA-08']
APPWEB = r'(?i)^App_Web_.+\.(vb|cs)$'
APPDLL = r'(?i)^App_Web_.+\.dll$'
DIRECTIVE = r'["\x{201C}\x{201D}\x{FF02}]\s*,\s*(\d+|&[HhOo][0-9A-Fa-f]+)\s*\)'
DIRECTIVE_ENC = r'(%E2%80%9[CDcd]|%EF%BC%82)[^ ]*,\s*\d+\s*\)'
HAS_ANY = ("WinSxS", "aspnet_webadmin", "Shared+Sub", "Shared Sub", "#If+P", "#Const+P", "End+Sub", "HttpContext.Current",
           "X-Marker", "WScript.Shell")
RULE_TEXT = [APPWEB, APPDLL, DIRECTIVE_ENC, "| extend Followed = isnotnull(ChildTime) and ChildTime between ((TimeGenerated - 30s) .. (TimeGenerated + 30s))",
             "| where TimeGenerated between ((ReqTime - 2s) .. (ReqTime + 10s))",
             '| where ThreatName has "SuspVbBreakOut" or InitiatingProcessFileName =~ "w3wp.exe" or FolderPath has @"\\Temporary ASP.NET Files\\"']
# review 6: Row = the request fields only (stem + query), never pack_all() (user agent / referer / cookie)
ROW_TEXT = '| extend Row = strcat(csUriStem, "?", csUriQuery)'
HAS_ANY_TEXT = 'Row has_any (' + ", ".join('"%s"' % x for x in HAS_ANY) + ")"
RULE_TEXT = RULE_TEXT + [ROW_TEXT, HAS_ANY_TEXT]
RULE_TEXT = RULE_TEXT + ["csUriStem matches regex @'" + DIRECTIVE + "'", '| where FileName !in~ ("conhost.exe", "WerFault.exe")']
RA, RDLL, RD, RDE = (kql_regex(x) for x in (APPWEB, APPDLL, DIRECTIVE, DIRECTIVE_ENC))


def detect(tables, ctx):
    hits = {}   # hk -> [(t, branch, detail)]
    shells = {}
    for r in tables.get("DeviceProcessEvents", []):
        if (r.get("InitiatingProcessFileName") or "").lower() != "w3wp.exe":
            continue
        if (r.get("FileName") or "").lower() in ("conhost.exe", "werfault.exe"):
            continue
        shells.setdefault(r.get("DeviceId"), []).append(ts(r.get("TimeGenerated")))
    per_file = {}
    for r in tables.get("DeviceFileEvents", []):
        fp = r.get("FolderPath") or ""
        if r.get("ActionType") != "FileCreated" or "\\temporary asp.net files\\" not in fp.lower() or not RA.search(r.get("FileName") or ""):
            continue
        if (r.get("InitiatingProcessFileName") or "").lower() != "w3wp.exe":
            continue
        t = ts(r.get("TimeGenerated"))
        k = (host_key(r.get("DeviceName")), r.get("DeviceId"), fp, r.get("FileName"))
        g = per_file.setdefault(k, [0, t])
        g[0] += any(t - 30 <= s <= t + 30 for s in shells.get(r.get("DeviceId"), []))
        g[1] = min(g[1], t)
    for (hk, dev, fp, fn), (after, t) in per_file.items():
        if after == 0:
            hits.setdefault(hk, []).append((t, "compile-without-shell", fn))
    for r in tables.get("DeviceEvents", []):
        if r.get("ActionType") != "AntivirusDetection":
            continue
        th = str(_kql.additional(r).get("ThreatName") or "")
        if "suspvbbreakout" in th.lower() or (r.get("InitiatingProcessFileName") or "").lower() == "w3wp.exe" or \
                "\\temporary asp.net files\\" in (r.get("FolderPath") or "").lower():
            hits.setdefault(host_key(r.get("DeviceName")), []).append((ts(r.get("TimeGenerated")), "av-detection-in-worker", th))
    reqs = {}
    for r in S.iis(tables):
        row = r["_row"]
        if any(x.lower() in row.lower() for x in HAS_ANY) or RD.search(r.get("csUriStem") or "") or RDE.search(row):
            reqs.setdefault(host_key(r.get("Computer")), []).append(r["_t"])
    for r in tables.get("DeviceFileEvents", []):
        if "\\temporary asp.net files\\" not in (r.get("FolderPath") or "").lower() or not RDLL.search(r.get("FileName") or ""):
            continue
        hk, t = host_key(r.get("DeviceName")), ts(r.get("TimeGenerated"))
        if any(q - 2 <= t <= q + 10 for q in reqs.get(hk, [])):
            hits.setdefault(hk, []).append((t, "exploit-request-then-compile", r.get("FileName")))
    out = []
    for hk, items in hits.items():
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-08", min(t for t, _, _ in items), hk, ctx, "reached the code: %s" % ", ".join(
            sorted({"%s:%s" % (b, d) for _, b, d in items}))[:160]))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("endpoint")
ALERT_FILTER = S.pilot_ok
