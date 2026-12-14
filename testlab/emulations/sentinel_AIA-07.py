"""Sentinel scheduled rule AIA-07 (microsoft/sentinel/rules/AIA-07_ExploitShapesAtAgentTempo.yaml, every 10 min over 40 min):
exploit-shaped requests at agent tempo, or .NET build enumeration.

Mirrors: IIS shapes (directive regex on csUriStem; NemesIIS has_any / traversal regex / build-enum path on Row; Build
= extract _4.0.<build>_ from Row) and the CEF branch (CommonSecurityLog URL shapes / Activity has NemesIIS); union;
BuildEnum5m = dcount(Build) per (SrcIP, TargetHost, 5-min tumbling bin), max over bins; per (SrcIP, TargetHost):
N, gaps -> FastShare = share of gaps <= 3 s; fire when (N >= 5 and FastShare >= 0.5) or MaxBuilds5m >= 3;
AllowNets / AllowHosts. Build window: SLIDING 5 min (self-join on the source's build requests, review 2).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, gaps, ts  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-07"
CONFIDENCE = "Medium"
VIA = ["web", "fw"]
TABLES = ["W3CIISLog", "CommonSecurityLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-07_ExploitShapesAtAgentTempo.yaml"
DIRECTIVE = r'["\x{201C}\x{201D}\x{FF02}]\s*,\s*(\d+|&[HhOo][0-9A-Fa-f]+)\s*\)'
DIRECTIVE_ENC = r'(%E2%80%9[CDcd]|%EF%BC%82)[^ ]*,\s*\d+\s*\)'
HAS_ANY = ("WinSxS", "aspnet_webadmin", "Shared+Sub", "Shared Sub", "#If+P", "#Const+P", "End+Sub", "HttpContext.Current",
           "X-Marker", "WScript.Shell")
TRAV = r'(?i)(\.\.(/|\\|%2f|%5c)|%2e%2e|%252e|%c0%ae|\.\.;/|/\.\.\./|/\.\.\+/|/\.\. /)'
BUILDENUM = r'(?i)/aspnet_client/system_web/\d+_\d+_\d+'
BUILD = r'_4\.0\.(\d{4,5}\.\d{1,4})_'
CEF1 = r'(?i)(%e2%80%9[cd]|%ef%bc%82|%u201[cd]|%uff02).*(%e2%80%a[89]|%c2%85|%u202[89]|%u0085)'
CEF2 = r'(?i)(/|%2f|\\|%5c)windows(/|%2f|\\|%5c)winsxs|aspnet_webadmin'
RULES = ["AIA-07"]
RULE_TEXT = S.BLOCK_RULE_TEXT + ["| where T2 between ((TimeGenerated - 5m) .. TimeGenerated)", DIRECTIVE, DIRECTIVE_ENC, TRAV, BUILDENUM, BUILD, CEF1, CEF2, "| where N >= 5 or MaxBuilds5m >= 3",
             '| extend FiredBy = case(N >= 5 and FastShare >= 0.5, "count+tempo", MaxBuilds5m >= 3, "build enumeration", "")']
# review 6: Row = the request fields only (stem + query), never pack_all() (user agent / referer / cookie)
ROW_TEXT = '| extend Row = strcat(csUriStem, "?", csUriQuery)'
HAS_ANY_TEXT = 'Row has_any (' + ", ".join('"%s"' % x for x in HAS_ANY) + ")"
RULE_TEXT = RULE_TEXT + [ROW_TEXT, HAS_ANY_TEXT]
RD, RDE, RT, RBE, RB, RC1, RC2 = (kql_regex(x) for x in (DIRECTIVE, DIRECTIVE_ENC, TRAV, BUILDENUM, BUILD, CEF1, CEF2))


def shaped_rows(tables):
    out = []
    for r in S.iis(tables):
        row = r["_row"]
        d = bool(RD.search(r.get("csUriStem") or "")) or bool(RDE.search(row))
        nm = any(x.lower() in row.lower() for x in HAS_ANY)
        tr, be = bool(RT.search(row)), bool(RBE.search(r.get("csUriStem") or ""))
        m = RB.search(row)
        if d or nm or tr or be or m:
            out.append({"t": r["_t"], "src": r.get("cIP"), "host": r.get("Computer") or "", "tip": r.get("sIP"),
                        "build": m.group(1) if m else "", "url": "%s?%s" % (r.get("csUriStem"), r.get("csUriQuery"))})
    for r in tables.get("CommonSecurityLog", []):
        url = S.cef_url(r)
        if not url:
            continue
        if not (RC1.search(url) or RC2.search(url) or RT.search(url) or RBE.search(url) or
                any(x.lower() in (r.get("Activity") or "").lower() for x in ("NemesIIS", "CVE-2026-142748"))):
            continue
        m = RB.search(url)
        out.append({"t": ts(r.get("TimeGenerated")), "src": r.get("SourceIP"), "host": r.get("DestinationHostName") or "",
                    "tip": r.get("DestinationIP"), "build": m.group(1) if m else "", "url": url})
    return out


def detect(tables, ctx):
    groups = {}
    for x in shaped_rows(tables):
        groups.setdefault((x["src"], x["host"]), []).append(x)
    out = []
    for (src, host), xs in groups.items():
        # review 2: sliding 5 min - per build request, distinct builds among the source's build requests in the 5 min before it
        bev = sorted((x["t"], x["build"]) for x in xs if x["build"])
        maxb = max((len({b for t2, b in bev if t - 300 <= t2 <= t}) for t, _ in bev), default=0)
        n = len(xs)
        if not (n >= 5 or maxb >= 3):
            continue
        gp = gaps([x["t"] for x in xs])
        fast = (sum(1 for g in gp if g <= 3.0) / len(gp)) if gp else 0.0
        fired = "count+tempo" if (n >= 5 and fast >= 0.5) else "build enumeration" if maxb >= 3 else ""
        if not fired:
            continue
        hk = host_key(host)
        if S.suppressed(ctx, src, hk):
            continue
        out.append(S.alert("AIA-07", max(x["t"] for x in xs), hk, ctx, "%s: %s n=%d fast=%.2f builds5m=%d" % (
            fired, src, n, fast, maxb), src_ip=src, target_ip=sorted({x["tip"] for x in xs if x.get("tip")}), first_ts=S.iso(min(x["t"] for x in xs))))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
