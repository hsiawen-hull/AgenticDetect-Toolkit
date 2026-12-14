"""Sentinel scheduled rule AIA-09 (microsoft/sentinel/rules/AIA-09_SystematicProbingThenHit.yaml, every 10 min over 40 min):
systematic probing, then a 200 on an exploit-like path.

Mirrors: 2026-12-13 (design decision A) a SLIDING 5-min window per (cIP, Computer = the logging server): each request
ends a window of that source's requests to that server in the 5 min before it (self-join, no bin()); the sweep is complete
(Done) at the FIRST end whose window holds dcount(csUriStem) >= 50, 4xx share >= 0.8 and cadence (gaps <= 20 s only;
GapStdevS <= max_of(MedianGapS, 1.0)); arg_min(Done) per (SrcIP, TargetHost). Hits:
status 200 and (Strong or (Shaped and not IsRoot)) with the verbatim regexes; join on (SrcIP, TargetHost), HitTime
between (WStart .. WEnd + 30m). AllowNets / AllowHosts. review 4: Probing statistics only over the requests
up to Done (judged at completion); classes over every target IP of the group.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, gaps, percentile, stdev  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-09"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["W3CIISLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-09_SystematicProbingThenHit.yaml"
STRONG1 = r'(?i)/(attach|upload|files?|media|temp|tmp|uploads)[^/]*/[^/]+\.(aspx|ashx|asmx|asp|php[0-9]?|jsp|jspx)$|\.(bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|hiv|pfx|key|env)$|/\.git/|/\.env\b'
STRONG2 = r'(?i)WScript\.Shell|Process\.Start|\.Exec\(|cmd(\.exe)?(\s|\+|%20)*/c|powershell|MachineKey|ConnectionStrings'
SHAPED = r'(?i)(\.\.(/|\\|%2f|%5c)|%2e%2e|/web\.config|/(manager/html|jmx-console|actuator|phpmyadmin|telerik\.web\.ui\.webresource\.axd|_vti_bin|cgi-bin)\b|winsxs|aspnet_webadmin)'
ROOT = r'(?i)^/(default|index|home)\.(aspx|asp|html?|php)$'
RULE_TEXT = [STRONG1, STRONG2, SHAPED, ROOT, "| where Paths >= 50 and todouble(N4xx) / N >= 0.8",
             "| where GapStdevS <= max_of(MedianGapS, 1.0)", "| where HitTime > Done and HitTime <= WEnd + 30m",
             "| join kind=inner (Web | project SrcIP, TargetHost, T2 = TimeGenerated, Stem2 = csUriStem, Status2 = scStatus, TIP2 = TargetIP) on SrcIP, TargetHost",
             "| where T2 between ((TimeGenerated - 5m) .. TimeGenerated)",
             # 2026-12-13: the left-hand side = the DISTINCT window ends (one per source, server and second): the emulation's
             # per-request windows count each request once, which is what this line makes the KQL do
             "| distinct SrcIP, TargetHost, TimeGenerated",
             "by SrcIP, TargetHost, Done = TimeGenerated", "| summarize arg_min(Done, *) by SrcIP, TargetHost",
             "project TimeGenerated, SrcIP = cIP, TargetHost = Computer, TargetIP = sIP"] + S.BLOCK_RULE_TEXT
WINDOW = 300
EMU_ONLY = {"WINDOW": "5m in the rule's T2 between ((TimeGenerated - 5m) .. TimeGenerated) (RULE_TEXT)"}
RULES = ["AIA-09"]
RS1, RS2, RSH, RR = (kql_regex(x) for x in (STRONG1, STRONG2, SHAPED, ROOT))


def detect(tables, ctx):
    rows = S.iis(tables)
    by = {}
    for r in rows:      # per (source, LOGGING server) timeline - never merges hosts, never csHost
        by.setdefault((r.get("cIP"), r.get("Computer")), []).append(r)
    probing = {}
    for (src, host), rs_all in by.items():
        rs_all = sorted(rs_all, key=lambda x: x["_t"])
        for end in rs_all:      # each request ends a sliding 5-min window; Done = the FIRST qualifying end
            rs = [r for r in rs_all if end["_t"] - WINDOW <= r["_t"] <= end["_t"]]
            paths = {r.get("csUriStem") for r in rs}
            n4 = sum(1 for r in rs if r["_status"] is not None and 400 <= r["_status"] <= 499)
            if len(paths) < 50 or n4 / len(rs) < 0.8:
                continue
            gp = [g for g in gaps(sorted(r["_t"] for r in rs)) if g <= 20.0]
            med = percentile(gp, 50) if gp else None
            sd = stdev(gp) if gp else None
            if med is None or not (sd <= max(med, 1.0)):
                continue
            probing[(src, host)] = {"ws": min(r["_t"] for r in rs), "we": end["_t"], "paths": len(paths), "n": len(rs),
                                    "n4": n4, "tips": {r.get("sIP") for r in rs if r.get("sIP")}, "done": end["_t"]}
            break
    out = []
    for (src, host), p in probing.items():
        hits = []
        for r in rows:
            if r.get("cIP") != src or r.get("Computer") != host or r["_status"] != 200:
                continue
            stem, req = r.get("csUriStem") or "", "%s?%s" % (r.get("csUriStem") or "", r.get("csUriQuery") or "")
            strong = RS1.search(stem) or RS2.search(req)
            is_root = stem in ("/", "-") or RR.search(stem)
            if (strong or (RSH.search(req) and not is_root)) and p["done"] < r["_t"] <= p["we"] + 1800:   # review 3: after sweep completion
                hits.append(r)
        if not hits:
            continue
        hk = host_key(host)
        if S.suppressed(ctx, src, hk):
            continue
        out.append(S.alert("AIA-09", min(r["_t"] for r in hits), hk, ctx, "%s probed %d paths (%d%% 4xx) then 200 on %s" % (
            src, p["paths"], round(100.0 * p["n4"] / p["n"]), hits[0].get("csUriStem")), src_ip=src, target_ip=sorted(p["tips"]),
            first_ts=S.iso(p["ws"])))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
