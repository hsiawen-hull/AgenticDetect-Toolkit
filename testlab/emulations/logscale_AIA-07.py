"""LogScale queries "AIA-07 Medium: exploit-shaped requests at agent tempo" (crowdstrike/aia_logscale.md, ## AIA-07):
07  shapes on url.path (EXPLOIT-style list) or url.query (shorter list); per-source gaps (first event per source
    dropped by test(src == prev.src)); groupBy(src): requests = gaps + 1 >= 5 and fast_gaps * 2 >= gaps (fast = gap
    <= 3 s). Window 30 min, interval 5 min: simulated runs. 2026-12-13: per source AND host (groupBy([src, srv])).
07b url.path =~ (WinSxS|aspnet_webadmin).*_4.0.<build>_ ; review 2: per source, sliding 5 min
    (slidingTimeWindow span=5m): each probe counted with the distinct builds of the 300 s before it; >= 3 fires.
    Window 15 min: simulated runs.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-07"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-07)"
RULES = ["AIA-07", "AIA-07b"]
PATH = r'WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|%c0%af|::\$DATA|aspnet_client\/system_web\/\d+_\d+_\d+'
QUERY = r'Shared.Sub|#If.P|X-Marker|WScript\.Shell|HttpContext\.Current|%E2%80%A8|\.\.(\/|\\|%2f|%5c)|%2e%2e'
BUILD = r'(WinSxS|aspnet_webadmin).*_4\.0\.(?<build>\d{4,5}\.\d{1,4})_'
RULE_TEXT = [PATH, QUERY, BUILD, "| requests >= 5 and fast_gaps * 2 >= gaps",
             "slidingTimeWindow([count(build, distinct=true, as=builds_5m)], span=5m)", "| builds_5m >= 3",
             # 2026-12-13 (design decision A): per source AND host, never merged across servers
             "| test(src == prev.src and srv == prev.srv)", "| groupBy([src, srv], function=[max(ev_hosting, as=self_hosting), count(as=gaps)",
             "| groupBy([source.ip, host.name], function=slidingTimeWindow([count(build, distinct=true, as=builds_5m)], span=5m), limit=max)"]
RP, RQ = L.ls_regex(PATH, re.I), L.ls_regex(QUERY, re.I)
RB = L.ls_regex(BUILD.replace("(?<build>", "(?P<build>"), re.I)
EMU_ONLY = {"RB": "BUILD (drift-checked in RULE_TEXT) with the Java named group (?<build>) written as Python's (?P<build>)"}


def detect(tables, ctx):
    rows = L.iis(tables)
    shaped = [r for r in rows if RP.search(r["url.path"]) or RQ.search(r["url.query"])]
    out, seen = [], set()
    for lo, hi in L.runs([r["@t"] for r in shaped], 300, 1800):
        win = [r for r in shaped if lo < r["@t"] <= hi]
        per = {}
        for r, gap in L.prev_gaps(win):
            per.setdefault(L.src_host(r), []).append((r, gap))
        for (src, srv), xs in per.items():
            gaps = len(xs)
            fast = sum(1 for _, g in xs if g <= 3)
            if gaps + 1 >= 5 and fast * 2 >= gaps and ("07", src, srv) not in seen:
                seen.add(("07", src, srv))
                out.append(L.alert("AIA-07", max(r["@t"] for r, _ in xs), xs[0][0]["host.name"], ctx,
                                   "07 %s %d shaped requests, %d/%d fast gaps" % (src, gaps + 1, fast, gaps), src_ip=src,
                                   tables=tables, rule="AIA-07",
                                   _ev_ips=sorted({r.get("destination.ip") for r, _ in xs} - {None, ""})))
    bl = []
    for r in rows:
        m = RB.search(r["url.path"])
        if m:
            bl.append((r, m.group("build")))
    for lo, hi in L.runs([r["@t"] for r, _ in bl], 300, 900):
        per = {}
        for r, b in bl:
            if lo < r["@t"] <= hi:
                per.setdefault(L.src_host(r), []).append((r["@t"], b, r["host.name"], r.get("destination.ip") or ""))
        for (src, srv), xs in per.items():
            xs.sort()
            for t, b, host, _d in xs:
                builds = {b2 for t2, b2, _h, _d2 in xs if t - 300 < t2 <= t}
                if len(builds) >= 3 and ("07b", src, srv) not in seen:
                    seen.add(("07b", src, srv))
                    out.append(L.alert("AIA-07", t, host, ctx, "07b %s %d builds in 5 min" % (src, len(builds)), src_ip=src,
                                          tables=tables, rule="AIA-07b",
                                          _ev_ips=sorted({x[3] for x in xs} - {""})))
    return out
