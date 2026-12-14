"""LogScale query "AIA-09 Medium: systematic probing, then a 200 on an exploit-like path" (crowdstrike/aia_logscale.md).

review 4: evaluated AT sweep completion. Per source, each request carries the statistics of the trailing 5-min
window ending at it (slidingTimeWindow): distinct paths, 4xx ratio, median / stdDev of in-burst gaps (gaps <= 20 s);
sweep_done = the first request whose window qualifies (>= 50 paths, >= 80 % 4xx, sd <= median); only a qualifying
200 (not / or the default page; exploit-like / script / backup path) STRICTLY AFTER sweep_done counts. Requests after
the 200 never change the decision. Alert: Standard, interval 5 min, window 10 min (simulated runs).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402
from _framework import percentile, stdev  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-09"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-09)"
STATIC = r'\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$'
DEFAULT = r'^\/(default|index)\.(aspx?|html?|php)$'
HIT = r'WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|\.(bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|pfx|key|env)$'
RULE_TEXT = [STATIC, DEFAULT, HIT,
             "| groupBy([src, srv], function=slidingTimeWindow(", "| ts := @timestamp | src := source.ip | srv := lower(host.name)",
             "| gap_s := if(prev.src == src and prev.srv == srv, then=(ts - prev.ts) / 1000, else=-1)",
             "| bgap := if(gap_s >= 0 and gap_s <= 20, then=gap_s, else=null)",
             "[count(as=w_n), sum(is4xx, as=w_4xx), count(url.path, distinct=true, as=w_paths), percentile(field=bgap, percentiles=[50], as=w_b), stdDev(bgap, as=w_sd)], span=5m)",
             "| qual := if(w_paths >= 50 and w_4xx / w_n >= 0.8 and w_sd <= w_b_50, then=1, else=0)",
             "| ts > sweep_done",
             "// + ATTACKERIP with attacker_ip := src (review 3), TARGETS, block_from := last_hit200"]
RULES = ["AIA-09"]
RS, RD, RH = (L.ls_regex(x, re.I) for x in (STATIC, DEFAULT, HIT))
SPAN = 300


def sweeps(rows):
    return L.aia09_sweeps(rows, RD, RH, SPAN)


def detect(tables, ctx):
    rows = [r for r in L.iis(tables) if not RS.search(r["url.path"])]
    out, seen = [], set()
    for lo, hi in L.runs([r["@t"] for r in rows], 300, 600):
        for (src, srv), (done, hits) in sweeps([r for r in rows if lo < r["@t"] <= hi]).items():
            if (src, srv) in seen:
                continue
            seen.add((src, srv))
            out.append(L.alert("AIA-09", hi, hits[0]["host.name"], ctx, "%s sweep complete at %s, then 200 on %s" % (
                src, L.iso(done) if hasattr(L, "iso") else done, hits[0]["url.path"]), src_ip=src, tables=tables,
                rule="AIA-09", block_from=max(r["@t"] for r in hits),
                _ev_ips=sorted({r.get("destination.ip") for r in hits} - {None, ""})))
    return out
