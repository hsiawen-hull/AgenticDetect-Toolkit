"""FortiSIEM rule "AIA-09 Medium: systematic probing, then a 200 on an exploit-like path" (### AIA-09):
Probe = IIS 4xx, not STATIC, <NOT_ALLOW>; COUNT(DISTINCT uriStem) >= 50 / srcIpAddr. Ok = IIS < 400, not STATIC,
COUNT >= 13 (the fixed-count stand-in for the 80 % 4xx ratio). Hit = IIS 200, not the root / default page, and an
exploit-like request only (EXPLOIT on stem or query, backup extension, EXECW / CMDPARAM / CODE). (Probe AND NOT Ok)
FOLLOWED_BY Hit, same srcIpAddr, 300 s (review 1). Gap variance is not expressible (doc); notify-only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-09"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-09)"
RULES = ["AIA-09"]
ROOT = r'(?i)^/(default\.(aspx|asp|htm|html)|index\.(html?|php|aspx))?$'
BAK = r'(?i)\.(bak|old|orig|config|sql|zip|7z|rar|inc|mdb|pfx|key|env)$'
RULE_TEXT = [ROOT, BAK, "`COUNT(DISTINCT uriStem) >= 50`", "Relationship | `( Probe AND NOT Ok ) FOLLOWED_BY Hit`",
             "`COUNT(*) >= 13`", "| Time window | **300 s**",
             "same `srcIpAddr` and same `hostName` (2026-12-13: the logging server)", "Group by `srcIpAddr, hostName`. `COUNT(DISTINCT uriStem) >= 50`",
             "sliding per source + host **[ASSUMPTION: continuous evaluation"]


def detect(tables, ctx):
    w = [e for e in F.events(tables, ctx) if F.iis(e) and F.not_allow(ctx, e)]
    out = []
    for (src, _h), g in F.group(w, lambda e: (e["srcIpAddr"], e["hostName"])).items():   # 2026-12-13: per source + host
        probes = [e for e in g if e["httpStatusCode"] and 400 <= e["httpStatusCode"] < 500 and not F.m(F.STATIC, e["uriStem"])]
        oks = [e for e in g if e["httpStatusCode"] and e["httpStatusCode"] < 400 and not F.m(F.STATIC, e["uriStem"])]
        hits = [e for e in g if e["httpStatusCode"] == 200 and not F.m(ROOT, e["uriStem"]) and (
            F.m(F.EXPLOIT, e["uriStem"]) or F.m(F.EXPLOIT, e["uriQuery"]) or F.m(BAK, e["uriStem"]) or
            F.m(F.EXECW, e["uriQuery"]) or F.m(F.CMDPARAM, e["uriQuery"]) or F.m(F.CODE, e["uriStem"]) or
            F.m(F.CODE, e["uriQuery"]))]
        for h in hits:
            seen = {p["uriStem"] for p in probes if h["t"] - 300 <= p["t"] < h["t"]}
            nok = sum(1 for x in oks if h["t"] - 300 <= x["t"] < h["t"])
            if len(seen) >= 50 and nok < 13:
                out.append(F.alert("AIA-09 Medium: systematic probing then a 200", [h], ctx, "%s %d distinct 4xx then 200 %s" % (
                    src, len(seen), h["uriStem"])))
                break
    return out
