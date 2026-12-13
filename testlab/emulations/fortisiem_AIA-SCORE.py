"""FortiSIEM agent score (fortinet/fortisiem/aia_rules_fortisiem.md, ## Agent score): the score RULES over incident events
(60a-60d, 30a-30c, by srcIpAddr and by hostName, 1800 s) and the exact score REPORT arithmetic.

Incident events = the alerts of the other FortiSIEM emulations (ruleName = the rule names above; process rules carry
hostName only, IIS / firewall rules srcIpAddr and hostName) plus the booster rule "AIA-T Booster: agent tempo" (IIS,
not STATIC, <NOT_ALLOW>, COUNT >= 5 / srcIpAddr within 15 s), emulated here. Sub-pattern filters verbatim (H, M, M7,
L, T, U). Bands: likely when any 60x rule matches, activity when any 30x rule matches. Score (reported value) =
the report arithmetic 40 H + 20 M + 5 L + 15 T + 5 U over distinct rule names, T left out when AIA-07 is the only
H/M rule; AIA-07a/07b/07c count once (the report counts AIA-07 once).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402
from _framework import run_platform, ts, iso  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-SCORE"
CONFIDENCE = "Booster"
VIA = ["edr", "web", "fw"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (Agent score)"
RULES = ["AIA-SCORE-60a", "AIA-SCORE-60b", "AIA-SCORE-60c", "AIA-SCORE-60d", "AIA-SCORE-30a", "AIA-SCORE-30b", "AIA-SCORE-30c"]
H = r'^AIA-(0[35]\w*|SEQ) High'   # 2026-12-13: AIA-SEQ, AIA-03a/03c, AIA-05 High; step signals are Medium
M = r'^AIA-(01g?|02[kvrdxpi]|03c1|04\w*|05\w*1|05a-ips|06s?|07|08|09|11o|12)\w* Medium'
M7 = r'^AIA-(01g?|02[kvrdxpi]|03c1|04\w*|05\w*1|05a-ips|06s?|08|09|11o|12)\w* Medium'
L = r'^AIA-1[01]n? Low'
T = "AIA-T Booster: agent tempo"
U = r'^AIA-13 Booster'
RULE_TEXT = ['H: phEventCategory = 1 AND ruleName REGEXP "%s"' % H, 'M: phEventCategory = 1 AND ruleName REGEXP "%s"' % M,
             'M7: phEventCategory = 1 AND ruleName REGEXP "%s"' % M7, 'L: phEventCategory = 1 AND ruleName REGEXP "%s"' % L,
             'U: phEventCategory = 1 AND ruleName REGEXP "%s"' % U, "| `AIA-SCORE-30b Activity` (6) | `M7 AND T`"]
EMU_ONLY = {r'^AIA-(\d\d)(\w*)': 'parses the AIA behaviour ID out of an incident ruleName for the score arithmetic (the H / M / L sub-pattern regexes in RULE_TEXT select the incidents)'}


def tempo_alerts(tables, ctx):
    w = [e for e in F.events(tables, ctx) if F.iis(e) and not F.m(F.STATIC, e["uriStem"]) and F.not_allow(ctx, e)]
    out = []
    for src, g in F.group(w, lambda e: e["srcIpAddr"]).items():
        win = F.count_in_window(g, 5, 15)
        if win:
            out.append({"Timestamp": iso(win[-1]["t"]), "title": T, "src_ip": src, "host": win[0]["hostName"]})
    return out


def judge(names):
    def n(p):
        return {x for x in names if re.search(p, x)}
    h, m, m7, l, u = n(H), n(M), n(M7), n(L), n(U)
    t = T in names
    rules = []
    if len(h) >= 2: rules.append("60a")
    if h and m: rules.append("60b")
    if len(m) >= 3: rules.append("60c")
    if h and t and (u or l): rules.append("60d")
    if len(m) >= 2: rules.append("30a")
    if m7 and t: rules.append("30b")
    if m and len(l) >= 2: rules.append("30c")
    band = "likely" if any(r.startswith("60") for r in rules) else "activity" if rules else "noise"
    # report arithmetic: each behaviour once at its highest confidence (review 1): AIA-07a/c/d -> AIA-07, the
    # ten AIA-02 triples -> AIA-02, AIA-05e1 Medium + AIA-05 High -> AIA-05 (High), 03c1/03c -> AIA-03w
    def beh(x):
        if x.startswith("AIA-SEQ"):
            return "AIA-SEQ"
        b = re.match(r"^AIA-(\d\d)(\w*)", x)
        n, suf = b.group(1), b.group(2)
        return "AIA-%s%s" % (n, "w" if n in ("03", "08") and suf[:1] in ("c", "w") else "o" if suf == "o" else "")
    bh, bm = {beh(x) for x in h}, {beh(x) for x in m}
    bm -= bh
    hm = bh | bm
    tt = t and not (hm and all(x == "AIA-07" for x in hm))
    score = 40 * len(bh) + 20 * len(bm) + 5 * len({beh(x) for x in l}) + (15 if tt else 0) + (5 if u else 0)
    return score, band, rules


def detect(tables, ctx):
    inc = [a for a in run_platform(PLATFORM, tables, ctx)] + tempo_alerts(tables, ctx)
    keyed = []
    for a in inc:
        t = ts(a["Timestamp"])
        if a.get("src_ip"):
            keyed.append((t, ("srcIpAddr", a["src_ip"]), a["title"]))
        if a.get("host"):
            keyed.append((t, ("hostName", a["host"]), a["title"]))
    best = {}
    for t0 in sorted({k[0] for k in keyed}):
        win = {}
        for t, key, name in keyed:
            if t0 - 1800 < t <= t0:
                win.setdefault(key, set()).add(name)
        for key, names in win.items():
            score, band, rules = judge(names)
            if key[0] == "srcIpAddr" and ctx.allowlisted(key[1]):
                continue
            if score > best.get(key, {}).get("score", -1):
                best[key] = {"Timestamp": iso(t0), "host": key[1] if key[0] == "hostName" else "",
                             "src_ip": key[1] if key[0] == "srcIpAddr" else None, "key": "%s:%s" % key, "score": score,
                             "band": {"likely": "agent intrusion likely", "activity": "agent activity"}.get(band, "noise"),
                             "summary": "%s %s report score %d, score rules %s (%s)" % (key[0], key[1], score,
                                                                                      ",".join(rules) or "none", band)}
    return list(best.values())
