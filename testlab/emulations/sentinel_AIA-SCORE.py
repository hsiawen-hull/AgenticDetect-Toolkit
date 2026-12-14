"""Sentinel scheduled rule AIA-SCORE (microsoft/sentinel/rules/AIA-SCORE_AgentScore.yaml, every 10 min over 30 min): agent score
per source IP and per host.

Mirrors: SecurityAlert -> the alerts of the other Sentinel emulations (AlertName = AIA_Title, so AIA_Raw =
^AIA-\\d\\d[a-z]? and the ID is its first 6 chars except AIA-11o; entities: Host = HostKey on every rule, IP = SrcIP on
the rules that map one: 03w, 05, 07, 08w, 09, 10, 11); distinct (KeyType, Key, AIA_ID); weights verbatim; TIPaired
-> Base + max(40 - TIW, 0); boosters from W3CIISLog: Sig (verbatim exploit-like regex), Agent = Sig and agent-UA
regex; per cIP: tempo = >= 5 Sig requests with median gap <= 3 s, AgentUA = any Agent request; per host: from the
tempo sources (N >= 5) that hit it; tempo not added when AIA-07 is the only ID; Score >= 30 is an alert; band >= 60.
Window: each 30-min window starting at an alert (the run at the end of that window), best window reported per key.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, ts, iso, run_platform, gaps, percentile  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-SCORE"
CONFIDENCE = "Booster"
VIA = ["edr", "web", "fw"]
TABLES = ["W3CIISLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-SCORE_AgentScore.yaml"
RULES = ['AIA-SCORE']
W = {"AIA-01": 20, "AIA-02": 20, "AIA-03": 40, "AIA-04": 20, "AIA-05": 40, "AIA-06": 20, "AIA-SEQ": 40, "AIA-07": 20, "AIA-08": 20,
     "AIA-09": 20, "AIA-10": 5, "AIA-11": 5, "AIA-11o": 20, "AIA-12": 20}
SIG = r'(?i)(\.\.(/|\\|%2f|%5c)|%2e%2e|/web\.config|/\.env\b|/\.git/|/(manager/html|jmx-console|actuator|phpmyadmin|telerik\.web\.ui\.webresource\.axd|_vti_bin|cgi-bin)\b|/(attach|upload|files?|media|temp|tmp|uploads)[^/]*/[^/]+\.(aspx|ashx|asmx|asp|php[0-9]?|jsp|jspx)$|winsxs|aspnet_webadmin|end\+sub|sub\+new|__ctrl|#if\+p=|httpcontext|wscript\.shell|^/v1/(models|chat/completions)|^/api/(chat|generate|tags))'
AGENT = r'(?i)(nemesiis|python-httpx|aiohttp|python-requests|python-urllib|go-http-client|okhttp|node-fetch|axios/|undici|libwww-perl|curl/|wget/|nuclei|sqlmap|ffuf|gobuster|feroxbuster|norma/|^mozilla/5\.0$)'
IP_ENTITY = ("AIA-03w", "AIA-05", "AIA-07", "AIA-08w", "AIA-09", "AIA-10", "AIA-11", "AIA-11o")
EMU_ONLY = {"IP_ENTITY": "which emulated alerts carry an IP entity (the rules' entityMappings); the score query keys on the alert's IP / host entities (EType in (\"ip\", \"host\"), RULE_TEXT)",
            r"^(AIA-\d\d[a-z]?|AIA-SEQ)\b": "parses the AIA ID out of the alert title, as the rule's extract() does"}
RULE_TEXT = [SIG, AGENT, '"AIA-01", 20, "AIA-02", 20, "AIA-03", 40, "AIA-04", 20, "AIA-05", 40, "AIA-06", 20, "AIA-SEQ", 40,',
             '| extend AIA_ID = iff(AIA_Raw in ("AIA-11o", "AIA-SEQ"), AIA_Raw, substring(AIA_Raw, 0, 6))', '| extend Tempo = coalesce(Tempo, false) and not(array_length(IDs) == 1 and tostring(IDs[0]) == "AIA-07"), AgentUA = coalesce(AgentUA, false)',
             "| extend Base = iff(TIPaired, Base + max_of(40 - TIW, 0), Base)",
             "| extend Weight = iff(TitleW > 0, min_of(TitleW, Weight), Weight)",
             "| summarize N = count(), Times = make_list(TimeGenerated, 5000), AgentUA = max(toint(Agent)) by cIP, HostKey",
             "| summarize TempoN = max(toint(Tempo)), AgentN = max(AgentUA) by Key = HostKey"]
CONF_W = {"High": 40, "Medium": 20, "Low": 5}
RSIG, RAG = kql_regex(SIG), kql_regex(AGENT)


def boosters(rows):
    """2026-12-13 (design decision A): tempo per (cIP, HostKey) - summarize ... by cIP, HostKey (RULE_TEXT); a source key's
    tempo = any of its hosts', a host key's = any of its sources'; AgentUA per source (UABySrc)."""
    src, host = {}, {}
    by, agent_src = {}, {}
    for r in rows:
        req = "%s?%s" % (r.get("csUriStem") or "", r.get("csUriQuery") or "")
        sig = bool(RSIG.search(req))
        agent = sig and bool(RAG.search(r.get("csUserAgent") or ""))
        agent_src[r.get("cIP")] = agent_src.get(r.get("cIP"), False) or agent
        if sig:
            b = by.setdefault((r.get("cIP"), host_key(r.get("Computer"))), {"sig_t": [], "agent": False})
            b["sig_t"].append(r["_t"])
            b["agent"] |= agent
    for ip, ag in agent_src.items():
        src[ip] = [False, ag]
    for (ip, h), b in by.items():
        tempo = len(b["sig_t"]) >= 5 and percentile(gaps(b["sig_t"]), 50) <= 3.0
        src[ip][0] |= bool(tempo)
        hh = host.setdefault(h, [False, False])
        hh[0] |= bool(tempo)
        hh[1] |= b["agent"]
    return src, host


def score(ids, tempo, agent):
    """ids: {AIA_ID: weight} - weight = min(catalogue, the alert's title confidence), max per ID (review 1)."""
    base = sum(ids.values())
    tiw = sum(w for i, w in ids.items() if i in ("AIA-11", "AIA-11o"))
    if tiw > 0 and any(w == 40 for w in ids.values()):
        base += max(40 - tiw, 0)
    tempo = tempo and not (len(ids) == 1 and "AIA-07" in ids)
    return base + (15 if tempo else 0) + (5 if agent else 0)


def detect(tables, ctx):
    alerts = []
    for a in run_platform(PLATFORM, tables, ctx):
        raw = (re.match(r"^(AIA-\d\d[a-z]?|AIA-SEQ)\b", a.get("title") or a["AIA"]) or [None, None])[1]
        if not raw:
            continue
        aid = raw if raw in ("AIA-11o", "AIA-SEQ") else raw[:6]
        t = ts(a["Timestamp"])
        w = min(W[aid], CONF_W.get(a.get("confidence"), W[aid])) if aid in W else None
        alerts.append((t, ("Host", a["host"]), aid, w, a["host"]))
        if raw in IP_ENTITY and a.get("src_ip"):
            alerts.append((t, ("SourceIP", a["src_ip"]), aid, w, a["host"]))
    rows = S.iis(tables)
    out = {}
    for t0 in sorted({x[0] for x in alerts}):
        win = [x for x in alerts if t0 - 1800 < x[0] <= t0]          # the run at t0 looks back 30 min
        bsrc, bhost = boosters([r for r in rows if t0 - 1800 < r["_t"] <= t0 + 600])   # IIS lags; next run's view
        keys, targets = {}, {}
        for t, k, aid, w, h in win:
            if h:      # ScoreTargets: the host entities of every alert of the key in the window
                targets.setdefault(k, set()).add(host_key(h))
            if w is None:
                continue
            d = keys.setdefault(k, {})
            d[aid] = max(d.get(aid, 0), w)
        for (kt, key), ids in keys.items():
            if kt == "SourceIP" and ctx.allowlisted(key):
                continue
            if kt == "Host" and S.suppressed(ctx, None, key):
                continue
            tempo, agent = (bsrc.get(key) if kt == "SourceIP" else bhost.get(key)) or (False, False)
            s = score(ids, tempo, agent)
            if s > out.get((kt, key), {}).get("score", -1):
                out[(kt, key)] = {"Timestamp": iso(t0), "host": key if kt == "Host" else "", "key": "%s:%s" % (kt, key),
                                  "src_ip": key if kt == "SourceIP" else None, "score": s,
                                  "_targets": sorted(targets.get((kt, key), set())),
                                  "band": "agent intrusion likely" if s >= 60 else "agent activity" if s >= 30 else "noise",
                                  "summary": "%s %s score %d: %s%s%s" % (kt, key, s, ",".join("%s=%d" % kv for kv in sorted(ids.items())),
                                                                     " +tempo" if tempo else "", " +UA" if agent else "")}
    return list(out.values())


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("score") + [S.SCORE_APPLY, S.SCORE_TARGETS, S.SCORE_LOOKUP]
ALERT_FILTER = S.pilot_ok
