"""SentinelOne AIA-14 (sentinelone/aia_star_rules.md, ### AIA-14; SPEC "Host kill chain + per-host windows (2026-12-13)",
NETRECON): the endpoint itself conducting internal network reconnaissance. Medium, alert only.

  AIA-14c  STAR single-event rule: the NETRECON command form under the web-worker lineage (precedence applied: one event =
           one step), evaluated with _s1.evaluate over the lab's process events.
  AIA-14i / 14p / 14l  scheduled PowerQuery over IP Connect events (outgoing, internal destination, allowlisted endpoints /
           addresses excluded): >= 20 distinct internal addresses / >= 15 distinct ports on one internal address / >= 30
           LDAP connections from a child of the worker, per endpoint. ALERT-ONLY APPROXIMATION of the sliding 5 min: runs
           every NET14_RUN minute(s), clock-aligned, each over a fixed 5-min lookback; one alert per endpoint per run streak
           (streaks logic). The alert time is the run; complete_ts = the event that crosses the threshold (first run).
Not mirrored: S1's real scheduler jitter; ingestion lag (none applied: the rule has no lag filter)."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-14"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceNetworkEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-14)"
RULES = ["AIA-14c", "AIA-14i", "AIA-14p", "AIA-14l"]
Q_14C = _s1.r_aia14c()
SCHED = {r: _s1.r_aia14_sched(r) for r in ("AIA-14i", "AIA-14p", "AIA-14l")}
RULE_TEXT = [Q_14C, _s1.NET14_RUN, _s1.NET14_LOOK] + list(SCHED.values())
EMU_ONLY = {"_THR": "reads the threshold out of the bound `| filter <name> >= N` line of each scheduled rule",
            "_GRP": "reads the group-by keys out of the bound `| group ... by ...` lines",
            "(\\d+)": "reads the minutes out of the bound NET14_RUN / NET14_LOOK literals",
            r"\| filter (\w+) >= (\d+)": "threshold line parser (bound literals)",
            r"\| group (\w+) = \w+\(\w*\) by (.*)$": "group line parser (bound literals)"}
_THR = re.compile(r"\| filter (\w+) >= (\d+)")
_GRP = re.compile(r"\| group (\w+) = \w+\(\w*\) by (.*)$")


def _num(lit):
    return int(re.search(r"(\d+)", lit.split(":", 1)[1]).group(1))


def _sched(rule, text, evs, ctx):
    lines = text.split("\n")
    flt = lines[0]
    groups = [g.group(2).split(", ") for g in (_GRP.match(l) for l in lines) if g]
    thr = int(_THR.search(text).group(2))
    rows = [e for e in evs if _s1.evaluate(flt, e)]
    if not rows:
        return []
    iv, lb = _num(_s1.NET14_RUN) * 60, _num(_s1.NET14_LOOK) * 60
    out, streak = [], {}
    for r in _s1.scheduled_runs(rows, _num(_s1.NET14_RUN), _num(_s1.NET14_LOOK)):
        win = [e for e in rows if r - lb < e["t"] <= r]
        hit = {}
        if len(groups) == 2:     # distinct (stage-1 keys) counted per stage-2 key
            seen = {}
            for e in win:
                seen.setdefault(tuple(e.get(k) for k in groups[1]), {}).setdefault(tuple(e.get(k) for k in groups[0]), e)
            for k2, firsts in seen.items():
                if len(firsts) >= thr:
                    ordered = sorted(firsts.values(), key=lambda e: e["t"])
                    hit[k2[0]] = (len(firsts), ordered[thr - 1])
        else:                    # plain count per key
            seen = {}
            for e in win:
                seen.setdefault(tuple(e.get(k) for k in groups[0]), []).append(e)
            for k1, es in seen.items():
                if len(es) >= thr:
                    hit[k1[0]] = (len(es), sorted(es, key=lambda e: e["t"])[thr - 1])
        for agent, (n, crossing) in hit.items():
            if streak.get(agent) == r - iv:      # streaks logic: one alert per endpoint per run streak
                streak[agent] = r
                continue
            streak[agent] = r
            hk = crossing["endpoint.name"]
            out.append({"Timestamp": iso(r), "complete_ts": iso(crossing["t"]), "host": hk, "asset_class": ctx.asset_class(hk),
                        "rule": rule, "via": "edr", "step": "NETRECON", "block_ok": False,
                        "title": "%s Medium: NETRECON burst from %s (scheduled run)" % (rule, hk),
                        "summary": "%s: %d in the 5-min lookback" % (rule, n)})
    return out


def detect(tables, ctx):
    evs = _s1.events(tables)
    out = []
    q = _s1.fill(Q_14C, ctx)
    for e in evs:
        if _s1.evaluate(q, e):
            hk = e["endpoint.name"]
            out.append({"Timestamp": iso(e["t"]), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-14c",
                        "via": "edr", "step": "NETRECON", "block_ok": False,
                        "title": "AIA-14c Medium: NETRECON step under a web worker on %s" % hk,
                        "summary": "NETRECON: %s" % (e.get("tgt.process.cmdline") or "")[:120]})
    for rule, text in sorted(SCHED.items()):
        out += _sched(rule, _s1.fill(text, ctx), evs, ctx)
    return out
