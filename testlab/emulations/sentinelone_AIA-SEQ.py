"""SentinelOne AIA-SEQ (sentinelone/aia_star_rules.md, ## AIA-SEQ; SPEC "High = sequence (2026-12-13)").

Two native forms:
  * STAR correlation rules AIA-SEQ-c1 / c2 / c3 (the FAST High path; the only SEQ rules with Network Quarantine, C/D/E
    copies, Full): entity storyline (src.process.storyline.id + agent.uuid), window 60 min, matchInOrder false, three
    sub-queries = three CONTIGUOUS precedence groups (one event = one step, so the three matched = >= 3 distinct steps):
      c1 objective {KEY, PRIVESC, PERSIST, IMPAIR} x staging {DOWNLOAD, DECODE, WRITE} x discovery {RECON, VERIFY}
      c2 {KEY .. WRITE} x {RECON} x {VERIFY}
      c3 {DOWNLOAD} x {DECODE, WRITE} x {RECON, VERIFY}
    A correlation is a fixed conjunction: "any 3 of 9" is NOT expressible there (e.g. DOWNLOAD + PERSIST + IMPAIR with no
    discovery step) - only the scheduled rules see every combination.
  * Scheduled PowerQuery rules AIA-SEQ-ep (per endpoint) and AIA-SEQ-sl (per storyline): every 5 min over a 75-min
    lookback (review 9: 60-min window + schedule + 10-min lag; the newest 10 min ignored), one step per event (the
    `let step` chain in the SPEC precedence). review 12: a join of the candidate window ENDS of the run's 5-min slice
    (the first event of each step per key in the slice) with every step event of the key; each end keeps the step events
    in [end - 60 min, end] (the latest occurrence of each step represents it), `steps >= 3` and `prior < 3` (the distinct
    steps strictly before the end are < 3: the end that brings the count to 3, so each window end is reported once).
    The former oldest-vs-newest span check over the whole lookback (a retained early repeat hid a valid chain) is gone.
    ALERT ONLY: scheduled rules carry no inline response. The alert time is the run (complete_ts = the window end).
Emulation: _s1.correlation (completing event = alert time, once per storyline per 60 min) and a simulated scheduler (runs
clock-aligned every 5 min). Alerts follow the _seq.py contract (steps, via edr) so run_tests.py S11 judges them. The scheduled `let` chain is parsed from its own rule text."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-SEQ"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-SEQ)"
RULES = ["AIA-SEQ-c1", "AIA-SEQ-c2", "AIA-SEQ-c3", "AIA-SEQ-ep", "AIA-SEQ-sl"]
C1, C2, C3 = _s1.r_seq_corr("AIA-SEQ-c1"), _s1.r_seq_corr("AIA-SEQ-c2"), _s1.r_seq_corr("AIA-SEQ-c3")
EP, SL = _s1.r_seq_sched("AIA-SEQ-ep"), _s1.r_seq_sched("AIA-SEQ-sl")
CWIN = '"timeWindow": {"windowMinutes": 60}'
CORDER = '"matchInOrder": false'
CENTITY = '"entity": "storyline"'
RUN = '"runIntervalMinutes": 5'
LOOK = '"lookbackWindowMinutes": 75'
NEED = "| filter steps >= 3"
RULE_TEXT = C1 + C2 + C3 + [EP, SL, CWIN, CORDER, CENTITY, RUN, LOOK, NEED, _s1.SEQ_LAG, _s1.SEQ_SLICE, _s1.SEQ_WIN,
                            _s1.SEQ_UPTO, _s1.SEQ_BEFORE, _s1.SEQ_NEW]
# review 12 (finding 2): the AIA-SEQ-cap health queries are derived from the shipped AIA-SEQ-ep text (_s1.cap_from_seq)
# and drift-bound here; run_tests.py S12c also compares the production cap blocks with the production EP block
CAP1A, CAP1B = _s1.r_seq_cap()
CAP2 = _s1.r_seq_cap_results()
RULE_TEXT += [CAP1A, CAP1B, CAP2]
EMU_ONLY = {"_LET": "parser of the scheduled rule's own `| let step =` lines (the conditions it extracts are the bound EP / SL literals)",
            "(\\d+)": "reads the number out of the bound CWIN / RUN / LOOK / NEED / SEQ_NEW literals",
            "CENTITY": "storyline preset (src.process.storyline.id + agent.uuid): the correlation key below (bound literal)",
            "CORDER": "matchInOrder false: correlation(in_order=False) (bound literal)",
            "_mins": "reads the minutes out of the bound SEQ_LAG / SEQ_SLICE / SEQ_WIN literals",
            "(\\d+)m$": "the minutes regex of _mins (bound literals)",
            "CAP1A": "AIA-SEQ-cap part 1a (health check, not emulated: exempt in INVENTORY.yaml) - drift-bound text",
            "CAP1B": "AIA-SEQ-cap part 1b (health check, not emulated) - drift-bound text",
            "CAP2": "AIA-SEQ-cap part 2 (health check, not emulated) - drift-bound text"}


def _mins(lit):
    return int(re.search(r"(\d+)m$", lit).group(1)) * 60
_LET = re.compile(r"^\s*\((.*)\) \? '([A-Z]+)' :$")


def _num(lit):
    return int(re.search(r"(\d+)", lit.split(":", 1)[1] if ":" in lit else lit).group(1))


def let_steps(text):
    """{step: condition} from the scheduled rule's `| let step =` chain (in the chain's order = the SPEC precedence)."""
    out = {}
    for line in text.split("\n"):
        mo = _LET.match(line)
        if mo:
            out[mo.group(2)] = mo.group(1)
    return out


def _alert(rule, hk, t_alert, picked, ctx, extra=""):
    steps = [{"step": s, "t": iso(e["t"]), "via": "edr",
              "ev": (e.get("tgt.process.cmdline") or e.get("tgt.file.path") or "")[:120]} for s, e in picked]
    return {"Timestamp": iso(t_alert), "host": hk, "asset_class": ctx.asset_class(hk), "rule": rule, "confidence": "High",
            "via": "edr", "steps": steps, "distinct": len({s for s, _e in picked}), "block_ok": False,
            "title": "%s High: %d distinct steps within 60 min on %s%s" % (rule, len(steps), hk, extra),
            "summary": "%s: %s" % (rule, ",".join(s["step"] for s in steps))}


def detect(tables, ctx):
    evs = _s1.events(tables)
    lets = let_steps(_s1.fill(EP, ctx))
    out = []
    win = _num(CWIN)
    for rule, subs in (("AIA-SEQ-c1", C1), ("AIA-SEQ-c2", C2), ("AIA-SEQ-c3", C3)):
        hits = _s1.correlation(evs, [_s1.fill(q, ctx) for q in subs], win, lambda e: (e["agent.uuid"], e["src.process.storyline.id"]),
                               in_order=("true" in CORDER))
        for key, t_fire, got in hits:
            picked = [(_s1.classify(e, lets) or "?", e) for _i, e in got]
            out.append(_alert(rule, got[0][1]["endpoint.name"], t_fire, picked, ctx))
    # scheduled rules (review 12): runs every RUN min over LOOK min; per key, the candidate window ends = the first
    # event of each step in this run's slice (SEQ_SLICE .. SEQ_LAG); each end keeps the step events in [end - SEQ_WIN, end]
    # (SEQ_UPTO / SEQ_WIN), latest occurrence per step; report when >= NEED distinct steps and the distinct steps strictly
    # before the end (SEQ_BEFORE) are < 3 (SEQ_NEW): the end that brings the count to 3, each window end in one run only
    iv, lb, need = _num(RUN) * 60, _num(LOOK) * 60, int(NEED.rsplit(" ", 1)[1])
    lag, slice_, win_ = _mins(_s1.SEQ_LAG), _mins(_s1.SEQ_SLICE), _mins(_s1.SEQ_WIN)
    newmax = int(_s1.SEQ_NEW.rsplit(" ", 1)[1])
    base = next(ln for ln in _s1.fill(EP, ctx).split("\n") if ln.startswith("dataSource.name"))
    stepped = []
    for e in evs:
        if _s1.evaluate(base, e):
            s = _s1.classify(e, lets)
            if s:
                stepped.append((e, s))
    runs = _s1.scheduled_runs([e for e, _s in stepped], _num(RUN), _num(LOOK))
    for rule, keyf in (("AIA-SEQ-ep", lambda e: (e["agent.uuid"],)),
                       ("AIA-SEQ-sl", lambda e: (e["agent.uuid"], e["src.process.storyline.id"]))):
        for r in runs:
            by = {}
            for e, s in stepped:
                if r - lb < e["t"] <= r:
                    by.setdefault(keyf(e), []).append((s, e))
            for k, rows in by.items():
                ends = {}
                for s, e in rows:
                    if r - slice_ < e["t"] <= r - lag:
                        ends[s] = min(ends.get(s, e["t"]), e["t"])
                for end in sorted(set(ends.values())):
                    last, prior = {}, {}
                    for s, e in rows:
                        if end - win_ <= e["t"] <= end:
                            if s not in last or e["t"] >= last[s]["t"]:
                                last[s] = e
                            prior[s] = max(prior.get(s, 0), 1 if e["t"] < end else 0)
                    if len(last) < need or sum(prior.values()) >= newmax:
                        continue
                    picked = sorted(last.items(), key=lambda kv: kv[1]["t"])
                    a = _alert(rule, picked[0][1]["endpoint.name"], r, picked, ctx, " (scheduled run)")
                    a["complete_ts"] = iso(end)
                    out.append(a)
    return out
