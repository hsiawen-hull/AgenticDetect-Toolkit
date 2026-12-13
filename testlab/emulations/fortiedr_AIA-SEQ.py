"""FortiEDR AIA-SEQ = the FortiSIEM rule "AIA-SEQ High: 3 distinct steps on one host in 60 min" fed by FortiEDR step events
(fortinet/fortisiem/aia_rules_fortisiem.md ### AIA-SEQ, "FortiEDR step rules"; fortinet/fortiedr/aia_fortiedr_queries.md ### AIA-SEQ).
FortiEDR has no sequence, threshold or group-by construct: every step query raises its own security event and FortiSIEM
joins them on the Device Name (CMDB device), together with the IIS web steps of the same reporting server.

Steps = the FortiEDR step-query alerts of this platform (AIA-01, 02v/r/d/x/p/i, 03, 04a, 04b; review 12: one step event
per raw data item = each matched activity at its own time [ASSUMPTION in the rule file], received at the query's run time;
was First Seen only, which collapsed a repeated step to its oldest occurrence) + the FortiSIEM web step rules
(_fortisiem.web_steps, via web). COUNT(DISTINCT aiaStep) >= 3 in a sliding 3600 s with at least one FortiEDR (endpoint)
step: _seq.sequence_alerts. The alert carries complete_ts = the activity time of the completing step and Timestamp = the
time FortiSIEM can raise it (the latest run time of the FortiEDR events it rests on): a scheduled query delays the High by
up to one schedule period (15 min) after the third step.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as FS  # noqa: E402
import importlib.util  # noqa: E402
_sp = importlib.util.spec_from_file_location("fedr_seq_fs06", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                         "fortisiem_AIA-06.py"))
FS06 = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(FS06)
import _seq  # noqa: E402
_sq = importlib.util.spec_from_file_location("fedr_seq_fsseq", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                          "fortisiem_AIA-SEQ.py"))
FSEQ = importlib.util.module_from_spec(_sq)
_sq.loader.exec_module(FSEQ)
from _framework import run_platform, ts, iso  # noqa: E402

PLATFORM = "fortiedr"
AIA = "AIA-SEQ"
CONFIDENCE = "High"
VIA = ["edr", "web", "fw", "auth"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents", "iis", "fw_fortigate", "windows_security"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-SEQ) + fortinet/fortiedr/aia_fortiedr_queries.md (AIA-SEQ)"
RULES = ["AIA-SEQ"]
STEPRULES = r'^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-[we][A-Z]+) '
EDRSTEPRULES = r'^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-e[A-Z]+) '
FEDRFILTER = r'`eventType REGEXP "^FortiEDR-" AND <FEDRQUERY> REGEXP "^AIA-(01|02[vrdxpin]|03s?|04[ab]) .*\[step=<STEP>\]"`'
FEDRQ = r'^AIA-(01|02[vrdxpin]|03s?|04[ab]) .*\[step=([A-Z]+)\]'
RAWITEM = "one FortiSIEM event per FortiEDR **raw data item**: event time = that item's own activity time"
RULE_TEXT = ["the FortiEDR step incidents also **anchor AIA-06** (`SEQ-[we]` in its Anchor pattern) at their activity time, in AIA-06's own 1800-s anchor window",
             '`<STEPRULES>` = `%s`' % STEPRULES, '`<EDRSTEPRULES>` = `%s`' % EDRSTEPRULES,
             "**`COUNT(DISTINCT aiaStep) >= 3`**", "| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` |",
             "| Time window | **3600 s, sliding**", "`AIA-SEQ-e<STEP> Step: FortiEDR <step> query fired on the endpoint [step=<STEP>]`",
             FEDRFILTER, "the FortiEDR **Device Name** (`shost`), resolved to the CMDB device",
             RAWITEM,
             "| Sequence rule | FortiSIEM `AIA-SEQ High: 3 distinct steps on one host in 60 min` |",
             "| FortiEDR step events | every query below, classification Suspicious (KEY: Malicious), run every **15 minutes** |",
             '`<WEBSTEPREQ>` = a **code-ran** request: `eventType REGEXP "^IIS-Web-" AND\nhttpStatusCode IN (200, 500) AND ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" OR ( uriStem REGEXP\n"<SCRIPTPAGE>" AND ( uriQuery REGEXP "<CMDPARAM>" OR httpCmdHeader REGEXP "<HDRCMD>" ) ) ) <NOT_ALLOW>`',
             FS.WS_DLCODE, FS.WS_WRITE, FS.WS_RECON, FS.WS_FILEREAD, FS.EXECW, FS.WS_EXEC, FS.WS_PARAM, FS.HDRCMD, FS.CODE,
             FS.SECRETW, FS.SCRIPTPAGE, FS.CMDPARAM]
SHARED_TEXT = [FS.WS_DLCODE, FS.WS_WRITE, FS.WS_RECON, FS.WS_FILEREAD, FS.EXECW, FS.WS_EXEC, FS.WS_PARAM, FS.HDRCMD, FS.CODE,
               FS.SECRETW, FS.SCRIPTPAGE, FS.CMDPARAM]
FEDR_NET = r'^AIA-14[fa] '     # 2026-12-13: the FortiSIEM firewall / auth NETRECON forms (never the endpoint step)
RULE_TEXT += ["**FINGERPRINT** (the exploit-shaped web fingerprint incidents of the server - 08w answered 500 and the\n`AIA-SEQ-fx` feeder; targeted probing only, form (a), since 2026-12-13 - via the\n`AIA-Fingerprinted` watch list, 24 h, and the rule `AIA-SEQ-fp High`",
              "**NETRECON** in its firewall and auth forms (`AIA-14f` FortiGate east-west scan with the server as the source,\n`AIA-14a` 4625 / 4771 spray from the server; neither is the endpoint step)",
              "FortiEDR's own command form (`AIA-02n`,\nan endpoint step)"]
EMU_ONLY = {"FEDR_NET": "the AIA-14f / AIA-14a rule names of the FortiSIEM NETRECON forms counted here (bound literal: '**NETRECON** in its firewall and auth forms')",
            "FEDRQ": "the <FEDRQUERY> filter of FEDRFILTER (bound literal) with <STEP> captured: the step query name of the emulated FortiEDR alerts"}


def step_events(tables, ctx):
    ev = []
    # review 9 (host identity): FortiEDR Device Name / IIS reporting device -> ONE CMDB full name, else unresolved
    alerts = run_platform(PLATFORM, tables, ctx, only={"AIA-01", "AIA-02", "AIA-03", "AIA-04"})
    res = _seq.identity_resolver(getattr(ctx, "inventory_names", ()), {a.get("hostFull") for a in alerts if a.get("hostFull")})
    for a in alerts:
        mo = re.search(FEDRQ, a.get("title") or "")
        rule = "AIA-SEQ-e%s Step" % (mo.group(2) if mo else "")
        if mo and re.search(STEPRULES, rule + " ") and re.search(EDRSTEPRULES, rule + " "):
            # review 12: one FortiSIEM step event per FortiEDR raw data item (each matched activity at its own time,
            # RAWITEM), never only the security event's First Seen - a repeat of a step inside one 15-min run must count at
            # its later occurrence too, or a valid sliding chain is lost (atk63 / atk64)
            for t_i in sorted({ts(x) for x in (a.get("activity_ts") or [a.get("first_ts") or a["Timestamp"]])}):
                ev.append({"host": a["host"], "t": t_i, "rt": ts(a["Timestamp"]), "step": mo.group(2), "via": "edr",
                           "ev": a["rule"], "ident": _seq.edr_ident(res, a.get("hostFull") or a["host"])})
    for e, s in FS.web_steps(tables, ctx):
        if re.search(STEPRULES, "AIA-SEQ-w%s Step" % s):
            ev.append({"host": e["hostName"], "t": e["t"], "rt": e["t"], "step": s, "via": "web", "ident": res(e.get("hostFull")),
                       "src_ip": e.get("srcIpAddr"), "ev": "AIA-SEQ-w%s %s" % (s, (e.get("uriStem") or "")[:60])})
    # review 9: FortiSIEM AIA-06 (host-scoped IMPAIR, Sysmon) anchored by the FortiEDR step incidents (AIA-SEQ-e*, at
    # their activity time = First Seen) and the web step rules in the 1800-s anchor window; a lineage event already counted
    # as a higher step is never also IMPAIR (FS06.counted_higher)
    # 2026-12-13: FINGERPRINT (FortiSIEM exploit-shaped web fingerprint incidents -> AIA-Fingerprinted; targeted probing
    # only, form (a); web forms only - no Sysmon AIA-08 in a FortiEDR district) and NETRECON (FortiSIEM 14f / 14a)
    for x in FSEQ.fingerprint_events(tables, ctx, res, web_only=True):
        x["rt"] = x["t"]
        ev.append(x)
    for a in run_platform("fortisiem", tables, ctx, only={"AIA-14"}):
        title = (a.get("title") or "") + " "
        if re.search(FEDR_NET, title) and a.get("host"):
            ev.append({"host": a["host"], "t": ts(a["Timestamp"]), "rt": ts(a["Timestamp"]), "step": "NETRECON",
                       "via": a.get("via"), "ident": res(a["host"]), "ev": title.split(":")[0]})
    fsev = FS.events(tables, ctx)
    imp = [{"host": e["hostName"], "t": e["t"], "rt": e["t"], "step": "IMPAIR", "via": "edr", "ident": _seq.edr_ident(res, e.get("hostFull") or e["hostName"]),
            "ev": "AIA-06 %s" % (e.get("command") or e.get("fileName") or "")[:80]}
           for e in fsev if e.get("hostName") and FS06.is_tamper(e) and not FS06.counted_higher(e, fsev)]
    return ev + _seq.impair_anchored([x for x in ev if x["step"] != "IMPAIR"], imp, window=_seq.ANCHOR)


def detect(tables, ctx):
    evs = step_events(tables, ctx)
    out = FSEQ.watchlist_sequences(evs, ctx)
    for a in out:
        t_c = ts(a["Timestamp"])
        used = [e for e in evs if e["host"] == a["host"] and t_c - _seq.WINDOW <= e["t"] <= t_c]
        rep = [(s["step"], ts(s["t"])) for s in a["steps"]]
        rts = [e["rt"] for e in used if any(e["step"] == st and abs(e["t"] - tt) < 0.02 for st, tt in rep)
               or abs(e["t"] - t_c) < 0.02]
        a["complete_ts"] = a["Timestamp"]
        a["Timestamp"] = iso(max(rts + [t_c]))
        a["title"] = "AIA-SEQ High: %d distinct steps on %s (AIA-SEQ, FortiEDR + web steps)" % (a["distinct"], a["host"])
        a["platform_note"] = "FortiSIEM over FortiEDR step events; isolation per fortinet/fortiedr/README.md section 5"
    return out
