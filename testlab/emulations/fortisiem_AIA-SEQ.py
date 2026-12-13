"""FortiSIEM rule "AIA-SEQ High: 3 distinct steps on one host in 60 min" (fortinet/fortisiem/aia_rules_fortisiem.md, ### AIA-SEQ;
SPEC "High = sequence (2026-12-13)").

SubPattern Steps = incident events of the step rules (<STEPRULES>: AIA-01/01g, 02v/r/d/x/p/i, 03a, 04a/04b/04b2/04c,
06 and the AIA-SEQ-w* web step rules), grouped by hostName, COUNT(DISTINCT aiaStep) >= 3; SubPattern Edr = an
endpoint step incident (<EDRSTEPRULES>) of the same host; Steps AND Edr; window 3600 s, sliding (design decision 2026-12-13, was
1800 s; [ASSUMPTION] in the rule file; emulated as sliding: _seq.sequence_alerts, one alert per host per 60 min, at the incident that completes the
third distinct step).
Step incidents = the other FortiSIEM step emulations' alerts (each carries `step` = its aiaStep constant; incident time
= its first event) + the web step rules, emulated here from _fortisiem.web_step: a code-ran IIS request (200/500,
inline code or a command-bearing script-page request) tied to the IIS REPORTING server (the log's own host, never the
client cs-host), SPEC web precedence KEY > DOWNLOAD > DECODE > WRITE > RECON > VERIFY, via "web".
2026-12-13 (SPEC "Host kill chain + per-host windows"): NETRECON = the AIA-14 incidents (<NETRULES>; only the endpoint
forms 14c/14s/14p/14l are <EDRNETRULES>, i.e. an Edr step; 14f = via fw, 14a = via auth). FINGERPRINT = the
fingerprint incidents of the host (<FPRULES>: 2026-12-13 targeted probing only = exploit-shaped, form (a): AIA-08, the
AIA-SEQ-fx feeder requests and 08w answered 500; AIA-07 / 09 / 10 no longer feed it) feeding the watch list
AIA-Fingerprinted (24 h after the last addition) read by "AIA-SEQ-fp High" (>= 2 distinct post-exploit steps + the watch
list): emulated as _seq.sequence_alerts with the fingerprint events, then the watch-list check at the completing step
(the latest fingerprint <= 24 h before it; else the host's alerts are recomputed without FINGERPRINT).
Not mirrored: incident-creation latency (the IIS log arrives 3-10 min late; the lab evaluates the whole scenario).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402
import _seq  # noqa: E402
from _framework import run_platform, ts  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-SEQ"
CONFIDENCE = "High"
VIA = ["edr", "web", "fw", "auth"]
TABLES = ["sysmon", "iis", "windows_system", "windows_defender", "fw_fortigate", "windows_security"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-SEQ)"
RULES = ["AIA-SEQ"]
STEPRULES = r'^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-[we][A-Z]+) '
EDRSTEPRULES = r'^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-e[A-Z]+) '
NETRULES = r'^AIA-14[cspfal] '
EDRNETRULES = r'^AIA-14[cspl] '
FPRULES = r'^AIA-(08|SEQ-fx) '     # 2026-12-13 (targeted probing only): exploit-shaped feeders, form (a) only
FPWATCH = 86400
RULE_TEXT = ['`<NETRULES>` = `%s`' % NETRULES, '`<EDRNETRULES>` = `%s`' % EDRNETRULES,
             '`<FPRULES>` = `%s`' % FPRULES, '`ruleName REGEXP "^AIA-08w " AND httpStatusCode =\n500`',
             "**expires 24 h after the last addition**", "`AIA-SEQ-fp High: fingerprinted host + 2 distinct steps in 60 min`",
             "**`COUNT(DISTINCT aiaStep) >= 2`** **AND `hostName IN Watchlist:AIA-Fingerprinted`**",
             "| SubPattern `Edr` | as `AIA-SEQ` (a FINGERPRINT never satisfies it) |",
             "every sub-pattern groups by `hostName` (the CMDB full name) and the relationship joins on it",
             '( ruleName REGEXP "<STEPRULES>" OR ruleName REGEXP "<NETRULES>" )',
             '( ruleName REGEXP "<EDRSTEPRULES>" OR ruleName REGEXP "<EDRNETRULES>" )',
             "**2026-12-13 (design decision A: no fixed time buckets may split or merge a host's events): those shifted copies are fixed buckets, so they are ALERT-ONLY APPROXIMATION copies**",
             '| `AIA-SEQ-wNETRECON Step` | NETRECON | command `<STEP:NETRECON>` only']
FX_NAME = "`AIA-SEQ-fx Feed: exploit-shaped probe of a server (FINGERPRINT watch-list feeder)`"
FX_FILTER = ('| SubPattern `Probe` | `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<EXPLOITSHAPE>" OR uriQuery REGEXP '
             '"<EXPLOITSHAPE>" ) AND ( NOT httpStatusCode IN (200, 500) OR ( httpStatusCode = 500 AND NOT uriStem REGEXP '
             '"<EXECW>" AND NOT uriQuery REGEXP "<EXECW>" AND NOT uriStem REGEXP "<SECRETW>" AND NOT uriQuery REGEXP '
             '"<SECRETW>" ) ) <NOT_ALLOW>`')
RULE_TEXT += [FX_NAME, FX_FILTER, "| Action | add `hostName` to watch list `AIA-Fingerprinted` |",
              "| Aggregate / group by | `COUNT(*) >= 1` / `hostName` (the IIS reporting device) |",
              "FortiSIEM uses\n(a) only (`FP_MAX_SERVERS` not applicable)", "EXPLOITSHAPE " + F.EXPLOITSHAPE]
RULE_TEXT += ['`<STEPRULES>` = `%s`' % STEPRULES, '`<EDRSTEPRULES>` = `%s`' % EDRSTEPRULES,
             "**`COUNT(DISTINCT aiaStep) >= 3`**", "| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` |",
             "| Time window | **3600 s, sliding**", "`AIA-SEQ High: 3 distinct steps on one host in 60 min`",
             "incident attribute `hostName` = the **reporting device** (`reptDevName`",
             "short name that matches more than one CMDB device (`web01.a.example`, `web01.b.example`) or none does **not** resolve,",
             "The former 7200-s late-catch copy is withdrawn",
             '`<WEBSTEPREQ>` = a **code-ran** request: `eventType REGEXP "^IIS-Web-" AND\nhttpStatusCode IN (200, 500) AND ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" OR ( uriStem REGEXP\n"<SCRIPTPAGE>" AND ( uriQuery REGEXP "<CMDPARAM>" OR httpCmdHeader REGEXP "<HDRCMD>" ) ) ) <NOT_ALLOW>`',
             '| `AIA-SEQ-wKEY Step` | KEY | command `<STEP:KEY>`, or code `<SECRETW>` |',
             '| `AIA-SEQ-wDOWNLOAD Step` | DOWNLOAD | command `<STEP:DOWNLOAD>`, or code `<WS_DLCODE>` AND NOT code `<WS_WRITE>` |',
             '| `AIA-SEQ-wDECODE Step` | DECODE | command `<STEP:DECODE>` only',
             '| `AIA-SEQ-wWRITE Step` | WRITE | command `<STEP:WRITE>`, or code `<WS_WRITE>` |',
             '| `AIA-SEQ-wRECON Step` | RECON | command `<STEP:RECON>`, or code `<WS_RECON>` |',
             '| `AIA-SEQ-wVERIFY Step` | VERIFY | command `<STEP:VERIFY>`, or code answered 200 with `NOT <EXECW>`, `NOT <SECRETW>`, `NOT <WS_FILEREAD>` (the AIA-08w shape) |',
             'is classified with the\n  **host step filters** `<STEP:X>`',
             F.WS_DLCODE, F.WS_WRITE, F.WS_RECON, F.WS_FILEREAD, F.EXECW, F.WS_EXEC, F.WS_PARAM, F.HDRCMD, F.CODE, F.SECRETW, F.SCRIPTPAGE, F.CMDPARAM]
SHARED_TEXT = ["EXPLOITSHAPE " + F.EXPLOITSHAPE, F.WS_DLCODE, F.WS_WRITE, F.WS_RECON, F.WS_FILEREAD, F.EXECW, F.WS_EXEC, F.WS_PARAM, F.HDRCMD, F.CODE, F.SECRETW, F.SCRIPTPAGE,
               F.CMDPARAM]

EMU_ONLY = {"FPWATCH": "the 24-h watch-list expiry of AIA-Fingerprinted ('expires 24 h after the last addition', RULE_TEXT)"}


def resolver(tables, ctx):
    """review 9 (host identity): CMDB full names = the inventory full names + the endpoints' own full names (Sysmon
    Computer); a short reporting-device name resolves only when exactly one full name carries it."""
    return _seq.identity_resolver(getattr(ctx, "inventory_names", ()), {e.get("hostFull") for e in F.events(tables, ctx)
                                                                         if e.get("eventType", "").startswith("Win-Sysmon")})


def step_events(tables, ctx):
    ev = []
    res = resolver(tables, ctx)
    for a in run_platform(PLATFORM, tables, ctx, only={"AIA-01", "AIA-02", "AIA-03", "AIA-04", "AIA-06", "AIA-14"}):
        title = (a.get("title") or "") + " "
        if not (a.get("step") and a.get("host")):
            continue
        if re.search(STEPRULES, title) and re.search(EDRSTEPRULES, title):
            ev.append({"host": a["host"], "t": ts(a.get("first_ts") or a["Timestamp"]), "step": a["step"], "via": "edr",
                       "ident": _seq.edr_ident(res, a.get("hostFull") or a["host"]),
                       "ev": title.split(":")[0]})
        elif re.search(NETRULES, title):
            # 2026-12-13 NETRECON: an Edr step only in its endpoint forms (<EDRNETRULES>); firewall / auth forms are not
            edr = bool(re.search(EDRNETRULES, title))
            ev.append({"host": a["host"], "t": ts(a["Timestamp"]), "step": a["step"], "via": "edr" if edr else a.get("via"),
                       "ident": _seq.edr_ident(res, a.get("hostFull") or a["host"]) if edr else res(a.get("hostFull") or a["host"]),
                       "ev": title.split(":")[0]})
    # 2026-12-13 FINGERPRINT: the fingerprint incidents of the host (reporting device / endpoint), any source; targeted
    # probing only - exploit-shaped feeders (form (a)): AIA-08, AIA-08w answered 500, AIA-SEQ-fx
    ev += fingerprint_events(tables, ctx, res)
    for e, s in F.web_steps(tables, ctx):
        if re.search(STEPRULES, "AIA-SEQ-w%s Step" % s):
            ev.append({"host": e["hostName"], "t": e["t"], "step": s, "via": "web", "src_ip": e.get("srcIpAddr"),
                       "ident": res(e.get("hostFull")),
                       "ev": "AIA-SEQ-w%s %s" % (s, (e.get("uriStem") or "")[:60])})
    return ev


def fx_events(tables, ctx):
    """AIA-SEQ-fx (watch-list feeder): IIS requests with <EXPLOITSHAPE> on the stem or query, not answered 200, and if
    answered 500 without exec / secret code (that code ran: a step or its read-back), allowlisted sources excluded."""
    out = []
    for e in F.events(tables, ctx):
        if not F.iis(e) or not (F.m(F.EXPLOITSHAPE, e["uriStem"]) or F.m(F.EXPLOITSHAPE, e["uriQuery"])):
            continue
        st = e["httpStatusCode"]
        ran = F.m(F.EXECW, e["uriStem"]) or F.m(F.EXECW, e["uriQuery"]) or F.m(F.SECRETW, e["uriStem"]) or \
            F.m(F.SECRETW, e["uriQuery"])
        if (st not in (200, 500) or (st == 500 and not ran)) and F.not_allow(ctx, e):
            out.append(e)
    return out


def fingerprint_events(tables, ctx, res, web_only=False):
    """FINGERPRINT events (all exploit-shaped, form (a)): the AIA-08 endpoint incidents (not with web_only: a FortiEDR
    district has no Sysmon), the AIA-08w incidents answered 500, and the AIA-SEQ-fx feeder requests."""
    ev = []
    for a in run_platform(PLATFORM, tables, ctx, only={"AIA-08"}):
        title = (a.get("title") or "") + " "
        fp = re.search(FPRULES, title) or (title.startswith("AIA-08w ") and "answered 500" in title)
        if fp and a.get("host") and not (web_only and a.get("via") == "edr"):
            ev.append({"host": a["host"], "t": ts(a["Timestamp"]), "step": "FINGERPRINT", "via": a.get("via") or "web",
                       "ident": res(a.get("hostFull") or a["host"]), "src_ip": a.get("src_ip"), "exploit": True,
                       "ev": title.split(":")[0]})
    for e in fx_events(tables, ctx):
        if re.search(FPRULES, "AIA-SEQ-fx Feed "):
            ev.append({"host": e["hostName"], "t": e["t"], "step": "FINGERPRINT", "via": "web", "ident": res(e.get("hostFull")),
                       "src_ip": e.get("srcIpAddr"), "exploit": True, "ev": "AIA-SEQ-fx %s" % (e.get("uriStem") or "")[:60]})
    return ev


def watchlist_sequences(evs, ctx):
    """_seq.sequence_alerts, then the AIA-Fingerprinted watch-list check at the completing step: the representative (the
    latest) fingerprint must lie within FPWATCH before it, else that host is recomputed without FINGERPRINT."""
    out = _seq.sequence_alerts(evs, ctx, require_edr=True)
    bad = {a["host"] for a in out if a.get("fingerprint_ts") and ts(a["Timestamp"]) - ts(a["fingerprint_ts"]) > FPWATCH}
    if bad:
        out = [a for a in out if a["host"] not in bad] + _seq.sequence_alerts(
            [e for e in evs if e["host"] in bad and e["step"] != "FINGERPRINT"], ctx, require_edr=True)
    return out


def detect(tables, ctx):
    out = watchlist_sequences(step_events(tables, ctx), ctx)
    for a in out:
        a["title"] = "AIA-SEQ High: %d distinct steps on %s (AIA-SEQ)" % (a["distinct"], a["host"])
        a["platform_note"] = "FortiSIEM notifies (AIA-High-Endpoint); containment is the EDR's own automation"
    return out
