"""LogScale query "AIA-SEQ High: three distinct steps on one host in a sliding 60 min" (crowdstrike/aia_logscale.md,
## AIA-SEQ), 2026-12-13 (SPEC "High = sequence").

Step events (one event = one step):
  * Falcon ProcessRollup2 with web-worker lineage (AIA-01 grandparent join): STEPCASE (building blocks; case{} order =
    SPEC precedence KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > RECON > VERIFY);
  * Falcon NewScriptWritten / WebScriptFileWritten matching the AIA-04a predicate in full (writer verified, web root,
    Temporary ASP.NET / App_Data / aspnet_client / work\\Catalina excluded): WRITE;
  * Falcon tamper kinds (the AIA-06 case{} tamper branches, no lineage): IMPAIR, counted only with another step of the
    same host in the 30 min before it (_seq.impair_anchored, ANCHOR = AIA-06's own 30-min anchor; the rule's
    `last_other` <= 1800000 ms inside the 60-min sliding window);
  * IIS rows logged BY the host (host.name = the server log folder; never the client Host header): WEBSTEP over the
    WEBSHELL rows (code-ran 200 / 500) and inline code answered 200, via "web".
Then _seq.sequence_alerts: sliding 60 min per host (design decision 2026-12-13, was 30; review 9: seq_host = the FULL name,
IIS short names only through the unique identity map, IMPAIR anchored before the count, shell content tracked as has_cmd),
distinct steps >= 3, >= 1 EDR step, once per host per 60 min (throttle). Not mirrored: the alert schedule (interval
5 min / window 70 min only delays
the alert; the lab reports the completing event's time) and IIS ingestion lag.
"""
import os
import re
import sys
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402
import _seq  # noqa: E402
import importlib.util  # noqa: E402

_here = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    spec = importlib.util.spec_from_file_location("aia_seq_" + name.replace("-", "_"), os.path.join(_here, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


A04 = _load("logscale_AIA-04")
A06 = _load("logscale_AIA-06")
A07, A08, A08W, A09, A10, A14 = (_load(n) for n in ("logscale_AIA-07", "logscale_AIA-08", "logscale_AIA-08w", "logscale_AIA-09",
                                                     "logscale_AIA-10", "logscale_AIA-14"))

PLATFORM = "logscale"
AIA = "AIA-SEQ"
CONFIDENCE = "High"
VIA = ["edr", "web", "fw", "auth"]
TABLES = ["falcon", "iis", "fw_fortigate"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-SEQ)"
RULES = ["AIA-SEQ"]
RULE_TEXT = ["| steps_60m >= 3 or (steps_60m >= 2 and fp_ok = 1)", "| edr_60m >= 1",
             "slidingTimeWindow([count(step, distinct=true, as=steps_60m), {via=\"edr\" | count(as=edr_60m)}",
             "span=60m), limit=max)",
             "{imp_host!=1 | max(@timestamp, as=last_other)}",
             "| imp_host!=1 or test(@timestamp - last_other <= 1800000)",
             "= the server that wrote the log; never the client `Host` header",
             "throttle 60 min per `seq_host`",
             # review 9: full-name identity, anchored IMPAIR before counting, newly eligible window ends, 95-min window
             'via="edr" MachineDomain=* | seq_host := lower(format("%s.%s", field=[ComputerName, MachineDomain])) ;',
             'via="edr" | seq_host := lower(format("edr:%s", field=[ComputerName])) ;',
             "host.name=/\\./ | seq_host := lower(host.name) ;",
             '* | seq_short := lower(host.name) | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=true) | seq_host := full ; }',
             "| groupBy([seq_host], function=slidingTimeWindow([{imp_host!=1 | max(@timestamp, as=last_other)}], span=30m), limit=max)\n| imp_host!=1 or test(@timestamp - last_other <= 1800000)",
             "| test(ing_60m >= now() - 300000)", "**window 95 min**",
             # 2026-12-13 (host kill chain): FINGERPRINT one step, 24 h before the window's first post-exploit step, joined
             # (never a stream row); NETRECON rows from AIA-14 (edr / fw / auth), the EDR requirement from Falcon rows only
             "min(@timestamp, as=first_60m)",
             "| groupBy([seq_host], function=slidingTimeWindow([count(step, distinct=true, as=steps_60m)",
             'array:filter(array="fp_ts[]", var="t", function={test(t >= first_60m - 86400000 and t <= @timestamp)}, asArray="fp_in[]")',
             '| fp_ok := if(array:length("fp_in[]") > 0, then=1, else=0)',
             '| join(query={$"AIA-FP rows"() | groupBy([fp_host], function=[collect([fp_ts], limit=500, as=fp_ts)])}, field=seq_host, key=fp_host, include=[fp_ts], mode=left, start=26h)',
             '| case { via=* ; #event_simpleName=* | via := "edr" ; * | via := "web" ; }',
             '| case { nr_host=* | seq_host := nr_host ; * ; }',
             '  or ($"AIA-14 rows"())          // 2026-12-13: the AIA-14 14n / 14s rows (step := "NETRECON", via "edr" / "fw" / "auth", seq_host := nr_host)',
             "| step!=*                                                          // WEBSTEP gave no step",
             "fp_src := attacker_ip | fp_srv := lower(coalesce([srv, host.name]))}",
             "| not (u=/" + L.CODESHAPE + "/i (http.response.status_code=200 or u=/" + L.EXECTOK + "|" + L.SECRETTOK + "/i))",
             # WEBSTEP (building blocks, shared definitions section)
             "u=/" + L.SECRETTOK + "/i | step := \"KEY\" ;", "cmd_step=* | step := cmd_step ;",
             "regex(\"" + L.WSTEP_EXEC + "\", field=u, strict=false)",
             "u=/" + L.WSTEP_DOWNLOAD + "/i u!=/" + L.WSTEP_WRITE + "/i | step := \"DOWNLOAD\" ;",
             "u=/" + L.WSTEP_WRITE + "/i | step := \"WRITE\" ;", "u=/" + L.WSTEP_RECON + "/i | step := \"RECON\" ;",
             "http.response.status_code=200 u!=/" + L.EXECTOK + "/i u!=/" + L.WSTEP_NOTVERIFY + "/i | step := \"VERIFY\" ;",
             "| case { cmdtxt=* | has_cmd := 1 ; * | has_cmd := 0 ; }", 'has_cmd=1 | step := "-" ;', 'in_code!=1 | step := "-" ;',
             # STEPCASE (shared definitions section)
             "| ParentBaseFileName!=/^(java|javaw)\\.exe$/i or JvmCommandLine=/" + L.JAVA_APPSERVER + "/",
             "CommandLine=/" + L.CREDKEY + "/i CommandLine!=/" + L.KEYLIT + "/i | step := \"KEY\" ;", "CommandLine=/" + L.STEP_PRIVESC + "/i | step := \"PRIVESC\" ;",
             "CommandLine=/" + L.STEP_PERSIST + "/i | step := \"PERSIST\" ;", "CommandLine=/" + L.STEP_IMPAIR + "/i | step := \"IMPAIR\" ;",
             "CommandLine=/" + L.STEP_DOWNLOAD + "/i | step := \"DOWNLOAD\" ;",
             "CommandLine=/" + L.STEP_DECODEVERB + "/i | step := \"DECODE\" ;",
             "FileName=/" + L.STEP_RECON_IMG + "/i | step := \"RECON\" ;", "CommandLine=/" + L.STEP_RECON + "/i | step := \"RECON\" ;",
             "FileName=/" + L.STEP_VERIFY_IMG + "/i | step := \"VERIFY\" ;", "CommandLine=/" + L.STEP_VERIFY + "/i | step := \"VERIFY\" ;",
             "FileName=/" + L.STEP_NETRECON_IMG + "/i | step := \"NETRECON\" ;", "CommandLine=/" + L.STEP_NETRECON + "/i | step := \"NETRECON\" ;"]
SHARED_TEXT = RULE_TEXT[RULE_TEXT.index("u=/" + L.SECRETTOK + "/i | step := \"KEY\" ;"):]
# 2026-12-13 (design decision: FINGERPRINT only for TARGETED probing): (a) exploit-shaped rows (fp_x), (b) narrow source (AIA-FP
# breadth <= FP_MAX_SERVERS distinct servers over the 26-h search)
FPX = r'”|“|＂|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current'
FP_CASE = ('| case { fp_kind="AIA-08" | fp_x := 1 ; u=/' + FPX + '/i | fp_x := 1 ; u=/' + L.CODESHAPE +
           '/i | fp_x := 1 ; * | fp_x := 0 ; }')
BR_PATH, BR_QUERY = A07.PATH, A07.QUERY
FP_BREADTH = ('| test(http.response.status_code >= 400 and http.response.status_code < 500) or url.path=/' + BR_PATH +
              '/i or url.query=/' + BR_QUERY + '/i or url.path=/' + L.LLMPATH + '/i or u=/' + L.CODESHAPE + '/i')
RULE_TEXT += [FP_CASE, '| fp_kind="AIA-08" or fp_rule=* or fp_x=1', FP_BREADTH,
              '| join(query={$"AIA-FP breadth"()}, field=[source.ip], key=[fp_bsrc], include=[fp_breadth], mode=left)',
              '| fp_x=1 or test(fp_breadth <= 2)                                  // FP_MAX_SERVERS (N)',
              '| fp_bsrv := lower(host.name)\n| groupBy([source.ip], function=count(fp_bsrv, distinct=true, as=fp_breadth), limit=max)',
              "**AIA-FP breadth** (saved search, run over the same **26 h**"]
FP_MAX_SERVERS = 2
FP_RANGE = 26 * 3600     # the 26-h search of AIA-FP rows / AIA-FP breadth (the breadth range, ending at the run)
RFPX = L.ls_regex(FPX, re.I)
RBP, RBQ, RLLM = L.ls_regex(BR_PATH, re.I), L.ls_regex(BR_QUERY, re.I), L.ls_regex(L.LLMPATH, re.I)
WINDOW, NEED, ANCHOR, FP_LOOKBACK = 3600, 3, 1800, 86400
RCODE = L.ls_regex(L.CODESHAPE, re.I)
RRAN = L.ls_regex(L.EXECTOK + "|" + L.SECRETTOK, re.I)
EMU_ONLY = {"WINDOW": "the 60-min span (span=60m, drift-checked) passed to _seq.sequence_alerts",
            "NEED": "the >= 3 distinct-step threshold (| steps_60m >= 3, drift-checked) passed to _seq.sequence_alerts",
            "ANCHOR": "the IMPAIR anchor (last_other <= 1800000 ms, drift-checked) passed to _seq.impair_anchored",
            "FP_LOOKBACK": "the 24-h FINGERPRINT lookback (first_60m - 86400000, drift-checked) passed to _seq.sequence_alerts",
            "FP_MAX_SERVERS": "the narrow-source tunable N (test(fp_breadth <= 2) // FP_MAX_SERVERS (N), drift-checked)",
            "FP_RANGE": "the 26-h search of AIA-FP rows / AIA-FP breadth (start=26h, drift-checked) - the breadth range"}


def _web_rows(tables):
    """IIS rows with the WEBSHELL flags (_ws) and the decoded base64 values (_dec) WEBSTEP reads."""
    ws = {(r["@t"], r["source.ip"], r["url.path"], r["url.query"]): r for r in L.webshell_rows(tables)}
    rb = L.ls_regex(L.B64PARAM.replace("(?<", "(?P<"), re.I)
    rh = L.ls_regex(L.HDRB64.replace("(?<", "(?P<"))
    out = []
    for r in L.iis(tables):
        x = dict(r)
        x["_ws"] = ws.get((r["@t"], r["source.ip"], r["url.path"], r["url.query"]))
        dec = []
        m = rb.search(r["url.query"])
        if m:
            dec.append(L.b64dec(unquote(m.group("b64p"))))
        dec += [L.b64dec(v) for v in r["hdr"].values() if rh.search(v)]
        x["_dec"] = [d for d in dec if d]
        out.append(x)
    return out


def step_events(tables, ctx):
    evs = []
    # review 9 (host identity): full names - Falcon ComputerName.MachineDomain, IIS host.name when full, else the unique
    # identity map (inventory full names + Falcon full names); an ambiguous / unknown short IIS name never joins
    def edr_id(e):
        cn, dom = (e.get("ComputerName") or "").lower(), (e.get("MachineDomain") or "").lower()
        return "%s.%s" % (cn, dom) if dom else "edr:" + cn
    res = _seq.identity_resolver(getattr(ctx, "inventory_names", ()),
                                 {edr_id(e) for e in L.falcon(tables) if e.get("MachineDomain")})
    for e in L.falcon(tables, "ProcessRollup2"):
        if e.get("event_platform") != "Win" or not L.worker_lineage(tables, e):
            continue
        st = L.process_step(e)
        if st:
            evs.append({"host": L.host_key(e.get("ComputerName")), "t": e["@t"], "step": st, "via": "edr", "ident": edr_id(e),
                        "ev": "%s: %s" % (e.get("FileName"), (e.get("CommandLine") or "")[:100])})
    for a in A04.detect(tables, ctx):          # the AIA-04a page-write predicate in full (file events)
        if a["summary"].startswith("04a "):
            fe = a.get("_event") or {}
            evs.append({"host": a["host"], "t": L.ts(a["Timestamp"]), "step": "WRITE", "via": "edr", "ev": a["summary"],
                        "ident": edr_id(fe) if fe else _seq.edr_ident(res, a["host"])})
    imp = []
    for e in L.falcon(tables):
        if e.get("event_platform") != "Win" or e.get("event_simpleName") not in (
                "ProcessRollup2", "DriverLoad", "ServiceStarted", "ModifyServiceBinary"):
            continue
        if A06.kind(e, tables) == "tamper":
            imp.append({"host": L.host_key(e.get("ComputerName")), "t": e["@t"], "step": "IMPAIR", "via": "edr", "ident": edr_id(e),
                        "ev": "tamper: %s" % (e.get("CommandLine") or e.get("ImageFileName") or "")[:100]})
    web = _web_rows(tables)
    wstep = {}
    for r in web:
        st = L.web_step(r)
        wstep[(r["@t"], r["source.ip"], r["url.path"], r["url.query"])] = st
        if st:
            hn = (r["host.name"] or "").lower()
            evs.append({"host": L.host_key(r["host.name"]), "t": r["@t"], "step": st, "via": "web",
                        "ident": hn if "." in hn else res(hn),
                        "ev": "%s %s?%s" % (r["http.response.status_code"], r["upath"][:60], r["uquery"][:60]),
                        "src_ip": r["source.ip"]})
    # host-scoped impairment: only with another step of the host in the 30 min before (ANCHOR; a lineage tamper command is
    # already in evs through STEPCASE; drop its duplicate tamper row)
    seen = {(x["ident"], x["t"]) for x in evs}
    evs += [x for x in _seq.impair_anchored(evs, imp, ANCHOR) if (x["ident"], x["t"]) not in seen]
    # 2026-12-13 NETRECON: the AIA-14 14n / 14s rows (edr / fw / auth; the command form is already a STEPCASE row above)
    evs += [x for x in A14.step_events(tables, ctx, res) if x.get("form") != "14c"]
    # 2026-12-13 FINGERPRINT (FPROWS): requests of a fingerprint detection of that source on that host that WEBSTEP gave
    # no step, plus the AIA-08 Falcon rows; keyed by the logging server; one step in _seq (24-h lookback, never EDR, never
    # a window end)
    pairs = set()
    for mod in (A07, A08W, A09, A10):
        for a in mod.detect(tables, ctx):
            pairs.add((a.get("src_ip"), (a.get("host_raw") or "").lower()))
    for r in web:
        k = (r["@t"], r["source.ip"], r["url.path"], r["url.query"])
        fp_x = bool(RFPX.search(r["u"]) or RCODE.search(r["u"]))      # 2026-12-13 (a) exploit-shaped: counts without a detection
        if wstep.get(k) or ((r["source.ip"], (r["host.name"] or "").lower()) not in pairs and not fp_x):
            continue
        if RCODE.search(r["u"]) and (r["http.response.status_code"] == 200 or RRAN.search(r["u"])):
            continue      # code that ran (200, or 500 with an exec / secret token): a step or its read-back tail
        hn = (r["host.name"] or "").lower()
        evs.append({"host": L.host_key(r["host.name"]), "t": r["@t"], "step": "FINGERPRINT", "via": "web",
                    "ident": hn if "." in hn else res(hn), "src_ip": r["source.ip"], "exploit": fp_x,
                    "ev": "fp %s %s" % (r["http.response.status_code"], r["upath"][:80])})
    for e, k in A08.reached(tables):
        evs.append({"host": L.host_key(e.get("ComputerName")), "t": e["@t"], "step": "FINGERPRINT", "via": "edr",
                    "ident": edr_id(e), "exploit": True, "ev": "fp AIA-08 %s" % k})
    return evs


def fp_filter(tables):
    """AIA-FP breadth: per source.ip, the distinct lower(host.name) of its 4xx / probe-shaped IIS rows over the 26-h search
    ending at the run (emulated: the run at the completing step) - a superset of the 24-h lookback window."""
    probes = []
    for r in L.iis(tables):
        st = r["http.response.status_code"]
        if (st is not None and 400 <= st < 500) or RBP.search(r["url.path"]) or RBQ.search(r["url.query"]) or \
                RLLM.search(r["url.path"]) or RCODE.search(r["u"]):
            probes.append({"src": r["source.ip"], "srv": (r["host.name"] or "").lower(), "t": r["@t"]})
    return _seq.fp_targeted(probes, max_servers=FP_MAX_SERVERS, span=lambda first, end: (end - FP_RANGE, end))


def detect(tables, ctx):
    out = _seq.sequence_alerts(step_events(tables, ctx), ctx, window=WINDOW, need=NEED, title_prefix="AIA-SEQ",
                               fp_lookback=FP_LOOKBACK, fp_ok=fp_filter(tables))
    for a in out:
        a["evidence"] = "endpoint"
        a["host_raw"] = a["host"]
    return out
