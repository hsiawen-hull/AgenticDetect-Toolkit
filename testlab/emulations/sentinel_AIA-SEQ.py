"""Sentinel scheduled rule AIA-SEQ (microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml, every 15 min, 105-min step lookback):
SPEC "High = sequence" (design decision 2026-12-13) - >= 3 DISTINCT steps on one host in a sliding 60 min (was 30), >= 1 EDR
step.

Mirrors:
  ProcSteps  DeviceProcessEvents, web-worker lineage, compiler / where-dotnet exclusions (AIA-02 worker_child), one step
             per event by the case() precedence; DECODE / WRITE from the AIA-04b page-destination predicate (reused:
             sentinel_AIA-04b.hit), VERIFY incl. the AIA-01 MARKER.
  FileSteps  the AIA-04a predicate (sentinel_AIA-04a.hit) minus writers whose own command line is DECODE / DOWNLOAD.
  WebSteps   W3CIISLog 200/500 rows (whole scenario = the lookback), shared AIA-03w / AIA-05 fields and regexes
             (_sentinel.Q_*), one step per request, host = Computer short name (never csHost).
  ImpairHost the AIA-06 impairment branches (sentinel_AIA-06.impair_events), anchored by another step of the host in the
             30 min before (_seq.impair_anchored, ANCHOR = AIA-06's own 30-min anchor; not the sequence window).
  Window     _seq.sequence_alerts(dedupe=WINDOW): review 9 - once per host per ROLLING 60 min (the rule reports newly
             eligible window ends only and suppresses ends within 60 min of the host's last AIA-SEQ alert).
  Identity   review 9: the full host name; a short name only through the unique IdentityMap (inventory + DeviceInfo),
             else unresolved (web steps dropped, EDR steps keyed "edr:<name>"). One event = one step across branches
             (ReportId anti-join, writer precedence); a web shell DECODE needs the parsed page destination.
Not mirrored: the 15-min schedule and ingestion delay (the scenario is one lookback); dcount() HLL (exact here).
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _framework import host_key, kql_regex, ts  # noqa: E402
import _kql  # noqa: E402
import _seq  # noqa: E402
import _sentinel as S  # noqa: E402


def _load(name):
    spec = importlib.util.spec_from_file_location("aia_seq_dep_" + name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


E02, E04A, E04B, E06 = (_load(n) for n in ("sentinel_AIA-02", "sentinel_AIA-04a", "sentinel_AIA-04b", "sentinel_AIA-06"))

PLATFORM = "sentinel"
AIA = "AIA-SEQ"
CONFIDENCE = "High"
VIA = ["edr", "web", "fw", "auth"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents", "DeviceEvents", "W3CIISLog", "DeviceNetworkEvents", "CommonSecurityLog",
          "SecurityEvent", "DeviceInfo"]
# 2026-12-13 (Sentinel 10,000-character query limit): the rule + the saved workspace functions it calls; every literal is
# checked in the query: blocks of these files (comments live in the file headers and never bind)
FUNCS = ("AIA_SEQ_ProcSteps", "AIA_SEQ_FileSteps", "AIA_SEQ_WebStepsAll", "AIA_SEQ_FpSteps", "AIA_SEQ_ImpairHost",
         "AIA_NetRecon", "AIA_IdentityMap")
RULE_REF = "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml + " + " + ".join("microsoft/sentinel/functions/%s.yaml" % f for f in FUNCS)
RULES = ["AIA-SEQ"]
WEB_DL = r'(?i)DownloadString|DownloadData|HttpWebRequest|WebRequest\.Create'
WEB_WRITE = r'(?i)File\.(WriteAllBytes|WriteAllText|AppendAllText)|StreamWriter|\.SaveAs\(|DownloadFile\('
WEB_RECON = r'(?i)MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories)'
WEB_INCMD = r'(?i)Process\.Start|ProcessStartInfo|\.Exec\('
WEB_DECODE = r'certutil(\.exe)?\b.*[-/]decode(hex)?\b|base64\s+(-d|--decode)'
# 2026-12-13 FINGERPRINT predicates (the AIA-07 shapes, AIA-08w code shape, AIA-10 paths, AIA-09 sweep), verbatim
FP_DIR1 = r'["\x{201C}\x{201D}\x{FF02}]\s*,\s*(\d+|&[HhOo][0-9A-Fa-f]+)\s*\)'
FP_DIR2 = r'(%E2%80%9[CDcd]|%EF%BC%82)[^ ]*,\s*\d+\s*\)'
# 2026-12-13 (design decision: targeted probing only): the AIA-07 markers split into the exploit-shaped code / web-shell markers
# (CodeMark07) and the enumeration markers (Enum07: .NET build paths)
FP_MARKERS_TEXT = 'CodeMark07 = Row has_any ("Shared+Sub", "Shared Sub", "#If+P", "#Const+P", "End+Sub", "HttpContext.Current", "X-Marker", "WScript.Shell"),'
FP_CODEMARK = ("Shared+Sub", "Shared Sub", "#If+P", "#Const+P", "End+Sub", "HttpContext.Current", "X-Marker", "WScript.Shell")
FP_ENUM_TEXT = 'Enum07 = Row has_any ("WinSxS", "aspnet_webadmin")'
FP_ENUMMARK = ("WinSxS", "aspnet_webadmin")
FP_TRAV = r'(?i)(\.\.(/|\\|%2f|%5c)|%2e%2e|%252e|%c0%ae|\.\.;/|/\.\.\./|/\.\.\+/|/\.\. /)'
FP_BENUM = r'(?i)/aspnet_client/system_web/\d+_\d+_\d+'
FP_BUILD = r'_4\.0\.(\d{4,5}\.\d{1,4})_'
FP_LLM = r'(?i)^/(v1/(models|chat/completions|completions|messages|embeddings|responses)|api/(chat|generate|tags|embeddings|show|pull|ps)|ollama/|v1beta/models|\.well-known/ai-plugin\.json|openai/deployments/)'
FP_TEXT = [FP_DIR1, FP_DIR2, FP_MARKERS_TEXT, FP_TRAV, FP_BENUM, FP_BUILD, FP_LLM,
           "let FpLookback = Lookback + 24h;", "| where TimeGenerated > ago(FpLookback) and scStatus in (200, 500)",
           "let WebSteps = WebStepsAll | where TimeGenerated > ago(Lookback);",
           "Code08 = strcat(Row, \" \", url_decode(replace_string(Row, \"+\", \" \"))) matches regex CodeShape or csUriStem matches regex Directive,",
           "| where scStatus between (400 .. 499) | project HostKey, cIP, TimeGenerated, csUriStem;",
           "| join kind=inner (Fx | project HostKey, cIP, T2 = TimeGenerated, Stem2 = csUriStem) on HostKey, cIP",
           "| where SweepPaths >= 50", "| where not(RanTok)",
           "RanTok = strcat(Row, \" \", url_decode(replace_string(Row, \"+\", \" \"))) matches regex ExecTok or strcat(Row, \" \", url_decode(replace_string(Row, \"+\", \" \"))) matches regex SecretTok,",
           "| where Shape07 or Code08 or (Llm10 and tostring(split(HostKey, \".\")[0]) !in (LLMHosts)) or coalesce(Sweep, false)",
           "| join kind=leftanti (WebStepsAll | project HostKey, TimeGenerated, Evidence) on HostKey, TimeGenerated, Evidence",
           "| extend HostKey = iff(Name contains \".\", Name, Resolved), Evidence = strcat(cIP, \" \", Row)",
           "| join kind=leftouter (FpSteps | summarize FpTimes = make_list(TimeGenerated, 10000) by HostKey) on HostKey",
           "| mv-apply Fp = FpTimes to typeof(datetime) on (where Fp between ((FirstStepTime - 24h) .. TimeGenerated) | summarize FpN = count(), FpLast = max(Fp))",
           "| extend StepCount = PostCount + iff(FpN > 0, 1, 0), StepList = iff(FpN > 0, set_union(StepList, dynamic([\"FINGERPRINT\"])), StepList)",
           "| summarize PostCount = dcount(S2), StepList = make_set(S2), EdrSteps = countif(V2 == \"edr\"), FirstStepTime = min(T2),",
           "  let Core = union ProcSteps, FileSteps, WebSteps, NetRecon;",
           # 2026-12-13: the function calls and the identity window (= the rule's queryPeriod 26h)
           "  let ProcSteps = AIA_SEQ_ProcSteps;", "  let FileSteps = AIA_SEQ_FileSteps;",
           "  let WebStepsAll = AIA_SEQ_WebStepsAll;", "  let FpSteps = AIA_SEQ_FpSteps;", "  let ImpairHost = AIA_SEQ_ImpairHost;",
           "  let NetRecon = AIA_NetRecon(26h);", "  let IdentityMap = AIA_IdentityMap(26h);",
           "  let IdentityMap = AIA_IdentityMap(idwindow);", "  union NetBurst, Spray",
           "(DeviceInfo | where TimeGenerated > ago(idwindow) | project Full = tolower(DeviceName))",
           # 2026-12-13 (design decision: FINGERPRINT only for TARGETED probing): (a) exploit-shaped, (b) narrow source <= N servers
           FP_ENUM_TEXT, "let FpMaxServers = 2;",
           "| extend Shape07 = Directive07 or CodeMark07 or Enum07, Exploit = Directive07 or CodeMark07 or Code08",
           "| where Exploit or coalesce(FpServers, 0) between (1 .. FpMaxServers)",
           "| join kind=leftouter FpBreadth on cIP",
           "| where Shape07 or Code08 or Llm10 or scStatus between (400 .. 499)",
           "| summarize FpServers = array_length(make_set(iff(isnotempty(HostKey), HostKey, Name), 1000)) by cIP;",
           "let FpBase = FpAll | where isnotempty(HostKey);",
           "| where TimeGenerated > ago(FpLookback)\n  | extend Ing = ingestion_time(), Row = strcat(csUriStem, \"?\", csUriQuery)"]
RULE_TEXT = FP_TEXT + S.NET_RULE_TEXT + [
    "  let Steps = union Core, ImpairSteps;",
    'Fn matches regex @"' + _kql.STEP_NETRECON_FN + '" or Cmd matches regex @"' + _kql.STEP_NETRECON_CMD + '", "NETRECON",',
    'CmdText matches regex @"' + _kql.STEP_NETRECON_CMD + '", "NETRECON",', WEB_INCMD, _kql.STEP_KEY, _kql.KEY_LITERAL,
    'case(CmdText matches regex @"' + _kql.STEP_KEY + '" and not(CmdText matches regex @"' + _kql.KEY_LITERAL + '"), "KEY",',
    'case(Cmd matches regex @"' + _kql.STEP_KEY + '" and not(Cmd matches regex @"' + _kql.KEY_LITERAL + '"), "KEY",', _kql.STEP_PRIVESC, _kql.STEP_PRIVESC_FN, _kql.SPERSIST, _kql.STEP_IMPAIR_CMD, _kql.SDL,
             _kql.STEP_DECODE_VERB, _kql.STEP_NETRECON_FN, _kql.STEP_NETRECON_CMD, _kql.STEP_RECON_FN, _kql.STEP_RECON_CMD, _kql.STEP_VERIFY_FN, _kql.STEP_VERIFY_CMD,
             _kql.MARKER, E04B.DEST, E04B.CERTUTIL, E04B.DECODE, E04B.WRITE, E04B.CERT_IMG, WEB_DL, WEB_WRITE, WEB_RECON,
             WEB_DECODE, S.Q_SCRIPT, S.Q_EXEC, S.Q_CODESHAPE, S.Q_DIRECTIVE, S.Q_SECRET, S.Q_CMDTOK, S.Q_B64PARAM, S.Q_DECODEDCMD] + \
    [x for x in E04A.RULE_TEXT if not x.startswith(('| extend AIA_ID', '| extend AIA_Title')) and x not in S.PILOT_ALL] + [
    E06.TAMPER, E06.KILLER, E06.TEMPDIR, E06.VULNDRV, E06.AVKILL,
    '| where not(tolower(InitiatingProcessCommandLine) matches regex @"' + _kql.STEP_DECODE_VERB +
    '" or tolower(InitiatingProcessCommandLine) matches regex @"' + _kql.SDL + '")',
    '| project TimeGenerated, HostKey = iff(Name contains ".", Name, Resolved), Step, Via = "web", Evidence = strcat(cIP, " ", Req), Ing = ingestion_time()',
    '| where isnotempty(HostKey);',
    'HostKey = iff(Name contains ".", Name, iff(isnotempty(Resolved), Resolved, strcat("edr:", Name)))',
    '| where array_length(Fulls) == 1',
    '| lookup kind=leftouter IdentityMap on $left.Name == $right.Short',
    '| join kind=leftanti (ProcSteps | project DeviceId, ReportId) on DeviceId, ReportId',
    _kql.WRITER_ABOVE,
    'let WebPageDest = @"' + E04B.DEST + '";',
    # v0.1.2-test: the page destination may sit under an AIA_Config WebRoot (configured root replaced by \\wwwroot\\ in
    # the lower-cased text, _sentinel.rooted_search); ProcSteps keeps the AIA-04b deployment exclusions (AIA_Config)
    'PageDest, "DECODE",',
    '| mv-apply R = WebRoots to typeof(string) on (summarize PageDest = countif((IsCmd or InCodeCmd) and CmdText matches regex WebDecode and ' + S.ROOTED_CMDTEXT + ' matches regex WebPageDest) > 0)',
    '| mv-apply R = WebRoots to typeof(string) on (summarize IsPage = countif(PageCand and ' + S.ROOTED_CMD + ' matches regex @"' + E04B.DEST + '") > 0)',
    S.DEPLOY_WHERE.replace("| where ", "| extend IsPage = IsPage and "), S.DEPLOY_TOOLS, S.DEPLOY_FOLDERS, S.DCMD, S.DEPLOY_APPLY, S.INTERNAL_NETS] + S.CFG_TEXT + [
    '| where WindowIngested > ago(15m)',
    '| summarize arg_min(TimeGenerated, *) by HostKey\n  | join kind=leftouter (SecurityAlert',
    '| extend Name = tolower(Computer)',
    '| where isnull(LastSeqEnd) or TimeGenerated >= LastSeqEnd + 60m',
    '| where AT between ((TimeGenerated - 30m) .. TimeGenerated)',
    '| where T2 between ((TimeGenerated - 60m) .. TimeGenerated)',
    '| where StepCount >= 3 and EdrSteps >= 1',
    '| extend AIA_ID = "AIA-SEQ", Confidence = "High", AgentScore = tostring(40), AIA_Mode = Mode, BlockOK = false, AttackerIP = ""',
    'IsPage and Cmd matches regex @"' + _kql.STEP_DECODE_VERB + '", "DECODE",',
    "                       IsPage, \"WRITE\",",
    '| extend HostStep = iff(IsCmd or InCodeCmd, case(',
    'Code and not(InCodeCmd) and ReqText matches regex SecretTok, "KEY",',
    'Code and not(InCodeCmd) and ReqText matches regex WebDl and not(ReqText matches regex WebWrite), "DOWNLOAD",',
    'Code and scStatus == 200 and not(ReqText matches regex ExecTok), "VERIFY", "")',
    '| extend CmdText = tolower(strcat(" ", replace_string(url_decode(replace_string(csUriQuery, "+", " ")), "=", " "), " ", B64Decoded, iff(InCodeCmd, strcat(" ", url_decode(replace_string(Req, "+", " "))), "")))']
EMU_ONLY = {"FP_LOOKBACK": "24h in the rule's (FirstStepTime - 24h) (RULE_TEXT); _seq.FP_LOOKBACK",
            "FP_MAX_SERVERS": "the narrow-source tunable N (let FpMaxServers = 2;, RULE_TEXT)",
            "FP_READ": "the fingerprint read FpLookback = Lookback + 24h (RULE_TEXT: let FpLookback = Lookback + 24h;) - the breadth range",
            "FP_SWEEP_WINDOW": "5m in the rule's Sweep09 T2 between ((TimeGenerated - 5m) .. TimeGenerated) (shared NET text)",
            "WINDOW": "60m in the rule's T2 between ((TimeGenerated - 60m) .. TimeGenerated) (RULE_TEXT); _seq.WINDOW",
            "ANCHOR": "30m in the rule's AT between ((TimeGenerated - 30m) .. TimeGenerated) (RULE_TEXT); _seq.ANCHOR"}
WINDOW = 3600
ANCHOR = 1800
FP_LOOKBACK = 86400
FP_SWEEP_WINDOW = 300
FP_MAX_SERVERS = 2
FP_READ = 105 * 60 + 86400    # FpLookback = Lookback (105m) + 24h: the whole fingerprint read, ending at the run
RFP = {k: kql_regex(v) for k, v in (("dir1", FP_DIR1), ("dir2", FP_DIR2), ("trav", FP_TRAV), ("benum", FP_BENUM),
                                    ("build", FP_BUILD), ("llm", FP_LLM))}
X = _kql._SRX
RWDL, RWWR, RWRE, RWDEC, RINCMD = (kql_regex(x) for x in (WEB_DL, WEB_WRITE, WEB_RECON, WEB_DECODE, WEB_INCMD))
Q = S._QR


def proc_step(r, ctx=None):
    cmd, raw, fn = (r.get("ProcessCommandLine") or "").lower(), r.get("ProcessCommandLine") or "", (r.get("FileName") or "").lower()
    if X["key"].search(cmd) and not X["key_lit"].search(cmd):     # review 10: never a literal
        return "KEY"
    if X["privesc"].search(cmd) or X["privesc_fn"].search(fn):
        return "PRIVESC"
    if X["persist"].search(cmd):
        return "PERSIST"
    if X["impair"].search(cmd):
        return "IMPAIR"
    if X["dl"].search(cmd):
        return "DOWNLOAD"
    page = E04B.hit(r, ctx)
    if page and X["decode_verb"].search(cmd):
        return "DECODE"
    if page:
        return "WRITE"
    if X["netrecon_fn"].search(fn) or X["netrecon"].search(cmd):
        return "NETRECON"
    if X["recon_fn"].search(fn) or X["recon"].search(cmd):
        return "RECON"
    if X["verify_fn"].search(fn) or X["verify"].search(cmd) or _kql._MARKER_RX.search(raw):
        return "VERIFY"
    return None


def web_step(r, ctx=None):
    if r["_status"] not in (200, 500):
        return None
    stem, q = r.get("csUriStem") or "", r.get("csUriQuery") or ""
    q = "" if q == "-" else q
    req = "%s?%s" % (stem, q)
    text = req + " " + S.url_decode_plus(req)
    code = bool(Q["code"].search(text) or Q["dir"].search(stem))
    m = Q["b64"].search(q)
    dec = S.b64_decode_tostring(S.url_decode(m.group(1))) if m else ""
    is_cmd = (bool(Q["script"].search(stem)) and bool(Q["cmd"].search(S.url_decode_plus(q)))) or \
        (bool(Q["script"].search(stem)) and bool(dec) and bool(Q["dec"].search(dec)))
    in_code_cmd = code and bool(RINCMD.search(text))
    cmd_text = (" " + S.url_decode_plus(q).replace("=", " ") + " " + dec +
                ((" " + S.url_decode_plus(req)) if in_code_cmd else "")).lower()
    if is_cmd or in_code_cmd:      # a command handed to a shell: the HOST step predicates, host precedence
        for name, rx in (("KEY", X["key"]), ("PRIVESC", X["privesc"]), ("PERSIST", X["persist"]), ("IMPAIR", X["impair"]),
                         ("DOWNLOAD", X["dl"]), ("DECODE", RWDEC), ("NETRECON", X["netrecon"]), ("RECON", X["recon"]), ("VERIFY", X["verify"])):
            # review 9: a shell DECODE counts only into a page (the AIA-04b parsed destination, WebPageDest)
            # review 10: KEY never on an output-only literal (CmdText KEY_LITERAL)
            if name == "KEY" and X["key_lit"].search(cmd_text):
                continue
            if rx.search(cmd_text) and (name != "DECODE" or S.rooted_search(cmd_text, S.web_roots(ctx), E04B.RWR)):
                return name
    if code and not in_code_cmd and Q["secret"].search(text):     # 200 or 500: a 500 still ran the code
        return "KEY"
    if code and not in_code_cmd and RWDL.search(text) and not RWWR.search(text):
        return "DOWNLOAD"
    if code and not in_code_cmd and RWWR.search(text):
        return "WRITE"
    if code and not in_code_cmd and RWRE.search(text):
        return "RECON"
    if code and r["_status"] == 200 and not Q["exec"].search(text):     # the AIA-08w shape: the marker probe
        return "VERIFY"
    return None


ID_WINDOW = 26 * 3600     # AIA_IdentityMap(26h): DeviceInfo inside the rule's queryPeriod (26h) only


def resolver(tables, ctx):
    """IdentityMap: AIA_AssetClass full names + DeviceInfo names; a short name resolves only when unique (review 9).
    2026-12-13: AIA_IdentityMap(26h) - only the DeviceInfo rows the run can see (its 26-h queryPeriod; was modelled as every
    DeviceInfo row, the rule text said 14d): resolve(name, t)."""
    return _seq.identity_resolver_timed(getattr(ctx, "inventory_names", ()),
                                        [(r.get("DeviceName"), ts(r.get("TimeGenerated"))) for r in tables.get("DeviceInfo", [])],
                                        window=ID_WINDOW)


def step_events(tables, ctx):
    core, rids = [], set()
    res = resolver(tables, ctx)
    for r in tables.get("DeviceProcessEvents", []):
        if not E02.worker_child(r):
            continue
        st = proc_step(r, ctx)
        if st:
            rids.add((r.get("DeviceId"), r.get("ReportId")))
            t0 = ts(r.get("TimeGenerated"))
            core.append({"host": host_key(r.get("DeviceName")), "t": t0, "step": st, "via": "edr",
                         "ident": _seq.edr_ident(lambda n, t0=t0: res(n, t0), r.get("DeviceName")),
                         "ev": r.get("ProcessCommandLine") or ""})
    for r in tables.get("DeviceFileEvents", []):
        if not E04A.hit(r, ctx):
            continue
        ic = (r.get("InitiatingProcessCommandLine") or "").lower()
        if X["decode_verb"].search(ic) or X["dl"].search(ic) or _kql.writer_above(r):   # one action counted once
            continue
        t0 = ts(r.get("TimeGenerated"))
        core.append({"host": host_key(r.get("DeviceName")), "t": t0, "step": "WRITE", "via": "edr",
                     "ident": _seq.edr_ident(lambda n, t0=t0: res(n, t0), r.get("DeviceName")), "ev": r.get("FolderPath") or ""})
    for r in S.iis(tables):
        st = web_step(r, ctx)
        if st:     # tied to the host by the LOGGING server (Computer), never csHost
            core.append({"host": host_key(r.get("Computer")), "t": r["_t"], "step": st, "via": "web",
                         "ident": res(r.get("Computer"), r["_t"]),
                         "ev": "%s %s?%s" % (r.get("cIP"), r.get("csUriStem"), r.get("csUriQuery")), "src_ip": r.get("cIP")})
    # review 9: leftanti (DeviceId, ReportId) - a process event ProcSteps classified is never also the host IMPAIR
    imp = [{"host": host_key(r.get("DeviceName")), "t": ts(r.get("TimeGenerated")), "step": "IMPAIR", "via": "edr",
            "ident": _seq.edr_ident(lambda n, t0=ts(r.get("TimeGenerated")): res(n, t0), r.get("DeviceName")),
            "ev": "%s %s" % (kind, detail)}
           for r, kind, detail in E06.impair_events(tables)
           if not ("ProcessCommandLine" in r and (r.get("DeviceId"), r.get("ReportId")) in rids)]
    # 2026-12-13 (design addition): NETRECON network burst (EDR / firewall, per HostKey AND Via) + auth spray
    core += S.net_steps(tables, ctx, res, _seq.edr_ident)
    return core + _seq.impair_anchored(core, imp, window=ANCHOR) + fingerprint_events(tables, ctx, res)


def _shapes(r):
    stem, q = r.get("csUriStem") or "", r.get("csUriQuery") or ""
    row = "%s?%s" % (stem, q)
    directive = bool(RFP["dir1"].search(stem) or RFP["dir2"].search(row))
    codemark = any(m.lower() in row.lower() for m in FP_CODEMARK)
    enum = bool(any(m.lower() in row.lower() for m in FP_ENUMMARK) or RFP["trav"].search(row) or RFP["benum"].search(stem) or
                RFP["build"].search(row))
    text = row + " " + S.url_decode_plus(row)
    code08 = bool(Q["code"].search(text) or Q["dir"].search(stem))
    llm10 = bool(RFP["llm"].search(stem))
    return row, text, directive, codemark, enum, code08, llm10


def fingerprint_events(tables, ctx, res):
    """FpSteps: any-status W3CIISLog rows that are AIA-07-shaped / AIA-08w code-shaped / AIA-10 LLM paths, or the 4xx rows of
    a >= 50-distinct-path sweep from one source to that server in a sliding 5 min; tied to the LOGGING server (Computer
    through the identity map, never csHost), ANY source; a request that is a web post-exploit step is never also one.
    2026-12-13 (targeted probing only): each event carries `exploit` (Directive07 / CodeMark07 / Code08); the narrow-source
    test is fp_filter() (FpBreadth)."""
    rows = S.iis(tables)
    fx = {}
    for r in rows:
        ident = res(r.get("Computer"), r["_t"])
        if ident and r["_status"] is not None and 400 <= r["_status"] <= 499:
            fx.setdefault((ident, r.get("cIP")), []).append(r)
    sweep = set()
    for k, rs in fx.items():
        for e in rs:
            if len({x.get("csUriStem") for x in rs if e["_t"] - FP_SWEEP_WINDOW <= x["_t"] <= e["_t"]}) >= 50:
                sweep.add(id(e))
    out = []
    for r in rows:
        ident = res(r.get("Computer"), r["_t"])
        if not ident:
            continue
        row, text, directive, codemark, enum, code08, llm10 = _shapes(r)
        shape07 = directive or codemark or enum
        if not (shape07 or code08 or llm10 or id(r) in sweep):
            continue
        if Q["exec"].search(text) or Q["secret"].search(text):     # RanTok: code that ran something is never a fingerprint
            continue
        if web_step(r, ctx):        # leftanti WebStepsAll: one activity = one step
            continue
        out.append({"host": host_key(r.get("Computer")), "t": r["_t"], "step": "FINGERPRINT", "via": "web", "ident": ident,
                    "ev": "%s %s" % (r.get("cIP"), row), "src_ip": r.get("cIP"),
                    "exploit": directive or codemark or code08})
    return out


def fp_filter(tables, res):
    """FpBreadth: per source, the distinct servers (resolved full name, else the logged name) of every probe-shaped or 4xx
    request over the fingerprint read FpLookback ending at the run (emulated: the run at the completing step), i.e. a
    superset of [first - 24h, end]; the fingerprint counts when exploit-shaped or the breadth <= FpMaxServers."""
    probes = []
    for r in S.iis(tables):
        _row, _text, directive, codemark, enum, code08, llm10 = _shapes(r)
        if directive or codemark or enum or code08 or llm10 or (r["_status"] is not None and 400 <= r["_status"] <= 499):
            name = (r.get("Computer") or "").lower()
            probes.append({"src": r.get("cIP"), "srv": res(name, r["_t"]) or name, "t": r["_t"]})
    return _seq.fp_targeted(probes, max_servers=FP_MAX_SERVERS, span=lambda first, end: (end - FP_READ, end))


def detect(tables, ctx):
    # review 9: once per host per ROLLING 60 min (newly eligible window ends + prior AIA-SEQ alerts suppress) = _seq dedupe
    alerts = _seq.sequence_alerts(step_events(tables, ctx), ctx, window=WINDOW, dedupe=WINDOW, fp_lookback=FP_LOOKBACK,
                                  fp_ok=fp_filter(tables, resolver(tables, ctx)))
    out = []
    for a in sorted(alerts, key=lambda x: x["Timestamp"]):
        if S.suppressed(ctx, None, a["host"]):
            continue
        b = S.alert("AIA-SEQ", a["Timestamp"], a["host"], ctx, a["summary"], confidence="High", via="edr",
                    rule="AIA-SEQ", steps=a["steps"], distinct=a["distinct"], first_ts=a["first_ts"], block_ok=False)
        out.append(b)
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("hostseq")
ALERT_FILTER = S.pilot_ok
