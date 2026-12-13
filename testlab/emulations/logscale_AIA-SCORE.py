"""LogScale queries "Agent score" (crowdstrike/aia_logscale.md, ## Agent score): "Score by source IP (web + firewall),
30 min" and "Score by host (EDR + Falcon detections + web hits on that host), 30 min".

By IP - mirrors every sub-aggregate (review 1 form): static assets out; WEBNORM-decoded u; gap_s = gap to the
previous event of the same src (-1 for the first, kept, as the query uses if() not test()); x05cmd / x03s / xws (the
WEBSHELL row flags) / x08w / x07 / x07fast / c4xx / paths / hit200 / within-burst median + stdDev / x10 / x11 /
x11o (positive A-D class) / x13; web shell weight 40 when xws >= 2 else 20 (s05, s03w); s07 20; s08w 20 only without
s05/s03w; s09 20 with the authoritative AIA-09 conditions (paths >= 50, 4xx >= 0.8, exploit-like non-default 200,
burst sd <= burst median); s10 5; s11 20 (11o) or 5; tempo 15 when n >= 5, median gap <= 3 and core > s07; s13 5 when
core > 0. Score >= 30. x05ips (FortiGate IPS rule.name) has no lab rows.
By host - mirrors the per-host counts and the score formula (x03 needs a web-worker parent since the 2026-12-12 fix); DetectName events = the detections the doc expects from
NG-SIEM correlation rules (AIA-02 / AIA-06: the LogScale AIA-02 / AIA-06 emulations) and from the custom IOAs
(AIA-0[1-6]: the Falcon IOA emulations), as the doc's note on AIA-02/06 describes. host = coalesce(ComputerName,
host.name) is grouped as-is (case-sensitive, as groupBy is): Falcon's ComputerName (NetBIOS, upper case) and the IIS
host.name do not merge unless the parser normalises them.
Window 30 min, interval 10 min: simulated runs; the best run per key is reported.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402
from _framework import percentile, run_platform, stdev, ts  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-SCORE"
CONFIDENCE = "Booster"
VIA = ["edr", "web", "fw"]
TABLES = ["iis", "fw_fortigate", "falcon"]
RULE_REF = "crowdstrike/aia_logscale.md (Agent score)"
RULES = ["AIA-SCORE-IP", "AIA-SCORE-Host"]
I = re.I
STATIC = L.ls_regex(r'\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$', I)
PAGE = L.ls_regex(r'\.(aspx|ashx|asmx|asp|php|jsp|jspx)$', I)
HIT = r'WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|\.(bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|pfx|key|env)$'
RHIT = L.ls_regex(HIT, I)
RDEF = L.ls_regex(r'^\/(default|index)\.(aspx?|html?|php)$', I)
RSTATIC09 = L.ls_regex(r"\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$", I)
X07 = r'WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|Shared.Sub|#If.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|aspnet_client\/system_web\/\d+_\d+_\d+'
CODE = r'End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|HttpContext|<%[@=#$:\s]'      # host score (raw path)
SECRET = r'MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config'
NOT08 = r'WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell|MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config'
X10 = r'^\/(v1\/(models|chat\/completions|completions|messages)|api\/(chat|generate|tags)|ollama\/|\.well-known\/ai-plugin\.json)'
X13 = r'^(Mozilla\/5\.0|curl\/7\.88\.\d+|python-requests\/[\d.]+|python-httpx\/[\d.]+|aiohttp\/[\d.]+|Go-http-client\/[\d.]+)$|nemesiis'
H03 = L.CREDKEY_READ  # review 10: KEY = an executable read (x03 also needs CommandLine!=KEYLIT)
H03L = L.KEYLIT
H07 = r'WinSxS|aspnet_webadmin|Shared.Sub|#If.P|End.Sub|HttpContext\.Current|%E2%80%9[CD]'
H10 = r'^\/(v1\/(models|chat\/completions|completions|messages)|api\/(chat|generate|tags)|ollama\/)'
NATIVE_PARENT = r'^(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$'      # review 9: x03 under a native worker only
RULE_TEXT = [r"ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | count(as=x01)}", X07, CODE, NOT08, X10, X13, H03, H03L, H07, H10, HIT,
             "| ws_w := if(xws >= 2, then=40, else=20)",
             "| s09 := if(first_hit200 = *, then=20, else=0)",
             "{DetectName=/^AIA-0[26][a-z]? (High|Medium)/i | count(as=x0206)}", "{DetectName=/^AIA-0[14][a-z0-9]* (High|Medium)/i DetectName!=/^AIA-03w/i | count(as=xioa)}",
             "{DetectName=/^AIA-SEQ High/i | count(as=xseq)}", "{DetectName=/^AIA-03[ab]? High/i | count(as=xkey)}",
             "| score := if(xseq > 0, then=40, else=0) + if(x03 + xkey > 0, then=40, else=0)",
             "+ if(x01 > 0, then=20, else=0) + if(x0206 > 0, then=20, else=0) + if(x04 > 0, then=20, else=0)",
             "+ if(xioa > 0 and x01 + x04 = 0, then=20, else=0)",
             "| match(file=\"aia_asset_class.csv\", field=src, column=host, include=[class], strict=true) | class=/^[A-D]$/ | count(as=x11o)",
             "| s07 := if(x07 >= 5 and x07fast * 2 >= x07 - 1, then=20, else=0)",
             "| tempo := if(n >= 5 and median_gap <= 3 and core > s07, then=15, else=0)"]
R = {k: L.ls_regex(v, I) for k, v in (("x07", X07), ("code", CODE), ("secret", SECRET), ("not08", NOT08),
                                       ("lcode", L.CODESHAPE),
                                       ("x10", X10), ("x13", X13), ("h03", H03), ("h03l", H03L), ("h07", H07), ("h10", H10))}
RMARK = L.ls_regex(L.MARKER, re.S)   # distinct Pattern key (see logscale_AIA-01)
RLLM = L.ls_regex(L.LLMDOMAIN, I)
# review 6: bind every implemented predicate to its production literal (score section)
RULE_TEXT = RULE_TEXT + ["ParentBaseFileName=/" + NATIVE_PARENT + "/i | count(as=x03)}", r'\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$', r'\.(aspx|ashx|asmx|asp|php|jsp|jspx)$',
                         r'^\/(default|index)\.(aspx?|html?|php)$', r'TargetFileName!=/Temporary ASP\.NET Files/i | count(as=x04)}',
                         r'TargetFileName=/Temporary ASP\.NET Files\\.*\\App_Web_/i | count(as=x08)}',
                         r'ContextImageFileName=/\\w3wp\.exe$/i', "CommandLine=/" + L.MARKER + "/ ParentBaseFileName=",
                         "DomainName=/" + L.LLMDOMAIN + "/i | count(as=x12)}",
                         "| src := coalesce([source.ip, \"-\"])\n| groupBy([host, src], function=[",
                         "| x03w_hi := if(x03w >= 2, then=1, else=0)",
                         "+ if(x03w > 0 and x03 = 0, then=if(x03w_hi = 1, then=40, else=20), else=0)"]


def by_ip(rows, ctx, ws):
    out = {}
    last = {}
    for r in sorted(rows, key=lambda x: (str(L.src_host(x)), x["@t"])):
        s = L.src_host(r)      # 2026-12-13: per source AND host (groupBy([src, srv]))
        flags = ws.get(id(r), (0, 0))
        r = dict(r, gap=(r["@t"] - last[s]) if s in last else -1)
        ws[id(r)] = flags
        last[s] = r["@t"]
        out.setdefault(s, []).append(r)
    res = []
    for key, rs in out.items():
        src = key[0]
        p = lambda r: r.get("url.path") or ""   # noqa: E731
        st = lambda r: r.get("http.response.status_code")   # noqa: E731
        n = len(rs)
        gp = [r["gap"] for r in rs if r["gap"] >= 0]
        med = percentile(gp, 50) if gp else None
        x05cmd = sum(1 for r in rs if ws.get(id(r), (0, 0))[0])
        x03s = sum(1 for r in rs if ws.get(id(r), (0, 0))[1])
        xws = sum(1 for r in rs if any(ws.get(id(r), (0, 0))))
        x07 = sum(1 for r in rs if R["x07"].search(p(r)))
        x07f = sum(1 for r in rs if r["gap"] >= 0 and R["x07"].search(p(r)) and r["gap"] <= 3)
        u = lambda r: r.get("u") or ""   # noqa: E731
        x08w = sum(1 for r in rs if st(r) in (200, 500) and R["lcode"].search(u(r)) and not R["not08"].search(u(r)))
        c4 = sum(1 for r in rs if st(r) and 400 <= st(r) < 500)
        paths = len({p(r) for r in rs})
        x10 = sum(1 for r in rs if R["x10"].search(p(r)))
        x11 = sum(1 for r in rs if ctx.is_ti(src))
        x11o = sum(1 for r in rs if ctx.is_ti(r.get("destination.ip")) and ctx.is_classified_server(src))
        hits = [r["@t"] for r in rs if st(r) == 200 and p(r) != "/" and not RDEF.search(p(r)) and RHIT.search(p(r))]
        hit200 = len(hits)
        # review 4: s09 = the AIA-09 alert query itself (joined), evaluated at sweep completion
        follows = key in L.aia09_sweeps([r for r in rs if not RSTATIC09.search(p(r))], RDEF, RHIT)
        bg = [r["gap"] for r in rs if 0 <= r["gap"] <= 20]
        bmed = percentile(bg, 50) if bg else None
        bsd = stdev(bg) if bg else 0.0
        x13 = sum(1 for r in rs if R["x13"].search(r.get("user_agent.original") or ""))
        ws_w = 40 if xws >= 2 else 20
        s05 = ws_w if x05cmd > 0 else 0
        s03w = ws_w if x03s > 0 else 0
        s07 = 20 if x07 >= 5 and x07f * 2 >= x07 - 1 else 0
        s08w = 20 if x08w > 0 and s05 + s03w == 0 else 0
        s09 = 20 if follows else 0
        s10 = 5 if x10 > 0 else 0
        s11 = 20 if x11o > 0 else 5 if x11 > 0 else 0
        core = s05 + s03w + s07 + s08w + s09 + s10 + s11
        tempo = 15 if n >= 5 and med is not None and med <= 3 and core > s07 else 0
        s13 = 5 if x13 > 0 and core > 0 else 0
        parts = [k for k, v in (("05", s05), ("03w", s03w), ("07", s07), ("08w", s08w), ("09", s09), ("10", s10),
                                ("11", s11), ("tempo", tempo), ("13", s13)) if v]
        res.append(("SourceIP", src, core + tempo + s13, parts + ["host=%s" % key[1]]))
    return res


def by_host(tables, ctx, lo, hi, dets):
    g = {}

    def add(host, k):
        g.setdefault(host, {}).setdefault(k, 0)
        g[host][k] += 1
    for e in L.falcon(tables, ("ProcessRollup2", "NewScriptWritten", "WebScriptFileWritten", "DnsRequest")):
        if e.get("event_platform") != "Win" or not (lo < e["@t"] <= hi):
            continue
        h, n = e.get("ComputerName"), e.get("event_simpleName")
        g.setdefault(h, {})
        if RMARK.search(e.get("CommandLine") or "") and L.RX_WORKER.search(e.get("ParentBaseFileName") or ""):
            add(h, "x01")      # review 3: worker parent required (a shared service identity is not lineage)
        if R["h03"].search(e.get("CommandLine") or "") and not R["h03l"].search(e.get("CommandLine") or "") and re.search(NATIVE_PARENT, e.get("ParentBaseFileName") or "", I):
            add(h, "x03")      # review 9: native worker parent only (a Java parent counts via its verified AIA-03)
        if n in ("NewScriptWritten", "WebScriptFileWritten") and re.search(r"\\w3wp\.exe$", e.get("ContextImageFileName") or "", I) \
                and not re.search(r"Temporary ASP\.NET Files", e.get("TargetFileName") or "", I):
            add(h, "x04")
        if n == "NewScriptWritten" and re.search(r"Temporary ASP\.NET Files\\.*\\App_Web_", e.get("TargetFileName") or "", I):
            add(h, "x08")
        if n == "DnsRequest" and RLLM.search(e.get("DomainName") or ""):
            add(h, "x12")
    for t, h, name in dets:
        if lo < t <= hi:
            g.setdefault(h, {})
            if re.search(r"^AIA-SEQ High", name, I):
                add(h, "xseq")
            if re.search(r"^AIA-03[ab]? High", name, I):
                add(h, "xkey")
            if re.search(r"^AIA-0[26][a-z]? (High|Medium)", name, I):
                add(h, "x0206")
            if re.search(r"^AIA-0[14][a-z0-9]* (High|Medium)", name, I) and not re.search(r"^AIA-03w", name, I):
                add(h, "xioa")
    for r in L.iis(tables):
        if not (lo < r["@t"] <= hi):
            continue
        h, pth, st = r["host.name"], r["url.path"], r["http.response.status_code"]
        g.setdefault(h, {})
        if R["h07"].search(pth):
            add(h, "x07")
        if R["h10"].search(pth):
            add(h, "x10")
        if st == 200 and R["code"].search(pth) and R["secret"].search(pth):
            add(h, "x03w")
            # review 6: corroboration per SOURCE (first groupBy by host AND source.ip): one client's own requests
            per_src = g[h].setdefault("_x03w_src", {})
            per_src[r.get("source.ip") or "-"] = per_src.get(r.get("source.ip") or "-", 0) + 1
        if st in (200, 500) and R["code"].search(pth):
            add(h, "x08w")
    res = []
    for h, c in g.items():
        x = lambda k: c.get(k, 0)   # noqa: E731
        # 2026-12-13: AIA-SEQ and KEY = 40, every step signal = 20 (SPEC "High = sequence")
        s = (40 if x("xseq") else 0) + (40 if x("x03") + x("xkey") else 0) \
            + (20 if x("x01") else 0) + (20 if x("x0206") else 0) + (20 if x("x04") else 0) \
            + (20 if x("xioa") and x("x01") + x("x04") == 0 else 0) \
            + ((40 if max((c.get("_x03w_src") or {"-": 0}).values()) >= 2 else 20) if x("x03w") and x("x03") == 0 else 0) \
            + (20 if x("x08") + x("x08w") else 0) + (20 if x("x07") else 0) + (20 if x("x12") else 0) + (5 if x("x10") else 0)
        res.append(("Host", h, s, sorted(k for k in c if not k.startswith("_"))))
    return res


def detect(tables, ctx):
    web = [r for r in L.iis(tables) + L.fw(tables) if not STATIC.search(r.get("url.path") or "")]
    wsf = {}
    for r in L.webshell_rows(tables):       # WEBSHELL row flags, keyed by the iis() row they came from
        wsf[(r["@t"], r["source.ip"], r["url.path"], r["url.query"])] = (r["is_cmd"], r["is_secret"])
    dets = []
    for a in run_platform("logscale", tables, ctx, only={"AIA-02", "AIA-06", "AIA-SEQ"}):
        dets.append((ts(a["Timestamp"]), a.get("host_raw") or a["host"].upper(), a.get("title") or a["AIA"]))
    for a in run_platform("falcon", tables, ctx):
        dets.append((ts(a["Timestamp"]), a.get("host_raw") or a["host"].upper(), a.get("title") or a["AIA"]))
    times = [r["@t"] for r in web] + [e["@t"] for e in L.falcon(tables)] + [d[0] for d in dets]
    best = {}
    for lo, hi in L.runs(times, 600, 1800):
        sel = [r for r in web if lo < r["@t"] <= hi]
        ws = {id(r): wsf.get((r["@t"], r.get("source.ip"), r.get("url.path"), r.get("url.query")), (0, 0)) for r in sel}
        res = by_ip(sel, ctx, ws) + by_host(tables, ctx, lo, hi, dets)
        for kt, key, s, parts in res:
            if s > best.get((kt, key), (-1,))[0]:
                best[(kt, key)] = (s, parts, hi)
    out = []
    for (kt, key), (s, parts, hi) in best.items():
        if kt == "SourceIP" and ctx.allowlisted(key):
            continue
        out.append({"Timestamp": L.iso(hi), "host": L.host_key(key) if kt == "Host" else "", "key": "%s:%s" % (kt, key),
                    "src_ip": key if kt == "SourceIP" else None, "score": s,
                    "band": "agent intrusion likely" if s >= 60 else "agent activity" if s >= 30 else "noise",
                    "summary": "%s %s score %d: %s" % (kt, key, s, ",".join(parts))})
    return out
