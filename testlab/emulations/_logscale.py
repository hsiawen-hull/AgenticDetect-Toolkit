"""Shared pieces of the CrowdStrike LogScale / Next-Gen SIEM query emulations (crowdstrike/aia_logscale.md) and the
Falcon custom IOA matchers (crowdstrike/falcon_custom_ioa.md). Not an emulation.

Field mapping (the lab -> the names the queries use):
  Falcon telemetry  falcon.jsonl as generated (#event_simpleName = event_simpleName, @timestamp = timestamp ms).
                    ProcessRollup2 has no FileName in the lab: FileName = basename(ImageFileName), as the sensor sends.
  IIS (<IIS>)       raw W3C lines (tables["iis"]): source.ip = c-ip, url.path = cs-uri-stem, url.query = cs-uri-query
                    ('-' -> empty), http.response.status_code = int(sc-status), user_agent.original = cs(User-Agent)
                    (W3C '+' kept: an NG-SIEM parser may turn it into a space; the AGENTUA anchors are unaffected),
                    host.name = the server (log folder), <HDR_CMD> = every logged custom request header cs(X-...)
  Firewall (<FW>)   fw/fortigate_traffic.csv: source.ip = srcip, destination.ip = dstip, url.domain = hostname,
                    event.action = action, @timestamp = eventtime (ns); no IPS rows (rule.name) in the lab
  Lookups           aia_asset_class.csv -> ctx.asset_class (default B); aia_agentic_infra.csv -> ctx.ti;
                    aid_master_main ProductType 2/3 (server) -> ctx class A-D
Regex: LogScale /.../ literals as written (\\/ = /), /i -> re.I. Alert schedules (interval / window) are simulated by
runs(): a run every `interval` s over the last `window` s, across the scenario. LogScale sort()+neighbor()+test(src ==
prev.src) drops each source's first event (there is no previous one): mirrored.
"""
import os
import re
import sys
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import ts, iso, host_key, ip_in, percentile, stdev, ls_regex  # noqa: E402,F401

WEBWORKER = r'^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$'
MARKER = r'''\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+\/[Aa]'''
# review 10 (2026-12-13): KEY = an EXECUTABLE read, never a literal (_kql STEP_KEY / STEP_KEY_READ / KEY_LITERAL /
# STEP_KEY_EXPR in LogScale form: "/" escaped). CREDKEY (READ or SEARCH) = the STEPCASE KEY step with CommandLine!=KEYLIT;
# CREDKEY_READ (+ !KEYLIT) = AIA-03 (High alone); a KEY SEARCH alone is an AIA-02 step signal (alert only)
CREDKEY = r"""\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b"""
CREDKEY_READ = r"""\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b"""
# review 11 (design decision 2026-12-13): KEY tiers (see _kql.py). KEY_EXPRESSION = CREDKEY_READ minus the
# aspnet_regiis command-position string (AIA-03e High: page only); KEY PROVEN = FileName aspnet_regiis.exe + KEY_PROVEN_SW
# on its own command line + worker lineage (AIA-03 High: the only KEY query that is a Fusion containment trigger)
KEY_EXPRESSION = r"""\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)"""
KEY_PROVEN_SW = r"""\s[-\/]p(d|df|x)\b"""
KEYLIT = r"""(^|\s[-\/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$"""
KEY_EXPR = r"""\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings"""
CODESHAPE = r'End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)'
EXECTOK = r'WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell'
SECRETTOK = r'MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config'
HDRCMD = r'''(^|[\s+&|;"'`(\\])(cmd(\.exe)?(\s|\+)*\/c|net1?(\s|\+)+user|(powershell|pwsh|whoami|certutil)(\.exe)?([\s+&|;"'`)>]|$))'''
HDRB64 = r'^(?<b64h>[A-Za-z0-9+\/]{16,}={0,2})$'
CMDPARAM = r'''(^|&)(p|cmd|c|x|code|exec|command|run)=([^&]*[\s+&|;"'`(\\])?(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr)(\.exe)?([\s+&|;"'`)>]|$))'''
B64PARAM = r'(^|&)(p|cmd|c|x|code|exec)=(?<b64p>[A-Za-z0-9+\/%]{12,}(%3D|=){0,2})(&|$)'
DECCMD = r'''(^|[\s+&|;"'`(\\])(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|dir\s|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr|wmic|rundll32|regsvr32|mshta|schtasks|iex)(\.exe)?([\s+&|;"'`)>]|$))|Invoke-(Expression|WebRequest)|Start-Process|Net\.WebClient'''
PAGE = r'\.(aspx|ashx|asmx|asp|php|jsp|jspx)$'
UPLOADPAGE = r'\/(attach|upload|files?|media|temp|tmp)[^\/]*\/[^\/]+\.(aspx|ashx|asmx|asp|jsp|jspx|php)$'
LLMPATH = r'^\/(v1\/(models|chat\/completions|completions|messages|embeddings)|api\/(chat|generate|tags)|ollama\/|\.well-known\/ai-plugin\.json|openai\/)'
AGENTUA = r'^(Mozilla\/5\.0|curl\/7\.88\.\d+|python-requests\/[\d.]+|python-httpx\/[\d.]+|aiohttp\/[\d.]+|Go-http-client\/[\d.]+|norma\/0\.4)$|\(NemesIIS\)|nemesiis'
LLMDOMAIN = r'(^|\.)(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro)$'
# 2026-12-13 (SPEC "High = sequence"): STEP building blocks (aia_logscale.md "Building blocks", STEPCASE / WEBSTEP),
# applied /i to the CommandLine / FileName of a web-worker-lineage ProcessRollup2 (KEY = CREDKEY above, tightened:
# an actual key / config-secret read; bare key names are hunting H-03n). One event = one step, case{} order = precedence.
STEP_PRIVESC = r"""Potato|PrintSpoofer|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+\/list|vaultcmd|mimikatz|procdump|ntdsutil|findstr\b.*\bpassword|\/etc\/shadow"""
STEP_PERSIST = r"""schtasks(\.exe)?\s+\/create|\bsc(\.exe)?\s+(create|config)\b|New-Service|Register-ScheduledTask|New-ScheduledTask|CurrentVersion\\Run|reg(\.exe)?\s+add\s.*\\(Run|RunOnce|Winlogon)|\s\/add\b|New-LocalUser|crontab|systemctl\s+enable|__EventFilter|CommandLineEventConsumer|\buseradd\b"""
STEP_IMPAIR = r"""Set-MpPreference\b.*-Disable|Add-MpPreference\b.*-Exclusion|DisableRealtimeMonitoring|DisableAntiSpyware|ExclusionPath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|Clear-EventLog|\bsc(\.exe)?\s+(stop|delete|config)\s+(WinDefend|Sense|WdFilter|WdBoot|WdNisSvc|MsSense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(WinDefend|Sense)|bcdedit|auditpol(\.exe)?\s+\/clear|vssadmin(\.exe)?\s+delete"""
STEP_DOWNLOAD = r"""certutil(\.exe)?\b.*[-\/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*\/transfer|DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|Net\.WebClient|\b(curl|wget)(\.exe)?\b.*https?:\/\/"""
STEP_DECODEVERB = r"""-decode(hex)?\s|FromBase64String|base64\s+-d"""
# 2026-12-13 (SPEC NETRECON, design addition): the host itself doing network / identity recon - command form (slashes
# escaped for /.../ LogScale regex literals); between WRITE and RECON in the precedence
STEP_NETRECON = r"""\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s\/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+\/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp"""
STEP_NETRECON_IMG = r"""^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\.exe)?$"""
STEP_RECON_IMG = r"""^(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|route|nslookup|dsquery|query|uname|ifconfig)(\.exe)?$"""
STEP_RECON = r"""\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|nslookup|dsquery)(\.exe)?\b|Get-AD(User|Computer|Group)|Get-(WmiObject|CimInstance)\s+Win32_|\/etc\/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bGet-ChildItem\b|Directory(\]::|\.)Get(Files|Directories)|\b(type|more|Get-Content|gc|cat)\b.*\b(web|machine)\.config\b"""
STEP_VERIFY_IMG = r"""^(whoami|hostname|id)(\.exe)?$"""
STEP_VERIFY = r"""(^|[\s"'&|;(\\\/])(whoami|hostname)(\.exe)?([\s"'&|;)]|$)"""
# WEBSTEP (code-ran request 200/500 logged BY the host; SPEC web steps, design refinement 2026-12-13): a command
# handed to a shell (logged command header value, command parameter / decoded base64 to a script page, the strings inside
# in-code Process.Start( / .Exec() is classified with STEPCASE (the host predicates), so one action never lands on two
# step names; in-code tokens apply only to inline code that runs inside the worker: secret token = KEY, file write
# (incl. FromBase64String into a file, DownloadFile() = WRITE, DownloadString / DownloadData / HttpWebRequest = DOWNLOAD
# (without a write), MapPath / AppDomainAppPath / Directory.* = RECON, any other inline code answered 200 = VERIFY
WSTEP_DOWNLOAD = r"""DownloadString|DownloadData|HttpWebRequest|WebRequest\.Create"""
WSTEP_WRITE = r"""File\.(WriteAllBytes|WriteAllText|AppendAllText)|StreamWriter|\.SaveAs\(|DownloadFile\(|FromBase64String"""
WSTEP_RECON = r"""MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories|Enumerate)|GetLogicalDrives"""
WSTEP_NOTVERIFY = r"""WriteFile|TransmitFile|BinaryWrite|ReadAll(Text|Bytes)"""
WSTEP_EXEC = r"""(Process\.Start|\.Exec)\((?<execargs>[^)]*)\)"""
BLOCKS = [WEBWORKER, MARKER, CREDKEY, CREDKEY_READ, KEYLIT, CODESHAPE, EXECTOK, SECRETTOK, UPLOADPAGE, HDRCMD, HDRB64, CMDPARAM, B64PARAM,
          DECCMD, LLMPATH, AGENTUA, LLMDOMAIN]
# ATTACKERIP (aia_logscale.md, alert conventions; review 2): internal / reserved ranges never blocked. The lab's
# own servers sit in 192.0.2.0/24 (run_tests.py DOC_INTERNAL), which stands in for aia_block_exclusions.csv's own range.
RESERVED = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "::1/128", "fc00::/7", "fe80::/10"]
LAB_EXCLUSIONS = ["192.0.2.0/24"]
RX_WORKER = ls_regex(WEBWORKER, re.I)


def falcon(tables, name=None):
    """Falcon events with @t (epoch s) and FileName filled for ProcessRollup2."""
    key = "_ls_falcon"
    if key not in tables:
        evs = []
        for e in tables.get("falcon", []):
            x = dict(e)
            x["@t"] = ts(e.get("timestamp"))
            if x.get("event_simpleName") == "ProcessRollup2" and not x.get("FileName"):
                x["FileName"] = re.split(r"[\\/]", x.get("ImageFileName") or "")[-1]
            evs.append(x)
        evs.sort(key=lambda x: x["@t"] or 0)
        tables[key] = evs
    evs = tables[key]
    if name is None:
        return evs
    if isinstance(name, str):
        name = (name,)
    return [e for e in evs if e.get("event_simpleName") in name]


def grandparent(tables, pr2):
    """join(query={ProcessRollup2 | ParentBaseFileName=WEBWORKER | rename(ParentBaseFileName, GrandParentBaseFileName)},
    field=[aid, ParentProcessId], key=[aid, TargetProcessId], mode=left): the joined value, or None."""
    key = "_ls_gp"
    if key not in tables:
        tables[key] = {(e.get("aid"), e.get("TargetProcessId")): e.get("ParentBaseFileName")
                       for e in falcon(tables, "ProcessRollup2") if RX_WORKER.search(e.get("ParentBaseFileName") or "")}
    return tables[key].get((pr2.get("aid"), pr2.get("ParentProcessId")))


JAVA_APPSERVER = r'org\.apache\.catalina\.startup\.Bootstrap|-Dcatalina\.base=|jboss-modules\.jar|weblogic\.Server|com\.ibm\.ws\.runtime'
RX_JAVA = ls_regex(r'^(java|javaw)\.exe$', re.I)


def _verified_worker(tables, img, pid, aid):
    """JAVALINEAGE (aia_logscale.md building blocks, 2026-12-13 / round-8): a native web worker by image, or java / javaw
    only when that JVM's OWN command line (joined by its unique Falcon process ID) proves an application server."""
    if not RX_WORKER.search(img or ""):
        return False
    if not RX_JAVA.search(img or ""):
        return True
    key = "_ls_procs"
    if key not in tables:
        tables[key] = {(p.get("aid"), p.get("TargetProcessId")): p for p in falcon(tables, "ProcessRollup2")}
    w = tables[key].get((aid, pid)) or {}
    return bool(re.search(JAVA_APPSERVER, w.get("CommandLine") or ""))


def worker_lineage(tables, e):
    """Web-worker parent or grandparent (AIA-01 join), each verified by JAVALINEAGE."""
    aid = e.get("aid")
    if _verified_worker(tables, e.get("ParentBaseFileName"), e.get("ParentProcessId"), aid):
        return True
    gp = grandparent(tables, e)
    if not gp:
        return False
    if "_ls_procs" not in tables:
        tables["_ls_procs"] = {(p.get("aid"), p.get("TargetProcessId")): p for p in falcon(tables, "ProcessRollup2")}
    par = tables["_ls_procs"].get((aid, e.get("ParentProcessId"))) or {}
    return _verified_worker(tables, gp, par.get("ParentProcessId"), aid)


def iis(tables):
    key = "_ls_iis"
    if key not in tables:
        out = []
        for r in tables.get("iis", []):
            q = r.get("cs-uri-query") or ""
            try:
                st = int(r.get("sc-status"))
            except (TypeError, ValueError):
                st = None
            stem = r.get("cs-uri-stem") or ""
            # WEBNORM (review 1): replace("\\+", " ") then urlDecode() on path and query; u = path ? query
            up, uq = unquote(stem.replace("+", " ")), unquote(("" if q == "-" else q).replace("+", " "))
            out.append({"@t": r["_ts"], "source.ip": r.get("c-ip"), "url.path": stem, "upath": up, "uquery": uq,
                        "u": "%s?%s" % (up, uq),
                        "url.query": "" if q == "-" else q, "http.response.status_code": st,
                        "user_agent.original": r.get("cs(User-Agent)") or "", "host.name": r.get("_host"),
                        "destination.ip": (r.get("s-ip") if r.get("s-ip") not in (None, "", "-") else None),
                        "hdr": {k[3:-1]: v for k, v in r.items() if k.startswith("cs(") and k not in (
                            "cs(User-Agent)", "cs(Referer)", "cs(Cookie)") and v not in ("-", "")}})
        tables[key] = out
    return tables[key]


def fw(tables):
    key = "_ls_fw"
    if key not in tables:
        out = []
        for r in tables.get("fw_fortigate", []):
            et = r.get("eventtime") or ""
            t = int(et) / 1e9 if et.isdigit() and len(et) > 12 else ts("%s %s" % (r.get("date"), r.get("time")))
            out.append({"@t": t, "source.ip": r.get("srcip"), "destination.ip": r.get("dstip"),
                        "destination.port": r.get("dstport"),
                        "url.domain": r.get("hostname") or "", "event.action": r.get("action"),
                        "url.path": r.get("url") or ""})
        tables[key] = out
    return tables[key]


def runs(times, interval, window):
    """Scheduled alert runs covering the data: end times every `interval` s; each sees (end - window, end]."""
    import math
    if not times:
        return []
    first = math.floor(min(times) / interval) * interval + interval
    last = max(times) + window
    out, r = [], first
    while r <= last + interval:
        out.append((r - window, r))
        r += interval
    return out


def src_host(r):
    """2026-12-13 (design decision A): the per-source AND per-host key of a web / firewall row - (source.ip, the server
    that logged it (host.name, lower case) or, for a firewall row, the destination address)."""
    return (r.get("source.ip"), (r.get("host.name") or r.get("destination.ip") or "").lower())


def prev_gaps(rows, key=None):
    """sort(src, srv, ts) | neighbor(prefix=prev) | test(src == prev.src and srv == prev.srv) | gap_s: rows (with a
    previous row of the same source AND host) paired with their gap."""
    out = []
    last = {}
    kf = key if callable(key) else (lambda x: x.get(key)) if key else src_host
    for r in sorted(rows, key=lambda x: (str(kf(x)), x["@t"])):
        s = kf(r)
        if s in last:
            out.append((r, r["@t"] - last[s]))
        last[s] = r["@t"]
    return out


_RX = {}


def _rx(p):
    if p not in _RX:
        _RX[p] = ls_regex(p, re.I)
    return _RX[p]


def b64dec(v):
    """base64Decode() [ASSUMPTION]: decoded text, or "" when the value is not valid base64 (yields nothing)."""
    import base64
    import binascii
    try:
        return base64.b64decode(v + "=" * (-len(v) % 4), validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def webshell_rows(tables, ctx=None):
    """WEBSHELL rows (aia_logscale.md, under AIA-03w; shared by AIA-03w and AIA-05): decoded u; is_cmd = command
    header / base64 header whose DECODED text is a command (HDRB64 + DECCMD) / inline code + exec token (200/500) /
    command-token parameter / base64 parameter to a script page whose decoded value is a command (B64DEC, review
    2: a long base64 value alone is no longer evidence); is_secret = inline code + secret token answered 200. One row
    per request (a request matching several branches counts once). Rows with neither are dropped."""
    key = "_ls_ws"
    if key not in tables:
        out = []
        for r in iis(tables):
            st = r["http.response.status_code"]
            m = _rx(B64PARAM.replace("(?<", "(?P<")).search(r["url.query"])
            b64p_dec = b64dec(unquote(m.group("b64p"))) if m else ""
            hdec = [b64dec(v) for v in r["hdr"].values() if _rx(HDRB64.replace("(?<", "(?P<")).search(v)]
            cmd = any(_rx(HDRCMD).search(v) for v in r["hdr"].values()) \
                or any(_rx(DECCMD).search(d) for d in hdec) \
                or (st in (200, 500) and _rx(CODESHAPE).search(r["u"]) and _rx(EXECTOK).search(r["u"])) \
                or (_rx(PAGE).search(r["url.path"]) and _rx(CMDPARAM).search(r["uquery"])) \
                or (_rx(PAGE).search(r["url.path"]) and b64p_dec and _rx(DECCMD).search(b64p_dec))
            sec = st == 200 and _rx(CODESHAPE).search(r["u"]) and _rx(SECRETTOK).search(r["u"])
            if cmd or sec:
                out.append(dict(r, is_cmd=1 if cmd else 0, is_secret=1 if sec else 0))
        tables[key] = out
    return tables[key]


def webshell_groups(tables, span=1800):
    """WEBSHELL rows grouped (aia_logscale.md, review 4): per SOURCE in time order, corr = another qualifying row
    (secret or command, each request once) from the same source within 30 min before or after this one (neighbor()
    both ways); hi_cmd = is_cmd AND corr, hi_sec = is_secret AND corr (a High is carried only by the request that has
    the behaviour, inside its own window); then groupBy([source.ip, host.name]): rows, n_cmd, n_secret, n_corr,
    high_cmd / high_secret = max, last_high = newest High-supporting row. Returns {(src, host): dict}."""
    # 2026-12-13 (design decision A): per source AND host - sort by (source.ip, host.name, @timestamp); corr needs the
    # neighbour to be the same source to the same host
    rows = sorted(webshell_rows(tables), key=lambda r: (r["source.ip"], r["host.name"] or "", r["@t"]))
    out = {}
    for k, r in enumerate(rows):
        prev = rows[k - 1] if k > 0 else None
        nxt = rows[k + 1] if k + 1 < len(rows) else None
        same = lambda o: o is not None and o["source.ip"] == r["source.ip"] and o["host.name"] == r["host.name"]  # noqa: E731
        corr = 1 if ((same(prev) and r["@t"] - prev["@t"] <= span) or
                     (same(nxt) and nxt["@t"] - r["@t"] <= span)) else 0
        hi_cmd = 1 if r["is_cmd"] and corr else 0
        hi_sec = 1 if r["is_secret"] and corr else 0
        g = out.setdefault((r["source.ip"], r["host.name"]), {"rows": 0, "n_cmd": 0, "n_secret": 0, "n_corr": 0,
                                                              "high_cmd": 0, "high_secret": 0, "first": r["@t"],
                                                              "last": r["@t"], "last_high": None,
                                                              "last_high_cmd": None, "last_high_sec": None,
                                                              "last_cmd": None, "last_secret": None})
        g["rows"] += 1
        g["n_cmd"] += r["is_cmd"]
        g["n_secret"] += r["is_secret"]
        g["n_corr"] += corr
        # review 21 (EVHOST): every grouped event's own destination.ip travels with the group (max(ev_hosting))
        g.setdefault("_ev_ips", set()).add(r.get("destination.ip"))
        g["high_cmd"] = max(g["high_cmd"], hi_cmd)
        g["high_secret"] = max(g["high_secret"], hi_sec)
        if hi_cmd or hi_sec:
            g["last_high"] = r["@t"] if g["last_high"] is None else max(g["last_high"], r["@t"])
        # review 5: expiry per behaviour - newest row supporting EACH behaviour (and its High)
        for flag, k in ((hi_cmd, "last_high_cmd"), (hi_sec, "last_high_sec"), (r["is_cmd"], "last_cmd"),
                        (r["is_secret"], "last_secret")):
            if flag:
                g[k] = r["@t"] if g[k] is None else max(g[k], r["@t"])
        g["first"] = min(g["first"], r["@t"])
        g["last"] = max(g["last"], r["@t"])
    return out


IPV4_STRICT = r'^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$'


def ip_parses(ip):
    """ATTACKERIP validity (review 4): strict IPv4 octets AND cidr() parse into 0.0.0.0/0, or an IPv6 literal that
    cidr() places in 2000::/3. Mirrors the production case{}; ipaddress stands in for cidr()'s parser."""
    import ipaddress
    v = (ip or "").strip()
    try:
        if re.match(IPV4_STRICT, v):
            return ipaddress.ip_address(v).version == 4
        if re.match(r'^[0-9A-Fa-f:.]+$', v) and ":" in v:
            a = ipaddress.ip_address(v)
            return a.version == 6 and a in ipaddress.ip_network("2000::/3")
    except ValueError:
        return False
    return False


# import-time self-check (a failure is a discovery problem): malformed candidates never parse
for _bad in ("999.999.999.999", "::::", "1.2.3", "01.2.3.4", "1.2.3.4.5", "", "fe80::1", "203.0.113.5,198.51.100.7"):
    assert not ip_parses(_bad), _bad
for _good in ("203.0.113.5", "8.8.8.8", "2606:4700::1111"):
    assert ip_parses(_good), _good


def block_check(ip, ctx):
    """ATTACKERIP (review 3): (block_ok, why) for the one candidate address. block_ok starts FALSE and becomes
    true only for exactly one public unicast address (NONPUBLIC rejected: the lab treats its documentation-range
    attackers as public via ctx.public_ip, 192.0.2.0/24 stays the lab's own/exclusion range) that is not an
    exclusion (proxy / own server / scanner), not an own server (asset lookup) and not allowlisted."""
    if not ip or "," in ip or " " in ip.strip() or not ip_parses(ip):
        return False, "missing / malformed / not exactly one address (does not parse)"
    if ip_in(ip, LAB_EXCLUSIONS) or ip in ctx.server_ips() or ip in set(ctx.host_ip.values()) or ctx.asset_classes(ip):
        return False, "own server / proxy (aia_block_exclusions.csv)"
    if not ctx.public_ip(ip):
        return False, "not public unicast"
    if ctx.allowlisted(ip):
        return False, "allowlisted"
    return True, ""


def targets(tables, src):
    """TARGETS (review 3): every host the source reached in the web log (host.name) or the firewall
    (destination.ip) - all memberships are resolved per host by ctx."""
    key = "_ls_targets"
    if key not in tables:
        t = {}
        for r in iis(tables):
            # review 5: every alias of the target (host name AND target IP), combined per request
            t.setdefault(r["source.ip"], set()).add("%s|%s" % (r["host.name"] or "", r.get("destination.ip") or ""))
        for r in fw(tables):
            t.setdefault(r["source.ip"], set()).add(r["destination.ip"])
        tables[key] = t
    return sorted(x for x in tables[key].get(src, set()) if x)


def alias_class(ctx, tgt):
    """TARGETS / CLASSSET (review 5): the memberships of every alias of one target ("name|ip") COMBINED; two or more
    classes = "X"; no alias at all = unresolved = "X" (fail closed); untagged on every alias = "B"."""
    parts = [p for p in str(tgt or "").split("|") if p]
    if not parts:
        return "X"
    cs = set()
    for p in parts:
        cs |= ctx.asset_classes(p)
    cs &= set("ABCDE")
    if len(cs) > 1:
        return "X"
    return next(iter(cs)) if cs else "B"


def target_class(ctx, hosts, row_class):
    """CLASSRES over every target: "X" when any target is in a class conflict, "A" when any target is class A
    (block_mode = hold), else the row host's class, except that an E row with a B/C/D target takes that class (only an
    all-E target set is E = no block)."""
    cs = [alias_class(ctx, h) for h in hosts]
    if "X" in cs or row_class == "X":
        return "X"
    if "A" in cs or row_class == "A":
        return "A"
    # 2026-12-12 matrix fix: class E has no IP block (t_classBCD = 0 -> block_ok false). A source that also reached a
    # B/C/D (or untagged = B) host keeps that host's decision; only an all-E target set stays E.
    if row_class in ("B", "C", "D"):
        return row_class
    bcd = [c for c in cs if c in ("B", "C", "D")]
    return bcd[0] if bcd else row_class


def alert(name, t, host, ctx, summary, src_ip=None, tables=None, block_from=None, **kw):
    a = {"Timestamp": iso(t), "host": host_key(host) if host else "", "asset_class": ctx.asset_class(host or ""),
         "summary": summary, "title": name, "host_raw": host or "",
         # review 2: evidence source of this hit (web alerts carry a source IP; host rules are endpoint)
         "via": kw.pop("via", "web" if src_ip else "edr"),
         "evidence": kw.pop("evidence", "web" if src_ip else "endpoint"), "block_ok": False}
    if src_ip:
        # ATTACKERIP (reviews 2/3): exactly one candidate, block only when block_ok. The allowlist flag still lets
        # run_tests.py show an allowlisted source as SUPPRESSED rather than UNEXPECTED.
        ok, why = block_check(src_ip, ctx)
        tg = targets(tables, src_ip) if tables is not None else []
        cls = target_class(ctx, tg, a["asset_class"])
        if cls == "X" and ok:
            ok, why = False, "class conflict on a targeted host"
        if cls == "E" and ok:
            ok, why = False, "class E targets only: notify (SPEC matrix)"
        a["asset_class"] = cls
        a["targets"] = tg
        a["src_ip"] = a["attacker_ip"] = src_ip
        a["allowlisted"] = bool(ctx.allowlisted(src_ip))
        a["block"] = a["block_ok"] = ok
        a["block_mode"] = "hold" if cls == "A" else "expire"
        a["block_from"] = iso(block_from if block_from is not None else t)
        if why:
            a["block_why"] = why
    a.update(kw)
    return a


def _aia09_hit(r, RD, RH):
    return r["http.response.status_code"] == 200 and r["url.path"] != "/" and not RD.search(r["url.path"]) and \
        RH.search(r["url.path"])


def aia09_sweeps(rows, RD, RH, SPAN=300):
    """AIA-09 at sweep completion (review 4, logscale_AIA-09 and the IP score): {(src, host): (sweep_done, [hit rows
    strictly after it])} over the given rows (one query run). 2026-12-13: per source AND host (groupBy([src, srv]))."""
    per = {}
    rows = [r for r in rows if "http.response.status_code" in r and "url.path" in r]    # IIS rows only
    for r in sorted(rows, key=lambda x: (x["source.ip"], (x.get("host.name") or "").lower(), x["@t"])):
        per.setdefault(src_host(r), []).append(r)
    out = {}
    for src, rs in per.items():
        gaps = [None] + [rs[k]["@t"] - rs[k - 1]["@t"] for k in range(1, len(rs))]
        done = None
        for j, r in enumerate(rs):
            win = [k for k in range(j + 1) if r["@t"] - rs[k]["@t"] < SPAN]
            paths = {rs[k]["url.path"] for k in win}
            if len(paths) < 50:
                continue
            c4 = sum(1 for k in win if rs[k]["http.response.status_code"] and 400 <= rs[k]["http.response.status_code"] < 500)
            bg = [gaps[k] for k in win if gaps[k] is not None and gaps[k] <= 20]
            if c4 / len(win) >= 0.8 and bg and stdev(bg) <= percentile(bg, 50):
                done = (r["@t"], j)
                break
        if done is None:
            continue
        hits = [r for r in rs[done[1] + 1:] if r["@t"] > done[0] and _aia09_hit(r, RD, RH)]
        if hits:
            out[src] = (done[0], hits)
    return out


# AIA-04b destination parser (reviews 6 / 7), shared by AIA-04 and the STEPCASE DECODE / WRITE branches
DEST04B = r'''^(([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-\/](c|command)\s+"([^"']|'[^']*')*)([-\/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)'''

_SR = {}


def _srx(p, flags=re.I):
    k = (p, flags)
    if k not in _SR:
        _SR[k] = ls_regex(p, flags)
    return _SR[k]


DECODE_IMG = r'^(certutil|powershell|pwsh|cmd)\.exe$'


def process_step(e):
    """STEPCASE (aia_logscale.md building blocks): the ONE step of a ProcessRollup2 (caller checks web-worker lineage),
    case{} order = SPEC precedence KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY.
    DECODE / WRITE = the AIA-04b destination parser on a certutil / powershell / pwsh / cmd line (decode verb = DECODE)."""
    cl, fn = e.get("CommandLine") or "", e.get("FileName") or ""
    if _srx(CREDKEY).search(cl) and not _srx(KEYLIT).search(cl):      # review 10: never a literal
        return "KEY"
    if _srx(STEP_PRIVESC).search(cl) or _srx(STEP_PRIVESC).search(fn):
        return "PRIVESC"
    if _srx(STEP_PERSIST).search(cl):
        return "PERSIST"
    if _srx(STEP_IMPAIR).search(cl):
        return "IMPAIR"
    if _srx(STEP_DOWNLOAD).search(cl):
        return "DOWNLOAD"
    if _srx(DECODE_IMG).search(fn) and _srx(DEST04B).search(cl) and not re.search(r"\\(App_Data|aspnet_client)\\", cl, re.I):
        return "DECODE" if _srx(STEP_DECODEVERB).search(cl) else "WRITE"
    if _srx(STEP_NETRECON_IMG).search(fn) or _srx(STEP_NETRECON).search(cl):
        return "NETRECON"
    if _srx(STEP_RECON_IMG).search(fn) or _srx(STEP_RECON).search(cl):
        return "RECON"
    if _srx(STEP_VERIFY_IMG).search(fn) or _srx(STEP_VERIFY).search(cl) or _srx(MARKER, re.S).search(cl):
        return "VERIFY"
    return None


def web_cmds(r):
    """The commands one request hands to a shell: logged command header values (HDRCMD), decoded base64 header / parameter
    values that are commands (DECCMD), command parameters to a script page (CMDPARAM value), and the string arguments of
    in-code Process.Start( / .Exec( (quotes, curly quotes and + stripped)."""
    out = [v for v in r["hdr"].values() if _srx(HDRCMD).search(v)]
    out += [d for d in (r.get("_dec") or []) if _srx(DECCMD).search(d)]
    if _srx(PAGE).search(r["url.path"]):
        for m in re.finditer(r"(?:^|&)(?:p|cmd|c|x|code|exec|command|run)=([^&]*)", r["uquery"], re.I):
            if _srx(CMDPARAM).search(m.group(0).lstrip("&")):
                out.append(m.group(1))
    for m in _srx(WSTEP_EXEC.replace("(?<", "(?P<")).finditer(r["u"]):
        out.append(re.sub(r"[\"“”'+]", " ", m.group("execargs")))
    return [x for x in out if x.strip()]


def web_step(r):
    """WEBSTEP (aia_logscale.md building blocks) for one IIS row answered 200 / 500 that is a WEBSHELL row or inline page
    code answered 200. Shell commands -> STEPCASE on the command text (image cmd.exe: it was handed to a shell); else the
    in-code tokens. Returns the step or None."""
    st = r.get("http.response.status_code")
    if st not in (200, 500):
        return None
    ws = r.get("_ws")
    code = bool(_srx(CODESHAPE).search(r["u"]))
    if ws is None and not (st == 200 and code):
        return None
    cmds = web_cmds(r)
    if cmds:
        got = [process_step({"CommandLine": c, "FileName": "cmd.exe"}) for c in cmds]
        got = [g for g in got if g]
        for s_ in ("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE", "NETRECON", "RECON", "VERIFY"):
            if s_ in got:
                return s_
        return None     # review 9 (has_cmd): shell command content that is no step never falls through to in-code tokens
    if not code:
        return None
    # in-code tokens: the same precedence at 200 and 500 (design decision 2026-12-13)
    if _srx(SECRETTOK).search(r["u"]):
        return "KEY"
    if _srx(WSTEP_DOWNLOAD).search(r["u"]) and not _srx(WSTEP_WRITE).search(r["u"]):
        return "DOWNLOAD"
    if _srx(WSTEP_WRITE).search(r["u"]):
        return "WRITE"
    if _srx(WSTEP_RECON).search(r["u"]):
        return "RECON"
    # VERIFY = only the marker probe: the AIA-08w shape (200, no exec / file / secret token); a Response.WriteFile /
    # TransmitFile read-back of staged output is not a step
    if st == 200 and not _srx(EXECTOK).search(r["u"]) and not _srx(WSTEP_NOTVERIFY).search(r["u"]):
        return "VERIFY"
    return None


# ---- 2026-12-13 (design addition): NETRECON / AIA-14 (crowdstrike/aia_logscale.md, ## AIA-14) ---------------------------
NR_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]     # + <INTERNAL_NETS>; the lab's internal range below
NR_LAB_INTERNAL = ["192.0.2.0/24"]
NR_LDAP_PORTS = r'^(389|636|3268|3269)$'
NR_ROLES = r'(^|;)\s*(scanner|management|dc)\s*(;|$)'


def _edr_full(e):
    cn, dom = (e.get("ComputerName") or "").lower(), (e.get("MachineDomain") or "").lower()
    return "%s.%s" % (cn, dom) if dom else "edr:" + cn


def netrecon_rows(tables, ctx):
    """The AIA-14 14n / 14s input rows: (kind, row) with kind "conn" ({host, ident_src, t, dst, port, via, lineage}) for
    the network burst (Falcon NetworkConnectIP4 = edr, FortiGate east-west with an inventory source = fw) and "fail"
    ({host, t, account, via="auth"}) for UserLogonFailed2 whose RemoteAddressIP4 is an inventory host. Internal
    destinations only, never the host's own address; excluded sources (role scanner / management / dc, allowlist)
    dropped by the caller through ctx.netrecon_excluded."""
    nets = NR_INTERNAL + NR_LAB_INTERNAL
    if "_ls_procs" not in tables:
        tables["_ls_procs"] = {(p.get("aid"), p.get("TargetProcessId")): p for p in falcon(tables, "ProcessRollup2")}
    procs = tables["_ls_procs"]
    conns, fails = [], []
    for e in falcon(tables, "NetworkConnectIP4"):
        dst = e.get("RemoteAddressIP4")
        if e.get("event_platform") != "Win" or not ip_in(dst, nets) or dst == e.get("LocalAddressIP4"):
            continue
        p = procs.get((e.get("aid"), e.get("ContextProcessId"))) or {}
        child = bool(p) and _verified_worker(tables, p.get("ParentBaseFileName"), p.get("ParentProcessId"), e.get("aid"))
        conns.append({"host": host_key(e.get("ComputerName")), "full": _edr_full(e), "t": e["@t"], "dst": dst,
                      "port": str(e.get("RemotePort")), "via": "edr", "lineage": child, "src_ip": e.get("LocalAddressIP4")})
    for r in fw(tables):
        h = ctx.host_of_ip(r.get("source.ip"))
        if not h or not ip_in(r.get("destination.ip"), nets) or r.get("destination.ip") == r.get("source.ip"):
            continue
        conns.append({"host": h, "full": None, "t": r["@t"], "dst": r.get("destination.ip"), "port": str(r.get("destination.port")),
                      "via": "fw", "lineage": False, "src_ip": r.get("source.ip")})
    for e in falcon(tables, "UserLogonFailed2"):
        h = ctx.host_of_ip(e.get("RemoteAddressIP4"))
        if not h:
            continue
        fails.append({"host": h, "full": None, "t": e["@t"], "account": e.get("UserName"), "via": "auth",
                      "src_ip": e.get("RemoteAddressIP4")})
    return conns, fails


def netrecon_events(tables, ctx, resolve, window=300, n_ips=20, n_ports=15, ldap=30, spray_window=600, n_accts=10):
    """NETRECON step events (14n per host AND per evidence source, 14s per host), each with ident = the full host name
    (Falcon ComputerName.MachineDomain, or the inventory host through the unique identity map)."""
    import _seq
    conns, fails = netrecon_rows(tables, ctx)

    def excl(h):
        return ctx.netrecon_excluded(h)

    for c in conns + fails:
        if c["full"] is None:
            c["full"] = resolve(c["host"])
        c["ident"] = "%s|%s" % (c["full"], c["via"]) if c["full"] else None
    out = []
    for c in conns:
        if c.get("src_ip") and ctx.netrecon_excluded(c["src_ip"]):
            c["ident"] = None
    for ev in _seq.scan_bursts([c for c in conns if c["ident"]], window=window, n_ips=n_ips, n_ports=n_ports,
                               ldap_burst=ldap, excluded=excl):
        out.append(ev)
    for f in fails:
        if f.get("src_ip") and ctx.netrecon_excluded(f["src_ip"]):
            f["ident"] = None
    for ev in _seq.spray_bursts([f for f in fails if f["ident"]], window=spray_window, n_accounts=n_accts, excluded=excl):
        out.append(ev)
    for ev in out:      # the burst is evaluated per (host, evidence source); the step joins the host's own timeline
        ev["ident"] = ev["ident"].rsplit("|", 1)[0]
    return out
