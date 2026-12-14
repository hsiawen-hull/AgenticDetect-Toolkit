"""Shared pieces of the FortiSIEM rule emulations (fortinet/fortisiem/aia_rules_fortisiem.md). Not an emulation.

Event mapping (lab file -> FortiSIEM event type / attributes; the doc's confirmed + [ASSUMPTION] names):
  sysmon EventID 1   Win-Sysmon-1-Create-Process: procName = Image, parentProcName = ParentImage, command =
                     CommandLine, user = User, hostName = Computer
  sysmon EventID 11  Win-Sysmon-11-FileCreate: fileName = TargetFilename, procName = Image
  sysmon EventID 6   Win-Sysmon-6-Driver-Load: fileName = ImageLoaded
  sysmon EventID 22  Win-Sysmon-22-DNS-Query: destName = QueryName, srcIpAddr = the host's IP (assets fixture)
  System 7045        Win-System-Service-Control-Manager-7045: fileName = ImagePath, serviceName = ServiceName
  Defender 1116/1117 Win-Defender-1116 / -1117: virusName = Threat Name, fileName = Path
  IIS W3C (raw)      IIS-Web-Request: uriStem, uriQuery ('-' -> ''), httpStatusCode (int), srcIpAddr = c-ip,
                     destIpAddr = s-ip, httpUserAgent = cs(User-Agent), rawEventMsg = the raw line, hostName = server
  FortiGate CSV      FortiGate-traffic-forward: srcIpAddr, destIpAddr, destName = hostname, action
hostName is compared as the CMDB device (short host name, lower case) - FortiSIEM resolves every source of one
device to its CMDB name. Groups: AIA-Allowlist -> ctx.allowlisted, AIA-Agentic-Infrastructure -> ctx.ti, AIA-Servers
-> class A-D IPs. REGEXP = Java regex, partial match (re.search); "(?i)" in mid-pattern (the 06 Web SHELL|... form) is
compiled as a whole-pattern flag. Rule windows: "COUNT(*) >= k within W s" = some W-second span holding k events of
the group; FOLLOWED_BY = an SP1 event before an SP2 event within W; "AND NOT" = no Child event within W of the
Reached event (both sides of it).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import ts, iso, host_key, public_unicast  # noqa: E402,F401

WEBWORKER = r'(?i)\\(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$'
SHELL = r'(?i)\\(cmd|powershell|pwsh)\.exe$'
WEBWORKER_PAGE = r'(?i)\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$'   # review 4: page writers (no java)
MARKER = r'''\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+[\x22']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))[\x22']?\s*([&;|\x22')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]'''
CREDKEY = r'(?i)ValidationKeyInternal|DecryptionKeyInternal|MachineKeySection|s_autogenKeys|AutoGenKeys|GetApplicationConfig|machineKey|validationKey|decryptionKey|OpenWebConfiguration|web\.config'
TAMPER = r'(?i)Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion|sc(\.exe)?\s+(stop|delete|config)\s+\S*(WinDefend|Sense|MsMpSvc|WdFilter|CSFalcon|SentinelAgent|ekrn|SAVService)|sc(\.exe)?\s+create\s.*binPath=\s*\S*\\(ProgramData|Temp|Users\\Public)\\|type=\s*kernel|fltmc(\.exe)?\s+unload|wevtutil(\.exe)?\s+cl|bcdedit.*(safeboot|recoveryenabled\s+no)|vssadmin.*delete\s+shadows'
KILLER = r'(?i)\\(EDRKillShifter|edrsandblast|RealBlindingEDR|AuKill|Terminator|spyboy|Backstab|KillAV|Blackout|gmer)[^\\]*\.exe$'
BADDRV = r'(?i)\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public)\\.*\.sys$'
EXPLOIT = r'(?i)WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(/|\\|%2f|%5c)|%2e%2e|%252e|%c0%af|::\$DATA|aspnet_client/system_web/\d+_\d+_\d+'
EXPLOITSHAPE = r'(?i)”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current'   # 2026-12-13: exploit-shaped part of EXPLOIT
SCRIPTPAGE = r'(?i)\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$'
LLMPATH = r'(?i)^/(v1/(models|chat/completions|completions|messages|embeddings)|api/(chat|generate|tags)|ollama/|\.well-known/ai-plugin\.json|openai/)'
UPLOADPAGE = r'(?i)/(attach|upload|files?|media|temp|tmp)[^/]*/[^/]+\.(aspx|ashx|asmx|asp|jsp|jspx|php)$'
AGENTUA = r'(?i)^(Mozilla/5\.0|curl/7\.88\.\d+|python-requests/[\d.]+|python-httpx/[\d.]+|aiohttp/[\d.]+|Go-http-client/[\d.]+|norma/0\.4)$|nemesiis'
LLMDOMAIN = r'(?i)(^|\.)(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro)$'
STATIC = r'(?i)\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$'
CODE = r'(?i)End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$: ]|%3C%25[@=#$:+ ]|%3C%25%(40|3D|23|24|3A|20)'
EXECW = r'(?i)WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20| )*/c|powershell'
SECRETW = r'(?i)MachineKey|ValidationKey|DecryptionKey|MachineKeySection|ConnectionStrings|web\.config'
BUILD = r'(?i)WinSxS.*aspnet_webadmin.*_4\.0\.\d{4,5}\.\d{1,4}_'
ENCALNUM = r'(?i)%(3[0-9]|4[1-9A-F]|5[0-9A]|6[1-9A-F]|7[0-9A])'
CMDPARAM = r'(?i)(^|&)(cmd|c|command|exec|run|shell)=([^&]*(\+|%20|%26|%7C|%3B|%22|%27|%28|%5C|\||;|\(|\\))?(net1?(\+|%20)+(user|group|localgroup|view)|cmd(\.exe)?(\+|%20)*(/|%2F)c(\+|%20|&|$)|reg(\+|%20)+(save|query|add)|(type|dir)(\+|%20)+\S*(%5C|\\|web\.config)|(whoami|hostname|ipconfig|systeminfo|netstat|tasklist|cmdkey|nltest|powershell|pwsh|certutil|findstr|wmic)((\.|%2E)exe)?(\+|%20|%26|%7C|%3B|%3E|%22|%27|%29|&|\||;|>|$))'
WEBROOT = r'(?i)\\(inetpub\\[^\\]+|wwwroot|htdocs|webapps|www|public_html)\\'
STG_DISC = r'(?i)\b(whoami|hostname|ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|nslookup|dsquery)(\.exe)?\b|\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|Get-AD(User|Computer|Group)|Get-(WmiObject|CimInstance)\s+Win32_'
STG_CRED = r'(?i)machinekey|autogenkeys|validationkey|decryptionkey|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\b(password|connectionstring|machinekey)|godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato'
STG_DL = r'(?i)certutil.*-urlcache|bitsadmin.*/transfer|Invoke-WebRequest|\biwr\b|DownloadString|DownloadFile|Start-BitsTransfer|curl(\.exe)?\s.*-o\s|wget\s'
STG_PERS = r'(?i)schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|New-Service|Register-ScheduledTask|CurrentVersion\\Run|\s/add\b'
STG_EVADE = r'(?i)Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|ExclusionPath|advfirewall\s+set|wevtutil(\.exe)?\s+cl\b|Clear-EventLog|fltmc(\.exe)?\s+unload|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete'
SHAREDID = r'(?i)IIS APPPOOL\\|\\DefaultAppPool$|NETWORK SERVICE'   # review 3: hunting only, never lineage
DEPLOYPATH = r'^$'     # <DEPLOYPATH>: district placeholder, empty ("^$") in the lab
APPWRITE = r'^$'       # <APPWRITE>: district placeholder, empty ("^$") in the lab
BLOCKS = [WEBWORKER, SHELL, MARKER, CREDKEY, TAMPER, KILLER, BADDRV, EXPLOIT, SCRIPTPAGE, LLMPATH, UPLOADPAGE, AGENTUA,
          LLMDOMAIN, STATIC, CODE, EXECW, SECRETW, BUILD, ENCALNUM, CMDPARAM, WEBROOT, STG_DISC, STG_CRED, STG_DL,
          STG_PERS, STG_EVADE]
_C = {}


def rx(p):
    if p not in _C:
        flags = 0
        if "(?i)" in p:
            flags, p2 = re.I, p.replace("(?i)", "")
        else:
            p2 = p
        _C[p] = re.compile(p2, flags)
    return _C[p]


def m(p, v):
    return bool(rx(p).search(v or ""))


def events(tables, ctx):
    """All lab rows as FortiSIEM events (cached)."""
    if "_fsm" in tables:
        return tables["_fsm"]
    ev = []
    for r in tables.get("sysmon", []):
        hn, t, eid = host_key(r.get("Computer")), ts(r.get("UtcTime")), r.get("EventID")
        if eid == 1:
            ev.append({"eventType": "Win-Sysmon-1-Create-Process", "t": t, "hostName": hn, "hostFull": (r.get("Computer") or "").lower(), "procName": r.get("Image"),
                       "parentProcName": r.get("ParentImage"), "command": r.get("CommandLine"), "user": r.get("User"),
                       "procId": r.get("ProcessId"), "parentProcId": r.get("ParentProcessId"),
                       "procGuid": r.get("ProcessGuid"), "parentProcGuid": r.get("ParentProcessGuid")})
        elif eid == 11:
            ev.append({"eventType": "Win-Sysmon-11-FileCreate", "t": t, "hostName": hn, "hostFull": (r.get("Computer") or "").lower(), "fileName": r.get("TargetFilename"),
                       "procName": r.get("Image"), "user": r.get("User") or "", "procId": r.get("ProcessId"),
                       "procGuid": r.get("ProcessGuid")})
        elif eid == 6:
            ev.append({"eventType": "Win-Sysmon-6-Driver-Load", "t": t, "hostName": hn, "hostFull": (r.get("Computer") or "").lower(), "fileName": r.get("ImageLoaded"),
                       "signed": str(r.get("Signed", "")).lower()})
        elif eid == 3 and str(r.get("Initiated", "")).lower() == "true":
            # 2026-12-13 (NETRECON): Win-Sysmon-3-Network-Connect, outbound only [ASSUMPTION: attribute names]
            ev.append({"eventType": "Win-Sysmon-3-Network-Connect", "t": t, "hostName": hn,
                       "hostFull": (r.get("Computer") or "").lower(), "procName": r.get("Image"),
                       "procGuid": r.get("ProcessGuid"), "srcIpAddr": r.get("SourceIp"),
                       "destIpAddr": r.get("DestinationIp"), "destIpPort": int(r.get("DestinationPort") or 0)})
        elif eid == 22:
            ev.append({"eventType": "Win-Sysmon-22-DNS-Query", "t": t, "hostName": hn, "hostFull": (r.get("Computer") or "").lower(), "destName": r.get("QueryName"),
                       "srcIpAddr": ctx.host_ip.get(hn), "procName": r.get("Image")})
    ps = tables.get("powershell")
    if ps is None:     # PowerShell 4104 rows (powershell.jsonl, review 2); read directly if the loader has no table
        ps = []
        p = os.path.join(getattr(ctx, "outdir", "") or "", "powershell.jsonl")
        if os.path.isfile(p):
            import json
            with open(p, encoding="utf-8") as fh:
                ps = [json.loads(l) for l in fh if l.strip()]
    for r in ps:
        if str(r.get("EventID")) == "4104":
            ev.append({"eventType": "Win-PowerShell-4104", "t": ts(r.get("UtcTime")), "hostName": host_key(r.get("Computer")),
                       "scriptBlockText": r.get("ScriptBlockText") or "", "procId": r.get("ProcessId")})
    for r in tables.get("windows_system", []):
        if str(r.get("EventID")) == "7045":
            ev.append({"eventType": "Win-System-Service-Control-Manager-7045", "t": ts(r.get("UtcTime")),
                       "hostName": host_key(r.get("Computer")), "fileName": r.get("ImagePath"), "serviceName": r.get("ServiceName"),
                       "signed": str(r.get("Signed", "")).lower()})   # 7045 has no signature: "" = unknown
    for r in tables.get("windows_security", []):
        # 2026-12-13 (NETRECON spray): Win-Security-4625 / -4771 logged on the DC; srcIpAddr = IpAddress (4771: the
        # ::ffff: form unwrapped by the parser [ASSUMPTION]), user = TargetUserName, srcName = WorkstationName
        if str(r.get("EventID")) in ("4625", "4771"):
            ip = (r.get("IpAddress") or "").replace("::ffff:", "")
            ev.append({"eventType": "Win-Security-%s" % r.get("EventID"), "t": ts(r.get("UtcTime")),
                       "hostName": host_key(r.get("Computer")), "srcIpAddr": ip, "user": r.get("TargetUserName"),
                       "srcName": r.get("WorkstationName") or ""})
    for r in tables.get("windows_defender", []):
        ev.append({"eventType": "Win-Defender-%s" % r.get("EventID"), "t": ts(r.get("UtcTime")),
                   "hostName": host_key(r.get("Computer")), "virusName": r.get("Threat Name"), "fileName": r.get("Path")})
    for r in tables.get("iis", []):
        q = r.get("cs-uri-query") or ""
        try:
            st = int(r.get("sc-status"))
        except (TypeError, ValueError):
            st = None
        ev.append({"eventType": "IIS-Web-Request", "t": r["_ts"], "hostName": host_key(r.get("_host")),
                   "hostFull": (r.get("_host") or "").lower(),
                   "uriStem": r.get("cs-uri-stem") or "", "uriQuery": "" if q == "-" else q, "httpStatusCode": st,
                   "srcIpAddr": r.get("c-ip"), "destIpAddr": r.get("s-ip"), "httpUserAgent": r.get("cs(User-Agent)") or "",
                   "rawEventMsg": r.get("_raw"),
                   # review 6: httpCmdHeader = the parsed VALUE of the logged command-header fields only (custom parser
                   # attribute; never the raw line, which also holds the query, user agent and referer)
                   "httpCmdHeader": " ".join(v for k, v in r.items() if k.lower() in CMD_HEADER_FIELDS and v and v != "-")})
    for r in tables.get("fw_fortigate", []):
        et = r.get("eventtime") or ""
        t = int(et) / 1e9 if et.isdigit() and len(et) > 12 else ts("%s %s" % (r.get("date"), r.get("time")))
        ev.append({"eventType": "FortiGate-traffic-%s" % (r.get("subtype") or "forward"), "t": t, "hostName": "",
                   "srcIpAddr": r.get("srcip"), "destIpAddr": r.get("dstip"), "destName": r.get("hostname") or "",
                   "action": r.get("action")})
    ev.sort(key=lambda e: e["t"] or 0)
    tables["_fsm"] = ev
    return ev


CMD_HEADER_FIELDS = ("cs(x-c)", "cs(x-cmd)", "cs(x-command)", "cs(x-exec)")   # review 6: the httpCmdHeader parser fields


JAVAAPP = r'^$'        # <JAVAAPP>: district placeholder (verified app-server JVM image paths), empty ("^$") in the lab


def is_lineage_worker(img):
    """2026-12-13 (round 8): <WEBWORKER_PAGE> or a verified app-server JVM image (<JAVAAPP>); a bare java/javaw parent is
    not lineage (Sysmon 1 has no parent command line to verify it)."""
    return m(WEBWORKER_PAGE, img) or (bool(img) and m(JAVAAPP, img) and JAVAAPP != r'^$')


def lineage(e):
    """<LINEAGE> (review 3; 2026-12-13 Java fix): the parent image is a web worker, or the grandparent image is
    (FortiEDR-style parsers; the lab's Sysmon rows carry none). A shared service identity (app pool, NETWORK SERVICE)
    is NOT lineage."""
    return is_lineage_worker(e.get("parentProcName")) or is_lineage_worker(e.get("grandparentProcName"))


def lineage_join(e, evs, window=120):
    """<LINEAGE-JOIN> (review 4): e's parent process is a shell started by a web worker on the same host, joined
    on the Sysmon ProcessGuid (Shell.procGuid = e.parentProcGuid), never the reusable PID; Sysmon 1 only (4688 has no
    GUID: not built). The shell started before e within the window."""
    if not e.get("parentProcGuid") or e.get("eventType") != "Win-Sysmon-1-Create-Process":
        return False
    return any(proc(s) and s["hostName"] == e["hostName"] and s.get("procGuid") == e["parentProcGuid"] and
               s.get("eventType") == "Win-Sysmon-1-Create-Process" and
               m(SHELL, s.get("procName")) and is_lineage_worker(s.get("parentProcName")) and
               s["t"] <= e["t"] <= s["t"] + window for s in evs)


def unsigned(e):
    """<UNSIGNED>: positive signature evidence that the image is unsigned ("" = no signature data = not unsigned)."""
    return (e.get("signed") or "") in ("false", "0", "unsigned")


def proc(e):
    return e["eventType"] in ("Win-Sysmon-1-Create-Process", "Win-Security-4688")


def iis(e):
    return e["eventType"].startswith("IIS-Web-")


def not_allow(ctx, e):
    return not ctx.allowlisted(e.get("srcIpAddr") or "")


def count_in_window(evs, k, w, distinct=None):
    """COUNT(*) >= k (or COUNT(DISTINCT attr) >= k) within some w-second span: the first qualifying (start, end,
    events) or None."""
    evs = sorted(evs, key=lambda e: e["t"])
    j = 0
    for i in range(len(evs)):
        while evs[i]["t"] - evs[j]["t"] > w:
            j += 1
        win = evs[j:i + 1]
        n = len({distinct(e) for e in win}) if distinct else len(win)
        if n >= k:
            return win
    return None


def group(evs, key):
    g = {}
    for e in evs:
        g.setdefault(key(e), []).append(e)
    return g


def evidence_of(rule_name):
    """Evidence class of a rule (Conventions, review 2): endpoint / web / fw."""
    n = re.match(r"AIA-(\d\d)(\w*)", rule_name or "")
    if not n:
        return "web"
    num, suf = n.group(1), n.group(2)
    if num == "14":      # 2026-12-13 NETRECON: c / s / p / l = endpoint (Sysmon), f = firewall, a = auth log
        return {"f": "fw", "a": "auth"}.get(suf[:1], "edr")
    if num in ("01", "02", "04", "08") and not suf.startswith("w") or (num == "03" and suf[:1] in ("a", "b")) or \
            (num == "06" and suf != "w"):
        return "edr"
    if num in ("11", "12"):
        return "fw"
    return "web"


# review 3: the `[block]` copies (aia_response_fortisiem.md, AIA-Block) - the only rules whose incident may carry
# [R]; AIA-11o [block] carries [D] on the destination. Every other rule has block_ok = False.
BLOCK_RULES = {"AIA-03c", "AIA-03c1", "AIA-05", "AIA-05a1", "AIA-05a-ips", "AIA-05a-ips2", "AIA-05e1", "AIA-05f1",
               "AIA-07a", "AIA-07b", "AIA-07c", "AIA-07d", "AIA-08w"}


def rule_id(rule_name):
    m_ = re.match(r"(AIA-\d\d[a-z0-9]*(-ips2?)?)", rule_name or "")
    return m_.group(1) if m_ else ""


def blockable(ip, ctx):
    """<BLOCKABLE> incl. <PUBLIC>: one public unicast address (lab: documentation ranges count as public), not an
    internal / own-server address, not allowlisted (AIA-Proxies / AIA-Proxied-Sites: the lab's proxies are internal)."""
    return bool(ip) and public_unicast(ip, getattr(ctx, "lab_public", ())) and ip not in ctx.server_ips() and not ctx.asset_classes(ip) and \
        not ctx.allowlisted(ip)


def alert(rule_name, evs, ctx, summary, **kw):
    e0 = evs[0]
    a = {"Timestamp": iso(evs[-1]["t"]), "host": e0.get("hostName") or "", "hostFull": e0.get("hostFull") or "",
         "asset_class": ctx.asset_class(
        e0.get("hostName") or e0.get("destIpAddr") or ""), "summary": "%s: %s" % (rule_name.split(":")[0], summary),
         "title": rule_name, "first_ts": iso(evs[0]["t"])}
    if e0.get("srcIpAddr") and iis(e0) or e0["eventType"].startswith("FortiGate"):
        a["src_ip"] = e0.get("srcIpAddr")
    a["via"] = evidence_of(rule_name)
    m_ = re.search(r"\b(High|Medium|Low|Booster)\b", rule_name.split(":")[0])
    if m_:
        a["confidence"] = m_.group(1)
    a["rule"] = rule_id(rule_name)
    a["block_ok"] = a["rule"] in BLOCK_RULES and blockable(a.get("src_ip"), ctx)
    if a["rule"] in BLOCK_RULES and iis(e0):
        # review 7 (<ONECLASS>, aia_rules_fortisiem.md Conventions): the web [block] copies group by srcIpAddr,
        # hostName AND destIpAddr and act only when the CMDB memberships of the host name and of every destination IP,
        # combined, are exactly one class (both untagged = B); a missing alias or any conflict = class X, no [R]. The
        # round-6 copies grouped by srcIpAddr + hostName and the policy resolved the host name alone (test lab atk36).
        d = getattr(ctx, "direct", {})
        names = {e.get("hostName") or "" for e in evs}
        dests = {e.get("destIpAddr") or "" for e in evs}
        if "" in names or "" in dests:
            a["asset_class"] = "X"
        else:
            cs = set().union(*(d.get(k, set()) for k in names | dests))
            a["asset_class"] = "B" if not cs else (next(iter(cs)) if len(cs) == 1 else "X")
        a["platform_class"] = True
        a["_ev_ips"] = sorted(dests - {""})      # review 21: the incident's own server address(es) (destIpAddr)
    a.update(kw)
    return a


# ---- 2026-12-13 STEP model (SPEC "High = sequence"; aia_rules_fortisiem.md "Step regexes"). Java regex, "(?i)" whole
# pattern, \x22 = a double quote (so the pattern sits inside command REGEXP "..." unescaped, like MARKER / DESTPAGE).
STP_VERIFY = r'''(?i)(^|[\s\x22'&|;(\\/])(whoami|hostname)(\.exe)?([\s\x22'&|;)]|$)'''
STP_RECON = r'(?i)\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|nslookup|dsquery)(\.exe)?\b|Get-AD(User|Computer|Group)|Get-(WmiObject|CimInstance)\s+Win32_|/etc/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bGet-ChildItem\b|Directory(\]::|\.)Get(Files|Directories)|\b(type|more|Get-Content|gc|cat)\b.*\b(web|machine)\.config\b'
STP_DL = r'(?i)certutil(\.exe)?\b.*[-/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*/transfer|DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|Net\.WebClient|\b(curl|wget)(\.exe)?\b.*https?://'
STP_PERS = r'(?i)schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|New-Service|Register-ScheduledTask|New-ScheduledTask|CurrentVersion\\Run|\s/add\b|crontab|systemctl\s+enable|__EventFilter|CommandLineEventConsumer|\buseradd\b'
STP_PRIVESC = r'(?i)godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato|roguepotato|localpotato|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\bpassword|/etc/shadow'
STP_PRIVIMG = r'(?i)\\(procdump(64)?|mimikatz|ntdsutil|[^\\]*potato[^\\]*|printspoofer[^\\]*)\.exe$'
STP_KEY = r'''(?i)\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[\x22']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+\x22?)aspnet_regiis(\.exe)?\x22?\s+(.*\s)?[-/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b'''
# review 10: KEY READ (an executable read: AIA-03a, High alone) and the output-only literal exclusion (never KEY)
STP_KEYREAD = r'''(?i)\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[\x22']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+\x22?)aspnet_regiis(\.exe)?\x22?\s+(.*\s)?[-/]p(d|df|x)\b'''
# review 11 (design decision 2026-12-13): KEY tiers. STP_KEYEXPR = STP_KEYREAD without the aspnet_regiis string
# (KEY EXPRESSION: AIA-03e, High, page only); KEY PROVEN = procName STP_REGIIS (the image) + command STP_KEYSW (AIA-03a)
STP_KEYEXPR = r'''(?i)\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[\x22']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)'''
STP_REGIIS = r'(?i)\\aspnet_regiis\.exe$'
STP_KEYSW = r'(?i)\s[-/]p(d|df|x)\b'
STP_KEYLIT = r'''(?i)(^|\s[-/]c(ommand)?\s+)[\x22']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|\x22[^\x22$]*\x22|[^'\x22$&|<>;()]*))?\s*[\x22']?\s*$'''
STP_IMPAIR = r'(?i)Set-MpPreference\b.*-Disable|Add-MpPreference\b.*-Exclusion|DisableRealtimeMonitoring|DisableAntiSpyware|ExclusionPath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|Clear-EventLog|\bsc(\.exe)?\s+(stop|delete|config)\s+(WinDefend|Sense|WdFilter|WdBoot|WdNisSvc|MsSense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(WinDefend|Sense)|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete'
STP_DECVERB = r'(?i)certutil|[-/]decode(hex)?\b|FromBase64String|base64\s+(-d|--decode)'
PAGEPROC = r'(?i)\\(certutil|powershell|pwsh|cmd)\.exe$'
# Web step tokens for INLINE CODE that runs inside the worker (2026-12-13 SPEC web steps, refinement 2): in-process
# secret reads (SECRETW) = KEY, downloads without a file write = DOWNLOAD, file writes = WRITE, MapPath / directory
# listing = RECON. A COMMAND handed to a shell (the logged command-header value, a command parameter of a shell page,
# the string inside Process.Start( / .Exec() is classified with the HOST step predicates (STP_*), exactly like the EDR
# process event of the same action, so one action never lands on two step names.
WS_DLCODE = r'(?i)DownloadString|DownloadData|HttpWebRequest|WebRequest\.Create'
WS_WRITE = r'(?i)File\.(WriteAllBytes|WriteAllText|AppendAllText)|StreamWriter|SaveAs\(|DownloadFile\('
WS_RECON = r'(?i)MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories|Enumerate)|GetLogicalDrives'
WS_FILEREAD = r'(?i)Response\.(WriteFile|TransmitFile)|File\.(ReadAllText|ReadAllBytes)'
WS_EXEC = r'(?i)(Process\.Start|ProcessStartInfo|\.Exec)\s*\(([^)]*)\)'
WS_PARAM = r'(?i)(^|&)(cmd|c|command|exec|run|shell)=([^&]*)'
HDRCMD = r'''(?i)(^|[\s+\x22'&|;(\\])(cmd(\.exe)?(\s|\+|%20)+/c|powershell(\.exe)?(\s|\+|%20)+-|pwsh(\.exe)?(\s|\+|%20)+-|certutil(\.exe)?(\s|\+|%20)|net1?(\s|\+|%20)+(user|localgroup|group)|(whoami|hostname|ipconfig|systeminfo|tasklist|findstr)(\.exe)?([\s+\x22'&|;)>]|%20|$))'''
DESTPAGE_RX = r'''(?i)^(([^\x22'^]|\^.|\x22[^\x22]*\x22|'[^']*')*|[^\x22']*\s[-/](c|command)\s+\x22([^\x22']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?(\x22[^\x22]*\x22|'[^']*'|[^\s\x22']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&\x22']|\x22[^\x22]*\x22|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)(\x22[^\x22]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\x22]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)\x22|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s\x22'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s\x22'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s\x22');&|,]|$)'''   # = <DESTPAGE> (paste-in regex; fortisiem_AIA-04 binds it)
# 2026-12-13 (NETRECON, SPEC steps table): the host itself enumerating the domain / the network (command form under the
# worker lineage); precedence between WRITE and RECON (`net group "Domain Admins" /domain` = NETRECON, never also RECON)
STP_NETRECON = r'(?i)\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp'
STP_NETRIMG = r'(?i)\\(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)\.exe$'
STEP_ORDER = ("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE", "NETRECON", "RECON", "VERIFY")
INTERNAL_NETS = ("192.0.2.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")   # Group:AIA-Internal-Nets (lab)


def host_step(e):
    """The ONE step of a worker-lineage process event under the SPEC precedence (caller checks lineage), or None."""
    c, p = e.get("command") or "", e.get("procName") or ""
    if m(STP_KEY, c) and not m(STP_KEYLIT, c):      # review 10: never an output-only literal
        return "KEY"
    if m(STP_PRIVESC, c) or m(STP_PRIVIMG, p):
        return "PRIVESC"
    if m(STP_PERS, c):
        return "PERSIST"
    if m(STP_IMPAIR, c):
        return "IMPAIR"
    if m(STP_DL, c):
        return "DOWNLOAD"
    if m(PAGEPROC, p) and m(DESTPAGE_RX, c):
        return "DECODE" if m(STP_DECVERB, c) else "WRITE"
    if m(STP_NETRECON, c) or m(STP_NETRIMG, p):
        return "NETRECON"
    if m(STP_RECON, c):
        return "RECON"
    if m(STP_VERIFY, c) or m(MARKER, c):
        return "VERIFY"
    return None


def _code(p, e):
    return m(p, e.get("uriStem")) or m(p, e.get("uriQuery"))


def _udec(v):
    """The IIS parser's decoded value (+ = space, %xx) [ASSUMPTION in the rule file: a decoded command attribute]."""
    from urllib.parse import unquote_plus
    return unquote_plus(v or "")


def web_commands(e):
    """Command strings handed to a shell by this request: the command-header value, the command parameter of a script
    page, and the string argument of Process.Start( / ProcessStartInfo( / .Exec( in inline code (when that code reads
    the command from a header, the header value is the command)."""
    out = []
    if e.get("httpCmdHeader") and m(HDRCMD, e.get("httpCmdHeader")):
        out.append(_udec(e["httpCmdHeader"]))
    if m(SCRIPTPAGE, e.get("uriStem")) and m(CMDPARAM, e.get("uriQuery")):
        out += [_udec(x[2]) for x in rx(WS_PARAM).findall(e.get("uriQuery") or "")]
    for part in (e.get("uriStem"), e.get("uriQuery")):
        for x in rx(WS_EXEC).findall(_udec(part)):
            if "headers(" not in x[1].lower():
                out.append(x[1].replace("\u201c", '"').replace("\u201d", '"'))
    return [c for c in out if c.strip()]


def web_step(e):
    """AIA-SEQ-w feeder rules: the step of one code-ran IIS request (status 200/500, inline code or a command-bearing
    script-page request), one step per request, SPEC web precedence over the union of the command step (host
    predicates) and the in-code step: KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > RECON > VERIFY."""
    if not iis(e) or e.get("httpStatusCode") not in (200, 500):
        return None
    code = _code(CODE, e)
    cmdpage = m(SCRIPTPAGE, e.get("uriStem")) and (m(CMDPARAM, e.get("uriQuery")) or m(HDRCMD, e.get("httpCmdHeader")))
    if not (code or cmdpage):
        return None
    cand = set()
    for c in web_commands(e):
        st = host_step({"command": c, "procName": "\\cmd.exe"})
        if st:
            cand.add(st)
    if code:
        if _code(SECRETW, e):
            cand.add("KEY")
        if _code(WS_WRITE, e):
            cand.add("WRITE")
        elif _code(WS_DLCODE, e):
            cand.add("DOWNLOAD")
        if _code(WS_RECON, e):
            cand.add("RECON")
        if not cand and e.get("httpStatusCode") == 200 and not _code(EXECW, e) and not _code(SECRETW, e) and \
                not _code(WS_FILEREAD, e):
            cand.add("VERIFY")          # the marker probe = the AIA-08w shape answered 200 (no exec / file / secret token);
            #                             a read-back of staged output (Response.WriteFile / TransmitFile) is no step
    for s_ in STEP_ORDER:
        if s_ in cand:
            return s_
    return None


def web_steps(tables, ctx):
    """[(event, step)] for every web step request, the step tied to the IIS REPORTING server (hostName of the IIS event
    = the device that wrote the log; never the client cs-host)."""
    out = []
    for e in events(tables, ctx):
        if iis(e) and not_allow(ctx, e):
            s = web_step(e)
            if s:
                out.append((e, s))
    return out


def windowed(evs, key, w=120):
    """Incident grouping as the rule editor does it: group by `key`, one incident per w-second span (COUNT >= 1)."""
    out = []
    for g in group(sorted(evs, key=lambda e: e["t"]), key).values():
        cur = []
        for e in g:
            if cur and e["t"] - cur[0]["t"] > w:
                out.append(cur)
                cur = []
            cur.append(e)
        if cur:
            out.append(cur)
    return out
