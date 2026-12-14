"""Shared pieces of the Microsoft Sentinel analytics-rule emulations (microsoft/sentinel/rules/*.yaml). Not an emulation.

Every Sentinel rule starts with the same watchlist block; it is emulated once here:
  AIA_AssetClass -> ClassByHost (HostKey) then ClassByIP (TargetIP), untagged = B        (ctx.asset_class)
  AIA_Allowlist  -> AllowNets (IP/CIDR, ipv4_is_in_any_range on SrcIP) and AllowHosts    (ctx.allowlisted)
  AIA_Config     -> Mode (title token only; not used by the emulation)
W3CIISLog: scStatus compared as int (the AMA column is int; the lab writes it as a string). Row = tostring(pack_all())
is the JSON of the whole row. url_decode() -> urllib.parse.unquote (no '+' -> space); the rules call
url_decode(replace_string(x, "+", " ")) since review 1 -> url_decode_plus(). Other KQL approximations: _kql.py.
"""
import json
import os
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, ts, iso, ip_in  # noqa: E402,F401


def status(r, col="scStatus"):
    try:
        return int(str(r.get(col)).strip())
    except (TypeError, ValueError):
        return None


def iis(tables):
    """W3CIISLog rows with _t (epoch), _status (int), _row (review 6: the rules' Row = strcat(csUriStem, "?",
    csUriQuery) - the parsed request fields only, never pack_all(), whose user agent / referer could carry exploit words)."""
    if "_sent_iis" in tables:
        return tables["_sent_iis"]
    out = []
    for r in tables.get("W3CIISLog", []):
        x = dict(r)
        x["_t"], x["_status"] = ts(r.get("TimeGenerated")), status(r)
        x["_row"] = "%s?%s" % (r.get("csUriStem") or "", r.get("csUriQuery") or "")
        out.append(x)
    out.sort(key=lambda x: x["_t"])
    tables["_sent_iis"] = out
    return out


def url_decode(s):
    return urllib.parse.unquote(s or "")


def url_decode_plus(s):
    """url_decode(replace_string(s, "+", " ")): '+' as space, then percent-decoding (review 1)."""
    return urllib.parse.unquote((s or "").replace("+", " "))


def cef_url(r):
    """coalesce(RequestURL, extract(@"request=([^ ]+)", 1, AdditionalExtensions)) - empty strings skipped."""
    import re
    u = r.get("RequestURL") or ""
    if u:
        return u
    m = re.search(r"request=([^ ]+)", r.get("AdditionalExtensions") or "")
    return m.group(1) if m else ""


def suppressed(ctx, src_ip, hk):
    """where not(ipv4_is_in_any_range(SrcIP, AllowNets)) and HostKey !in (AllowHosts)."""
    return (src_ip and ctx.allowlisted(src_ip)) or (hk and ctx.allowlisted(hk))


TARGET_IP_CAP = 20


def klass(ctx, hk, target_ip=None):
    """review 2: AllClasses = set_union(HostClasses, IPClasses) (every membership kept, host/IP aliases resolved);
    more than one class = "X" (conflict: notify only, no automated action), none = "B" (untagged)."""
    # review 4: target_ip may be a list = EVERY target IP of the grouped row (make_set(sIP), resolved before the
    # class decision); a row with no host and no target IP is unresolved -> "X" (fail closed: no BlockOK)
    tips = [x for x in (target_ip if isinstance(target_ip, (list, tuple, set)) else [target_ip]) if x]
    if not hk and not tips:
        return "X"
    # review 5: make_set(sIP, 21) - more than 20 distinct target IPs = a truncated alias set = "X" (fail closed)
    if len(set(tips)) > TARGET_IP_CAP:
        return "X"
    cs = (ctx.asset_classes(hk or "") if hk else set())
    for t in tips:
        cs |= ctx.asset_classes(t)
    cs &= set("ABCDE")
    if len(cs) > 1:
        return "X"
    return next(iter(cs)) if cs else "B"


def alert(aia_title, t, hk, ctx, summary, src_ip=None, target_ip=None, **kw):
    a = {"Timestamp": iso(t) if isinstance(t, float) else t, "host": hk, "asset_class": klass(ctx, hk, target_ip),
         "summary": summary, "title": aia_title}
    # v0.1.2-test: the alert's target IPs (TargetIPs of the web / edge rules), read by the pilot filter (pilot_ok)
    a["_tips"] = [x for x in (target_ip if isinstance(target_ip, (list, tuple, set)) else [target_ip]) if x]
    if kw.get("confidence"):     # the title carries [ClassX][Confidence] as the production AIA_Title does
        a["title"] = "%s [Class%s][%s]" % (aia_title, a["asset_class"], kw["confidence"])
    if src_ip:
        a["src_ip"] = src_ip
    a.update(kw)
    if "block_ok" not in a:      # review 3: the rule's BlockOK / AttackerIP (web / edge rules); endpoint rules never block
        a["block_ok"] = bool(src_ip) and block_ok(ctx, src_ip, a["asset_class"])
    if not a["block_ok"]:
        a["attacker_ip"] = ""
    if "support_ts" not in a:
        a["support_ts"] = a["Timestamp"]
    return a


# ---- review 2: the shared AIA-03w / AIA-05 qualifying-request block (verbatim regexes; both rules carry it) --------
import base64 as _b64
import re as _re
from _framework import kql_regex as _kre  # noqa: E402

Q_SCRIPT = r'(?i)\.(aspx|ashx|asmx|asp|cer|asa|php[0-9]?|phtml|jsp|jspx)$'
Q_CODESHAPE = r'(?i)End[+ ]Sub|Sub[+ ]New|__ctrl|#If[+ ]|#Const|HttpContext|<%[@=#$:\s+]|%3C%25[@=#$:+]|runat=|Response\.Write|System\.(IO|Diagnostics|Net|Web|Reflection)\.'
Q_DIRECTIVE = r'["\x{201C}\x{201D}\x{FF02}]\s*,\s*(\d+|&[HhOo][0-9A-Fa-f]+)\s*\)'
Q_SECRET = r'(?i)MachineKey|ValidationKey|DecryptionKey|s_autogenKeys|AutoGenKeys|ConnectionStrings|AppSettings|OpenWebConfiguration|web\.config'
Q_EXEC = r'(?i)WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Response\.(WriteFile|TransmitFile)|WebClient|DownloadFile|DownloadString|FromBase64String|Request\.Headers\(|Server\.MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories|Enumerate)|cmd(\.exe)?(\s|\+)*/c|powershell'
Q_CMDTOK = r'''(?i)(^|&)(cmd|command|c|exec|execute|run|x|arg|code)=([^&]*[\s&|;""'`(\\])?((whoami|hostname|ipconfig|systeminfo|netstat|tasklist|nltest|cmdkey|findstr|certutil|bitsadmin|wmic|powershell|pwsh)(\.exe)?([\s&|;""'`)>]|$)|net1?\s+(user|group|localgroup|view|share)\b|reg\s+(save|query|add)\b|type\s+\S|dir\s+\S|cmd(\.exe)?\s*/c\b|curl\s|wget\s|iwr\s)'''
Q_B64PARAM = r'(?i)(?:^|&)(?:p|cmd|c|x|exec|command|code)=([A-Za-z0-9+/%]{16,}(?:%3D|=){0,2})(?:&|$)'
Q_DECODEDCMD = r'''(?i)(^|[\s&|;""'`(\\])((whoami|hostname|ipconfig|systeminfo|netstat|tasklist|nltest|cmdkey|findstr|certutil|bitsadmin|wmic|powershell|pwsh)(\.exe)?([\s&|;""'`)>]|$)|net1?\s+(user|group|localgroup|view|share)\b|reg\s+(save|query|add)\b|cmd(\.exe)?\s*/c\b|curl\s|wget\s|iwr\s)'''
Q_RULE_TEXT = [Q_SCRIPT, Q_CODESHAPE, Q_DIRECTIVE, Q_SECRET, Q_EXEC, Q_CMDTOK, Q_B64PARAM, Q_DECODEDCMD,
               "let corroboration = 30m;", "| where TimeGenerated > ago(lookback) and scStatus in (200, 500)",
               "| extend Code = ReqText matches regex CodeShape or csUriStem matches regex Directive",
               "| extend B64Decoded = iff(isnotempty(B64Val), base64_decode_tostring(B64Val), \"\")",
               "NextGap = iff(cIP == next(cIP) and Computer == next(Computer), next(TimeGenerated) - TimeGenerated, 365d)",
               "| order by cIP asc, Computer asc, TimeGenerated asc",
               "| extend PrevGap = iff(cIP == prev(cIP) and Computer == prev(Computer), TimeGenerated - prev(TimeGenerated), 365d),",
               "| extend Corroborated = PrevGap <= corroboration or NextGap <= corroboration;",
               'Confidence = iff(coalesce(Corroborated, false), "High", "Medium")']
_QR = {k: _kre(v) for k, v in (("script", Q_SCRIPT), ("code", Q_CODESHAPE), ("dir", Q_DIRECTIVE), ("secret", Q_SECRET),
                                ("exec", Q_EXEC), ("cmd", Q_CMDTOK), ("b64", Q_B64PARAM), ("dec", Q_DECODEDCMD))}


def b64_decode_tostring(v):
    """base64_decode_tostring(): UTF-8 text of the decoded bytes, "" when not valid base64 / not UTF-8 (KQL returns null)."""
    try:
        raw = _b64.b64decode(v + "=" * (-len(v) % 4), validate=True)
        return raw.decode("utf-8")
    except Exception:
        return ""


def qualifying(tables, lookback=2400):
    """The shared Qual block: one dict per request (row, flags). Lookback = the 40 min before the newest row."""
    if "_sent_qual" in tables:
        return tables["_sent_qual"]
    rows = iis(tables)
    out = []
    if rows:
        now = max(r["_t"] for r in rows)
        for r in rows:
            if r["_t"] <= now - lookback or r["_status"] not in (200, 500):
                continue
            stem, q = r.get("csUriStem") or "", r.get("csUriQuery") or ""
            req = "%s?%s" % (stem, q)
            text = req + " " + url_decode_plus(req)
            code = bool(_QR["code"].search(text) or _QR["dir"].search(stem))
            m = _QR["b64"].search(q)
            dec = b64_decode_tostring(url_decode(m.group(1))) if m else ""
            f = {"secret": r["_status"] == 200 and code and bool(_QR["secret"].search(text)),
                 "inline": code and bool(_QR["exec"].search(text)),
                 "cmdparam": bool(_QR["script"].search(stem)) and bool(_QR["cmd"].search(url_decode_plus(q if q != "-" else ""))),
                 "b64cmd": bool(_QR["script"].search(stem)) and bool(dec) and bool(_QR["dec"].search(dec))}
            f["cmdreq"] = f["inline"] or f["cmdparam"] or f["b64cmd"]
            if f["secret"] or f["cmdreq"]:
                out.append((r, f, req))
    tables["_sent_qual"] = out
    return out


def request_corroborated(tables, window=1800):
    """review 3: Corr per REQUEST - order by cIP, Computer, TimeGenerated; a request is corroborated when the previous or
    next qualifying request of the same source TO THE SAME LOGGING SERVER (2026-12-13, per-host windows) is within 30 min
    (its own sliding window). Returns {id(row): bool}."""
    by = {}
    for r, f, req in qualifying(tables):
        by.setdefault((r.get("cIP"), r.get("Computer")), []).append(r)
    out = {}
    for src, rs in by.items():
        rs.sort(key=lambda r: r["_t"])
        for i, r in enumerate(rs):
            prev_ok = i > 0 and r["_t"] - rs[i - 1]["_t"] <= window
            next_ok = i + 1 < len(rs) and rs[i + 1]["_t"] - r["_t"] <= window
            out[id(r)] = bool(prev_ok or next_ok)
    return out


# 2026-12-13: the web-worker lineage line of the process rules (AIA-03a / AIA-03e / AIA-04b), verbatim. It replaces the
# drift literal "// review 2: EVERY branch needs web-worker lineage" (a COMMENT, moved out of the query for the
# 10,000-character limit): the predicate itself is now bound, not the comment that described it
LINEAGE_LINE = '| where ((InitiatingProcessFileName in~ ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe") or InitiatingProcessFileName startswith "php-fpm" or (InitiatingProcessFileName in~ ("java.exe", "javaw.exe", "java") and InitiatingProcessCommandLine has_any ("catalina", "tomcat", "jboss", "wildfly", "weblogic", "websphere"))) or (InitiatingProcessParentFileName in~ ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe") or InitiatingProcessParentFileName startswith "php-fpm"))'


# ---- review 3: block eligibility shared by the web / edge rules (BlockOK / AttackerIP) ----------------------------
NONPUBLIC = 'let NonPublic = dynamic(["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"]);'
BLOCK_RULE_TEXT = [NONPUBLIC, "           Unresolved = isempty(HostKey) and tostring(TargetIPs[0]) == \"-\" and array_length(TargetIPs) == 1\n", "| extend BlockOK = not(Unresolved) and not(TargetIPsTruncated) and ", "case(TargetIPsTruncated or array_length(AllClasses) > 1, \"X\",", "let InfraNets = toscalar(_GetWatchlist('AIA_Allowlist') | where tostring(column_ifexists(\"Type\", \"\")) in~ (\"Proxy\", \"OwnNet\")",
                   '| extend AttackerIP = iff(BlockOK, SrcIP, "")', "| extend SupportTime = TimeGenerated"]


def block_ok(ctx, ip, cls):
    """BlockOK: one public unicast IPv4 (the lab treats its documentation ranges as public: ctx.public_ip), not one of our
    servers, not allowlisted / proxy (lab: allowlist), single-class target."""
    import re as _r
    if not ip or not _r.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip) or not ctx.public_ip(ip):
        return False
    if ip in ctx.server_ips() or ctx.asset_classes(ip) or ctx.allowlisted(ip):
        return False
    return cls != "X"


def corroborated(tables, window=1800):
    """Corr: per source, min consecutive gap between qualifying requests <= 30 min (>= 2 distinct requests in a sliding
    30-min window). Returns {src: (corroborated, n)}."""
    by = {}
    for r, f, req in qualifying(tables):
        by.setdefault(r.get("cIP"), {}).setdefault(r.get("Computer"), []).append(r["_t"])
    out = {}
    for src, per_host in by.items():     # 2026-12-13: per (source, logging server); a source is corroborated on ANY one host
        best = None
        for t in per_host.values():
            t.sort()
            g = [b - a for a, b in zip(t, t[1:])]
            if g and (best is None or min(g) < best):
                best = min(g)
        out[src] = (best is not None and best <= window, sum(len(t) for t in per_host.values()))
    return out


# ---- 2026-12-13 (design addition) NETRECON block, Sentinel text (AIA-14 and AIA-SEQ carry it verbatim) ---------------
NET_RULE_TEXT = [
    # v0.1.2-test: the extra internal ranges come from AIA_Config InternalNet (was __AIA_INTERNAL_NET_n__)
    'let InternalNets = array_concat(dynamic(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]), toscalar(_GetWatchlist(\'AIA_Config\') | where tostring(SearchKey) =~ "InternalNet" | extend V = trim(@"\\s+", tostring(column_ifexists("Value", ""))) | where V matches regex @"^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$" | summarize make_set(V)));',
    'let ExclHosts = RoleRows | where Role matches regex @"(^|;)[[:blank:]]*(scanner|management|dc)[[:blank:]]*(;|$)" | project X = tostring(split(RHost, ".")[0]);',
    'let SrcHostByIP = RoleRows | where isnotempty(RIP) and isnotempty(RHost) | summarize Hosts = make_set(RHost) by RIP | where array_length(Hosts) == 1 | project RIP, InvHost = tostring(Hosts[0]);',
    '| where ActionType in ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt", "ConnectionRequest")',
    '| where RemoteIPType == "Private" or ipv4_is_in_any_range(RemoteIP, InternalNets)',
    'and RemotePort in (389, 636, 3268, 3269)',
    '| where ipv4_is_in_any_range(DestinationIP, InternalNets) and SourceIP != DestinationIP',
    '| join kind=inner SrcHostByIP on $left.SourceIP == $right.RIP',
    '| join kind=inner (NetConn | project HostKey, Via, T2 = TimeGenerated, IP2 = DstIP, Port2 = DstPort, L2 = LdapChild, K2 = EvKey) on HostKey, Via',
    '| where T2 between ((TimeGenerated - 5m) .. TimeGenerated)',
    '| summarize PortsOnIp = dcount(Port2), LdapKeys = make_set_if(K2, L2) by HostKey, Via, TimeGenerated, Ing, IP2',
    # 2026-12-13 (verified HIGH): one key per EVENT (EDR: DeviceId + ReportId + Timestamp; firewall: session-field hash)
    'Via = "edr", Ing = ingestion_time(), EvKey = strcat(DeviceId, "|", ReportId, "|", tostring(Timestamp)))',
    'EvKey = hash_sha256(strcat(TimeGenerated, "|", SourceIP, "|", SourcePort, "|", DestinationIP, "|", DestinationPort, "|", DeviceAction)))',
    '| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30',
    '| where EventID in (4625, 4771)',
    '| extend Ing = ingestion_time(), SrcIP = trim_start(@"::ffff:", tostring(IpAddress)), Account = tolower(tostring(TargetUserName))',
    '| join kind=inner (Fails | project HostKey, T2 = TimeGenerated, A2 = Account) on HostKey',
    '| where T2 between ((TimeGenerated - 10m) .. TimeGenerated)', '| where Accounts >= 10',
    'Step = "NETRECON", Via = "auth"', '| summarize Ips = dcount(IP2), MaxPorts = max(PortsOnIp), Ldap = sum(array_length(LdapKeys)) by HostKey, Via, TimeGenerated, Ing']
NET_INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")   # + AIA_Config InternalNet (lab default 192.0.2.0/24)


def _internal(ip, ctx=None):
    """ipv4_is_in_any_range(DestinationIP, InternalNets): the RFC 1918 ranges + the scenario's AIA_Config InternalNet rows
    (generate.py CONFIG_DEFAULTS: 192.0.2.0/24, the lab's internal range, unless the scenario sets its own)."""
    return bool(ip) and ip_in(ip, internal_nets(ctx))


def fw_conns(tables, ctx, resolve):
    """CommonSecurityLog branch of NetConn: east-west, the SOURCE address names exactly one inventory host (SrcHostByIP);
    excluded sources (AIA_Allowlist, Role scanner / management / dc) dropped; HostKey through the identity map (else dropped)."""
    out = []
    for r in tables.get("CommonSecurityLog", []):
        src, dst = r.get("SourceIP"), r.get("DestinationIP")
        if not _internal(dst, ctx) or src == dst:
            continue
        h = ctx.host_of_ip(src)
        if not h or ctx.netrecon_excluded(h) or ctx.netrecon_excluded(src):
            continue
        ident = resolve(h, ts(r.get("TimeGenerated")))
        if not ident:
            continue
        out.append({"host": h, "ident": ident, "t": ts(r.get("TimeGenerated")), "dst": dst,
                    "port": int(r.get("DestinationPort") or 0), "via": "fw", "lineage": False,
                    # 2026-12-13: EvKey = hash_sha256 of the session fields (one firewall session = one event)
                    "ek": tuple(r.get(k) for k in ("TimeGenerated", "SourceIP", "SourcePort", "DestinationIP",
                                                   "DestinationPort", "DeviceAction"))})
    return out


def sec_fails(tables, ctx, resolve):
    """Fails: SecurityEvent 4625 / 4771, the SOURCE = IpAddress (::ffff: stripped) through SrcHostByIP; auth-log evidence."""
    out = []
    for r in tables.get("SecurityEvent", []):
        if int(r.get("EventID") or 0) not in (4625, 4771):
            continue
        src = str(r.get("IpAddress") or "")
        src = src[7:] if src.startswith("::ffff:") else src
        h = ctx.host_of_ip(src)
        if not h or ctx.netrecon_excluded(h) or ctx.netrecon_excluded(src):
            continue
        ident = resolve(h, ts(r.get("TimeGenerated")))
        if not ident:
            continue
        out.append({"host": h, "ident": ident, "t": ts(r.get("TimeGenerated")), "account": r.get("TargetUserName"), "via": "auth"})
    return out


def net_steps(tables, ctx, resolve, edr_ident):
    """NetBurst (per HostKey AND Via: EDR and firewall rows never share a window) + Spray -> NETRECON step events.
    2026-12-13: resolve(name, t) = the identity map the run evaluating time t sees (AIA_IdentityMap(idwindow),
    _seq.identity_resolver_timed)."""
    import _kql
    import _seq
    edr = _kql.device_conns(tables, ctx, lambda r: edr_ident(lambda n: resolve(n, ts(r.get("TimeGenerated"))),
                                                             r.get("DeviceName")), tcol="TimeGenerated")
    # 2026-12-13 (verified HIGH): the LDAP burst counts DISTINCT events (EvKey) per window end - make_set_if(K2, L2);
    # the pre-fix countif(L2) over the self-join is _seq.scan_bursts(..., ldap_count="pairs") (counterfactual only)
    return _seq.scan_bursts(edr, ldap_count="distinct") + \
        _seq.scan_bursts(fw_conns(tables, ctx, resolve), ldap_count="distinct") + \
        _seq.spray_bursts(sec_fails(tables, ctx, resolve))


# ---- v0.1.2-test "easy import": pilot scope from AIA_AssetClass, site values from AIA_Config (verbatim production text) --
# Every Sentinel rule reads the optional AIA_AssetClass column Pilot; when any row has Pilot = yes (a `has "yes"` term
# match), the rule raises alerts only for those rows' HostKey / IP (no alias expansion), filtered at the very end, right
# before the title (after all correlation: every input stays complete). No pilot row = every host alerts.
PILOT_COL = 'IsPilot = tostring(column_ifexists("Pilot", "")) has "yes";'
PILOT_SET = 'let PilotSet = toscalar(AIA_Class | where IsPilot and isnotempty(HostKey) | mv-expand K = pack_array(HostKey, IPKey) to typeof(string) | where isnotempty(K) | summarize make_set(K));'
PILOT_FILTER = {
    "endpoint": '| where array_length(PilotSet) == 0 or HostKey in (PilotSet)\n  | extend AIA_Title',
    "web": '| where array_length(PilotSet) == 0 or HostKey in (PilotSet) or array_length(set_intersect(TargetIPs, PilotSet)) > 0\n  | extend AIA_Title',
    "hostseq": '| where array_length(PilotSet) == 0 or ShortKey in (PilotSet)\n  | extend AIA_Title',
    "score": '| where array_length(PilotSet) == 0 or array_length(set_intersect(coalesce(Targets, dynamic([])), PilotSet)) > 0\n  | extend AIA_Title',
}
PILOT_ALL = [PILOT_COL, PILOT_SET] + list(PILOT_FILTER.values())


def pilot_text(kind):
    """The pilot literals a Sentinel emulation binds (RULE_TEXT)."""
    return [PILOT_COL, PILOT_SET, PILOT_FILTER[kind]]


def pilot_ok(ctx, a):
    """ALERT_FILTER of every Sentinel emulation: no pilot row = every alert; else the alert's host key (SEQ / AIA-14:
    ShortKey = the short name, 'edr:' stripped) or one of its target IPs is a pilot key; AIA-SCORE source-IP rows pass
    (their inputs are already pilot-scoped alerts)."""
    keys = getattr(ctx, "pilot_keys", None) or set()
    if not keys:
        return True
    if "_targets" in a:      # AIA-SCORE: the target hosts of the alerts behind the score (ScoreTargets), any key type
        return bool({host_key(str(t)) for t in a["_targets"]} & keys)
    h = str(a.get("host") or "")
    h = h[4:] if h.startswith("edr:") else h
    if h and host_key(h) in keys:
        return True
    return any(t in keys for t in a.get("_tips") or ())


# Site values (AIA_Config; a key may repeat, values are plain folder paths / file names / CIDRs):
CFG_VALS = 'let CfgVals = _GetWatchlist(\'AIA_Config\') | project K = tostring(SearchKey), V = trim(@"\\s+", tostring(column_ifexists("Value", ""))) | where isnotempty(V);'
SITE_DIRS = 'let SiteDirs = CfgVals | extend N = tolower(strcat(trim_end(@"[\\\\/]+", replace_string(V, "/", @"\\")), @"\\")) | where N matches regex @"^([a-z]:|\\\\\\\\[^\\\\/:*?""<>|]+\\\\[^\\\\/:*?""<>|]+)?(\\\\[^\\\\/:*?""<>|]+)+\\\\$" and N !contains @"\\..\\" and N !contains @"\\.\\";'
WEB_ROOTS = 'let WebRoots = array_concat(dynamic(["|NONE|"]), toscalar(SiteDirs | where K =~ "WebRoot" | summarize make_set(N)));'
CMS_DIRS = 'let CmsDirs = array_concat(dynamic(["|NONE|"]), toscalar(SiteDirs | where K =~ "CmsExclude" | summarize make_set(N)));'
DEPLOY_TOOLS = 'let DeployTools = toscalar(CfgVals | extend D = tostring(split(replace_string(V, "/", @"\\"), @"\\")[-1]) | where K =~ "DeployTool" and isnotempty(D) | summarize make_set(D));'
DEPLOY_FOLDERS = 'let DeployFolders = array_concat(dynamic(["|NONE|"]), toscalar(SiteDirs | where K =~ "DeployFolder" | summarize make_set(N)));'
DEPLOY_WHERE = '| where not((FileName in~ (DeployTools) or InitiatingProcessFileName in~ (DeployTools)) and InDeploy)'
INTERNAL_NETS = 'let InternalNets = array_concat(dynamic(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]), toscalar(_GetWatchlist(\'AIA_Config\') | where tostring(SearchKey) =~ "InternalNet" | extend V = trim(@"\\s+", tostring(column_ifexists("Value", ""))) | where V matches regex @"^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$" | summarize make_set(V)));'
# the configured-root replacement inside a command line (AIA-04b, AIA_SEQ_ProcSteps; WebStepsAll on CmdText): each
# configured root R (and its '/' spelling) is replaced by the built-in token \wwwroot\ in the lower-cased line, then the
# unchanged destination regex decides; "|NONE|" (upper case, never in a lower-cased line) keeps mv-apply from dropping
# the row when no root is configured. Literal replace_string only: no district text is ever spliced into a regex.
ROOTED_CMD = 'replace_string(replace_string(Cmd, R, @"\\wwwroot\\"), replace_string(R, @"\\", "/"), @"\\wwwroot\\")'
ROOTED_CMDTEXT = 'replace_string(replace_string(CmdText, R, @"\\wwwroot\\"), replace_string(R, @"\\", "/"), @"\\wwwroot\\")'
CFG_TEXT = [CFG_VALS, SITE_DIRS, WEB_ROOTS]
SCORE_LOOKUP = '| lookup kind=leftouter ScoreTargets on KeyType, Key'
SCORE_TARGETS = 'let ScoreTargets = Alerts | summarize Targets = make_set_if(T, isnotempty(T)) by KeyType, Key;'
SCORE_APPLY = '| mv-apply H = iff(array_length(todynamic(Entities)) > 0, todynamic(Entities), dynamic([{}])) on (summarize AHosts = make_set_if(tolower(coalesce(tostring(H.HostName), tostring(split(tostring(H.FQDN), ".")[0]))), tolower(tostring(H.Type)) == "host"))'
DEPLOY_APPLY = '| mv-apply F = DeployFolders to typeof(string) on (summarize InDeploy = countif(DCmd contains_cs F) > 0)'
DCMD = '| extend DCmd = replace_string(tolower(ProcessCommandLine), "/", @"\\")'
CFG_ROOT = '| mv-apply R = WebRoots to typeof(string) on (summarize CfgRoot = countif(CmsKey startswith R) > 0)'
CMS_APPLY = '| mv-apply C = CmsDirs to typeof(string) on (summarize InCms = countif(CmsKey startswith C) > 0)'
NONE_ROOT = "|NONE|"
_CFG_DIR_RX = _re.compile(r'^([a-z]:|\\\\[^\\/:*?"<>|]+\\[^\\/:*?"<>|]+)?(\\[^\\/:*?"<>|]+)+\\$')   # >= 1 folder below a drive / share
_CIDR_RX = _re.compile(r'^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$')


def cfg_values(ctx, key):
    """CfgVals for one key: every AIA_Config Value of that key (key case-insensitive), trimmed, non-empty."""
    return [v.strip() for v in (getattr(ctx, "config", None) or {}).get(key.lower(), []) if v.strip()]


def site_dirs(ctx, key):
    """SiteDirs N for one key: '/' -> '\\', trailing separators trimmed, one '\\' appended, lower-cased; kept only when
    it is a full folder path below a root (drive, UNC share or '/') - 'C:\\', '\\' and relative names are ignored."""
    out = []
    for v in cfg_values(ctx, key):
        n = (_re.sub(r"[\\/]+$", "", v.replace("/", "\\")) + "\\").lower()
        if _CFG_DIR_RX.search(n) and "\\..\\" not in n and "\\.\\" not in n and n not in out:
            out.append(n)
    return out


def web_roots(ctx):
    return [NONE_ROOT] + site_dirs(ctx, "WebRoot")


def cms_dirs(ctx):
    return [NONE_ROOT] + site_dirs(ctx, "CmsExclude")


def under_dirs(path, dirs):
    """countif(CmsKey startswith R) > 0: CmsKey = the path, '/' -> '\\', plus '\\'; KQL startswith is case-insensitive."""
    key = ((path or "").replace("/", "\\") + "\\").lower()
    return any(key.startswith(d.lower()) for d in dirs)


def rooted_search(cmd_lower, roots, rx):
    """countif(<rooted line> matches regex rx) > 0 over every root R of WebRoots (the NONE root = the line unchanged)."""
    for r in roots:
        s2 = cmd_lower.replace(r, "\\wwwroot\\").replace(r.replace("\\", "/"), "\\wwwroot\\")
        if rx.search(s2):
            return True
    return False


def deploy_excluded(ctx, image, cmd, filename=None):
    """DEPLOY_WHERE (negated): the initiating image is an approved deployment: the process or its parent is a configured DeployTool AND
    the command line names a configured DeployFolder (validated folder + '\\', fixed-string contains)."""
    tools = {v.replace("/", "\\").split("\\")[-1].lower() for v in cfg_values(ctx, "DeployTool")} - {""}
    # DeployFolder = a validated folder (site_dirs: never a drive / share root) with its trailing '\', a fixed-string
    # contains_cs on the lower-cased command line with '/' -> '\' (DCmd); never has_any, never a regex
    c = (cmd or "").lower().replace("/", "\\")
    # review: an approved deployment = the process (FileName) or its parent (InitiatingProcessFileName) is a
    # configured DeployTool AND a configured DeployFolder is on the command line; either alone excludes nothing (a junk
    # deploy-folder argument on a cmd / powershell decode still fires)
    tool = (image or "").lower() in tools or (filename or "").lower() in tools
    return tool and any(f in c for f in site_dirs(ctx, "DeployFolder"))


def internal_nets(ctx):
    """InternalNets: the RFC 1918 ranges plus every AIA_Config InternalNet value that is an IPv4 address or CIDR."""
    return ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] + [v for v in cfg_values(ctx, "InternalNet") if _CIDR_RX.search(v)]
