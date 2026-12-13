"""Falcon custom IOA rules (crowdstrike/falcon_custom_ioa.md) as event matchers. Not an emulation itself.

A custom IOA rule matches ONE sensor event: each named field's include regex must match the WHOLE field (every
published pattern is wrapped in .*...*; [ASSUMPTION] in the doc: RE2, case-insensitive) -> re.fullmatch with
re.IGNORECASE | re.DOTALL; fields left empty are ".*". Field mapping from the lab's Falcon events:
  Process Creation  ProcessRollup2: Image = ImageFileName (device path), Command line = CommandLine,
                    Parent image = "\\" + ParentBaseFileName, Grandparent image = "\\" + GrandParentBaseFileName
                    (the lab, like the LogScale event, carries base names; the sensor matches full paths - every
                    pack regex anchors on "\\<name>", so the prefixed base name is equivalent)
  File Creation     NewScriptWritten / WebScriptFileWritten / NewExecutableWritten / GenericFileWritten (and PeFileWritten):
                    Image = ContextImageFileName, File path = TargetFileName
  Network Conn.     NetworkConnectIP4: Image / Parent / Grandparent from the ProcessRollup2 whose TargetProcessId is
                    the event's ContextProcessId; Remote IP = RemoteAddressIP4
  Domain Name       DnsRequest: Domain name = DomainName; Image = ContextBaseFileName
Exclude regexes (none set in the shipped rules except TEMP_ASPNET and the 02s private-range exclude) are honoured.
Action (Detect / Kill / Block) does not change whether a rule matches.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import ts, iso, host_key  # noqa: E402,F401

WEBWORKER = r'.*\\(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe'
WEBWORKER_LIN = r'.*/(php-fpm[\w.-]*|lsphp|httpd|apache2|nginx|java)'
SHELL = r'.*\\(cmd|powershell|pwsh)\.exe'
# review 4: page-write rules use WEBWORKER_PAGE (no java); a Java app server writes pages only through 04a2 / 04d2
# (JAVA_WORKER image whose own command line matches JAVA_APPSERVER, Tomcat work\Catalina excluded)
WEBWORKER_PAGE = r'.*\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe'
WEBWORKER_PAGE_LIN = r'.*/(php-fpm[\w.-]*|lsphp|httpd|apache2|nginx)'
JAVA_WORKER = r'.*\\(java|javaw)\.exe'
JAVA_WORKER_LIN = r'.*/java'
JAVA_APPSERVER = r'.*(org\.apache\.catalina\.startup\.Bootstrap|-Dcatalina\.base=|jboss-modules\.jar|weblogic\.Server|com\.ibm\.ws\.runtime).*'
JAVA_WORK = r'.*[\\/]work[\\/]Catalina[\\/].*'
SHELL_LIN = r'.*/(ba|da|z|k)?sh'
WEBROOT_PAGE = r'.*\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)'
TEMP_ASPNET = r'.*\\Temporary ASP\.NET Files\\.*'
MARKER = r'''.*(\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]).*'''
# review 10 (2026-12-13): KEY = an EXECUTABLE read, never a literal (the SPEC / _kql STEP_KEY_READ / STEP_KEY_SEARCH /
# KEY_LITERAL text, lower case, IOA-wrapped). Kill only on CREDKEY_READ with Command line **exclude** KEY_LITERAL; the
# targeted .config element search (CREDKEY_SEARCH) is Detect only (03c1 / 03c2)
CREDKEY_READ = r'''.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b).*'''
CREDKEY_SEARCH = r'''.*(\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b).*'''
CREDKEY = r'''.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b).*'''
# review 11 (design decision 2026-12-13): KEY tiers. CREDKEY_EXPR = CREDKEY_READ without the aspnet_regiis string
# (KEY EXPRESSION: 03a / 03a2 / 03b / 03b2 Detect at High); KEY PROVEN = Image REGIIS_IMAGE (the process image, never a
# command-line string) + Command line KEY_PROVEN_SW (03r1 / 03r2 Kill, the only IOA Fusion containment triggers)
CREDKEY_EXPR = r'''.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)).*'''
KEY_PROVEN_SW = r'.*\s[-/]p(d|df|x)\b.*'
REGIIS_IMAGE = r'.*\\aspnet_regiis\.exe'
KEY_LITERAL = r'''.*((^|\s[-/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$).*'''
READ_OR_LITERAL = r'''.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b|(^|\s[-/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$).*'''
TAMPER = r'.*(Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion|sc(\.exe)?\s+(stop|delete|config)\s+\S*(WinDefend|Sense|MsMpSvc|WdNisSvc|WdFilter|CSFalcon|SentinelAgent|CylanceSvc|ekrn|SAVService)|sc(\.exe)?\s+create\s.*binPath=\s*\S*\\(ProgramData|Temp|Users\\Public)\\|type=\s*kernel|fltmc(\.exe)?\s+unload|wevtutil(\.exe)?\s+cl|bcdedit.*(safeboot|recoveryenabled\s+no)|vssadmin.*delete\s+shadows).*'
KILLER_IMAGE = r'.*\\(EDRKillShifter|edrsandblast|RealBlindingEDR|AuKill|Terminator|spyboy|Backstab|KillAV|Blackout|gmer|PowerTool)[^\\]*\.exe'
KILLER_DRIVER = r'.*\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public)\\.*\\?(RTCore64|zam64|zamguard64|truesight|aswArPot|procexp1\d\d|gmer64|iqvw64e|dbutil_2_3|mhyprot2|kprocesshacker)\.sys'
STEPS_ABOVE_VERIFY = r'''.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b|godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato|roguepotato|localpotato|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\bpassword|/etc/shadow|schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|new-service|register-scheduledtask|new-scheduledtask|currentversion\\run|\s/add\b|crontab|systemctl\s+enable|__eventfilter|commandlineeventconsumer|\buseradd\b|set-mppreference\b.*-disable|add-mppreference\b.*-exclusion|disablerealtimemonitoring|disableantispyware|exclusionpath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|clear-eventlog|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot|wdnissvc|mssense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(windefend|sense)|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete|certutil(\.exe)?\b.*[-/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*/transfer|downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|\b(curl|wget)(\.exe)?\b.*https?://|(frombase64string|base64\s+(-d|--decode)|[-/]decode(hex)?\b|\b(echo|set-content|out-file|add-content|writeallbytes|writealltext)\b).*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b|\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp|\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|nslookup|dsquery)(\.exe)?\b|get-ad(user|computer|group)|get-(wmiobject|ciminstance)\s+win32_|/etc/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bget-childitem\b|directory(\]::|\.)get(files|directories)|\b(type|more|get-content|gc|cat)\b.*\b(web|machine)\.config\b).*'''
BLOCKS = [WEBWORKER, SHELL, WEBROOT_PAGE, TEMP_ASPNET, MARKER, CREDKEY, CREDKEY_READ, CREDKEY_EXPR, KEY_PROVEN_SW, CREDKEY_SEARCH, KEY_LITERAL, READ_OR_LITERAL, TAMPER, KILLER_IMAGE, KILLER_DRIVER]
FILE_EVENTS = ("NewScriptWritten", "WebScriptFileWritten", "NewExecutableWritten", "GenericFileWritten", "PeFileWritten")
_C = {}


def rx(p):
    if p not in _C:
        _C[p] = re.compile(p, re.I | re.S)
    return _C[p]


def full(p, v):
    return p is None or bool(rx(p).fullmatch(v or ""))


def proc_fields(e):
    return {"image": e.get("ImageFileName") or "", "cmd": e.get("CommandLine") or "",
            "parent": "\\" + (e.get("ParentBaseFileName") or ""), "gp": "\\" + (e.get("GrandParentBaseFileName") or "")}


def _gp_cmd(tables, e):
    """Grandparent command line (the IOA field Grandparent Command Line): the parent's own ParentCommandLine."""
    key = "_ioa_procs"
    if key not in tables:
        tables[key] = {(p.get("aid"), p.get("TargetProcessId")): p for p in tables.get("falcon:ProcessRollup2", [])}
    par = tables[key].get((e.get("aid"), e.get("ParentProcessId"))) or {}
    return par.get("ParentCommandLine") or ""


def match_proc(tables, gp=None, parent=None, image=None, cmd=None, platform="Win", pcmd=None, pcmd_ex=None, gpcmd=None,
               gpcmd_ex=None, cmd_ex=None):
    """review 9: + Parent / Grandparent Command Line include (pcmd / gpcmd) and exclude (pcmd_ex / gpcmd_ex) fields."""
    for e in tables.get("falcon:ProcessRollup2", []):
        if e.get("event_platform") != platform:
            continue
        f = proc_fields(e)
        if not (full(gp, f["gp"]) and full(parent, f["parent"]) and full(image, f["image"]) and full(cmd, f["cmd"])):
            continue
        if cmd_ex is not None and full(cmd_ex, f["cmd"]):      # review 10: Command line exclude
            continue
        pc = e.get("ParentCommandLine") or ""
        if not full(pcmd, pc) or (pcmd_ex is not None and full(pcmd_ex, pc)):
            continue
        if gpcmd is not None or gpcmd_ex is not None:
            gc = _gp_cmd(tables, e)
            if not full(gpcmd, gc) or (gpcmd_ex is not None and full(gpcmd_ex, gc)):
                continue
        yield e


def _writer(tables, e):
    """File Creation rules also match the writing process's Parent / Grandparent image and Command line: the
    ProcessRollup2 whose TargetProcessId is the event's ContextProcessId."""
    key = "_fioa_procs"
    if key not in tables:
        tables[key] = {(p.get("aid"), p.get("TargetProcessId")): p for p in tables.get("falcon:ProcessRollup2", [])}
    return tables[key].get((e.get("aid"), e.get("ContextProcessId"))) or {}


def match_file(tables, image=None, path=None, exclude_path=None, platform="Win", gp=None, parent=None, cmd=None,
               exclude_gp=None, exclude_parent=None):
    for n in FILE_EVENTS:
        for e in tables.get("falcon:" + n, []):
            if e.get("event_platform") != platform:
                continue
            p = e.get("TargetFileName") or ""
            if not (full(image, e.get("ContextImageFileName")) and full(path, p)) or (exclude_path and full(exclude_path, p)):
                continue
            if gp or parent or cmd or exclude_gp or exclude_parent:
                f = proc_fields(_writer(tables, e))
                if not (full(gp, f["gp"]) and full(parent, f["parent"]) and full(cmd, f["cmd"])):
                    continue
                if (exclude_gp and full(exclude_gp, f["gp"])) or (exclude_parent and full(exclude_parent, f["parent"])):
                    continue
            yield e


def rule_id(rule_name):
    """The exact production subrule ID at the start of the IOA rule name ("AIA-06c Medium: ..." -> "AIA-06c").
    review 4: every Falcon alert carries it as "rule" (the action model keys on it); a name without one is a bug."""
    m = re.match(r"(AIA-\d\d[a-z]\d?)\s", rule_name or "")
    if not m:
        raise ValueError("Falcon IOA rule name without a subrule ID: %r" % rule_name)
    return m.group(1)


def alert(rule_name, e, ctx, summary, **kw):
    a = {"Timestamp": iso(ts(e.get("timestamp"))), "host": host_key(e.get("ComputerName")),
         "host_raw": e.get("ComputerName") or "", "asset_class": ctx.asset_class(e.get("ComputerName") or ""),
         "summary": "%s: %s" % (rule_name.split(":")[0], summary), "title": rule_name, "rule": rule_id(rule_name),
         "via": "edr", "evidence": "endpoint"}   # review 2: every IOA hit is endpoint evidence
    a.update(kw)
    return a
