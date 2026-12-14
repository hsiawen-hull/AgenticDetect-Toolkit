"""Shared pieces of the Defender XDR / Sentinel KQL emulations (not an emulation itself: the leading _ keeps it out of
discover()). The regex literals here are copied verbatim from the rules; each emulation that uses one lists it in
RULE_TEXT, so a rule edit that is not mirrored here shows up as an "emulation problem" in run_tests.py.

KQL semantics mapped (approximations named once here, referenced from the emulation docstrings):
  matches regex      RE2, case-sensitive unless (?i): Python re (kql_regex converts "" and \\x{HHHH})
  in~ / =~ / !in~    case-insensitive equality
  has / has_any      term match; emulated as case-insensitive substring (can only over-match, never under-match,
                     for the dotted / path phrases the pack uses)
  startswith         case-insensitive prefix
  ago(), queryPeriod the whole scenario is inside every lookback (scenarios last minutes); scheduled multi-hour
                     joins (AIA-06) are evaluated per simulated run (helper anchored_runs)
  percentile()       nearest rank (_framework.percentile)
  watchlists         ctx: AIA_AssetClass -> ctx.asset_class (untagged = B), AIA_Allowlist -> ctx.allowlisted,
                     AIA_TI / ARTEX_AI / NemesIIS_IOC -> ctx.ti
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import kql_regex, ts, iso, host_key, worker_context  # noqa: E402,F401

COMPILERS = {"vbc.exe", "csc.exe", "conhost.exe", "cvtres.exe", "vbcscompiler.exe", "werfault.exe"}

# AIA-02 stage regexes (identical text in microsoft/defender/aia_custom_detections.kql and sentinel AIA-02), applied to
# tolower(ProcessCommandLine) / tolower(FileName)
SDISC_FN = r'^(whoami|hostname|ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|route|nslookup|dsquery|query|uname|id|ifconfig)(\.exe)?$'
SDISC_CMD = r'\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|get-ad(user|computer|group)|get-(wmiobject|ciminstance)\s+win32_|/etc/passwd'
SADD = r'\s/add\b'
SCRED = r'machinekey|autogenkeys|validationkey|decryptionkey|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\b(password|connectionstring|machinekey)|godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato|/etc/shadow'
SCRED_FN = {"procdump.exe", "procdump64.exe", "mimikatz.exe", "ntdsutil.exe"}
SDL = r'certutil(\.exe)?\b.*[-/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*/transfer|downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|\b(curl|wget)(\.exe)?\b.*https?://'
SPERSIST = r'schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|new-service|register-scheduledtask|new-scheduledtask|currentversion\\run|\s/add\b|crontab|systemctl\s+enable|__eventfilter|commandlineeventconsumer|\buseradd\b'
SEVADE = r'set-mppreference|add-mppreference|disablerealtimemonitoring|exclusionpath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|clear-eventlog|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot)|fltmc(\.exe)?\s+unload|bcdedit|auditpol(\.exe)?\s+/clear|certutil(\.exe)?\b.*[-/]decode|frombase64string|\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}|vssadmin(\.exe)?\s+delete'
STAGE_TEXT = [SDISC_FN, SDISC_CMD, SCRED, SDL, SPERSIST, SEVADE]
_RX = {k: kql_regex(v) for k, v in (("disc_fn", SDISC_FN), ("disc", SDISC_CMD), ("add", SADD), ("cred", SCRED),
                                    ("dl", SDL), ("persist", SPERSIST), ("evade", SEVADE))}


def stages(row):
    cmd, fn = (row.get("ProcessCommandLine") or "").lower(), (row.get("FileName") or "").lower()
    out = []
    if _RX["disc_fn"].search(fn) or (_RX["disc"].search(cmd) and not _RX["add"].search(cmd)):
        out.append("discovery")
    if _RX["cred"].search(cmd) or fn in SCRED_FN:
        out.append("credential")
    if _RX["dl"].search(cmd):
        out.append("download")
    if _RX["persist"].search(cmd):
        out.append("persistence")
    if _RX["evade"].search(cmd):
        out.append("defence-evasion")
    return out


def stage_rows(proc_rows, tcol):
    """AIA-02 body up to mv-expand: worker children minus compilers, one row per (event, stage)."""
    out = []
    for r in proc_rows:
        if not worker_context(r):
            continue
        fn = (r.get("FileName") or "").lower()
        if fn in COMPILERS or (fn == "where.exe" and "dotnet" in (r.get("ProcessCommandLine") or "").lower()):
            continue
        for s in stages(r):
            out.append((ts(r.get(tcol)), r.get("DeviceId") or r.get("DeviceName"), s, r))
    return out


def row_window_session(rows, max_from_first=120, max_between=120):
    """row_window_session(T, 120s, 120s, DeviceId != prev(DeviceId)) over rows sorted by (device, time):
    returns {(device, window_start): [rows]}."""
    out, cur = {}, None
    for t, dev, stage, r in sorted(rows, key=lambda x: (str(x[1]), x[0])):
        if cur is None or dev != cur[0] or t - cur[1] > max_from_first or t - cur[2] > max_between:
            cur = [dev, t, t]
        cur[2] = t
        out.setdefault((dev, cur[1]), []).append((t, stage, r))
    return out


def sliding_windows(rows, window=120):
    """review 3: the self-join form - for each stage event (window end) the stage events of the same device in
    [t - 120 s, t] (between is inclusive). Returns [(device, t_end, [(t, stage, row)])]."""
    by = {}
    for t, dev, stage, r in rows:
        by.setdefault(dev, []).append((t, stage, r))
    out = []
    for dev, items in by.items():
        items.sort(key=lambda x: x[0])
        for t_end, _, _ in items:
            out.append((dev, t_end, [x for x in items if t_end - window <= x[0] <= t_end]))
    return out


def first_per_bucket(hits, bucket=1800):
    """summarize arg_min(Timestamp, *) by DeviceId, bin(Timestamp, 30m)."""
    best = {}
    for dev, t_end, items in hits:
        k = (dev, int(t_end // bucket))
        if k not in best or t_end < best[k][1]:
            best[k] = (dev, t_end, items)
    return list(best.values())


def additional(row):
    v = row.get("AdditionalFields")
    if isinstance(v, dict):
        return v
    try:
        return json.loads(v) if v else {}
    except (ValueError, TypeError):
        return {}


def anchored_runs(event_t, anchors, freq, lookback, window):
    """Scheduled rule that joins events to the device's EARLIEST anchor in the lookback (Defender/Sentinel AIA-06:
    AnchorTime = min(anchor) per device, event between AnchorTime .. AnchorTime + window). Simulates the runs every
    `freq` s whose lookback holds the event; returns the anchor time used, or None."""
    import math
    if not anchors:
        return None
    first_run = math.ceil(event_t / freq) * freq
    r = first_run
    while r - lookback <= event_t:
        inside = [a for a in anchors if r - lookback < a <= r]
        if inside:
            a0 = min(inside)
            if a0 <= event_t <= a0 + window:
                return a0
        r += freq
    return None


def any_anchor_runs(event_t, anchors, freq, lookback, window):
    """Scheduled rule that joins events to EVERY anchor in the lookback (Defender AIA-06 since review 1: no min()
    per device). Simulates the runs every `freq` s whose lookback holds the event; returns the nearest earlier anchor
    within `window` that one run sees together with the event, or None."""
    import math
    if not anchors:
        return None
    r = math.ceil(event_t / freq) * freq
    while r - lookback <= event_t:
        inside = [a for a in anchors if r - lookback < a <= r and a <= event_t <= a + window]
        if inside:
            return max(inside)
        r += freq
    return None


def alert(row, tcol, hk, ctx, summary, **kw):
    a = {"Timestamp": iso(ts(row.get(tcol))) if row is not None else kw.pop("Timestamp", ""), "host": hk,
         "asset_class": ctx.asset_class(hk), "summary": summary}
    if row is not None:
        a["DeviceId"] = row.get("DeviceId")
    a.update(kw)
    return a

# AIA-01 MARKER, verbatim from the KQL rules (Defender and Sentinel carry the same text; "" = a quote)
MARKER = r"""\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+[""']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))[""']?\s*([&;|""')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]"""


# ---- 2026-12-13 STEP regexes (SPEC "High = sequence"), KQL text form ("" = a quote inside @"..."), applied to
# tolower(ProcessCommandLine) / tolower(FileName). Defender and Sentinel carry IDENTICAL text in their AIA-02 step
# rule and their AIA-SEQ rule; the emulations list the ones they use in RULE_TEXT (drift-checked per rule body).
# One event = one step: precedence KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY
# (DECODE / WRITE process forms come from the AIA-04b destination parser, WRITE file forms from AIA-04a).
STEP_VERIFY_FN = r'^(whoami|hostname|id)(\.exe)?$'
STEP_VERIFY_CMD = r'''(^|[\s""'&|;(\\/])(whoami|hostname)(\.exe)?([\s""'&|;)]|$)'''
STEP_RECON_FN = r'^(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|route|nslookup|dsquery|query|uname|ifconfig)(\.exe)?$'
STEP_RECON_CMD = r'\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|nslookup|dsquery)(\.exe)?\b|get-ad(user|computer|group)|get-(wmiobject|ciminstance)\s+win32_|/etc/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bget-childitem\b|directory(\]::|\.)get(files|directories)|\b(type|more|get-content|gc|cat)\b.*\b(web|machine)\.config\b'
# 2026-12-13 (design addition): NETRECON command form under the worker lineage (SPEC steps table; = _seq.NETRECON_CMD /
# NETRECON_FN), precedence between WRITE and RECON - `net group "Domain Admins" /domain` / `nltest` are NETRECON, never RECON
STEP_NETRECON_CMD = r'\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp'
STEP_NETRECON_FN = r'^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\.exe)?$'
STEP_DOWNLOAD = SDL
STEP_PERSIST = SPERSIST
STEP_PRIVESC = r'godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato|roguepotato|localpotato|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\bpassword|/etc/shadow'
STEP_PRIVESC_FN = r'^(procdump(64)?|mimikatz|ntdsutil|[a-z0-9_-]*potato[a-z0-9_-]*|printspoofer[a-z0-9_-]*)\.exe$'
# review 10 (2026-12-13): KEY = an EXECUTABLE read, never a literal. READ = the key expression inside a PowerShell
# invocation (reflection call GetField( / GetProperty( ... on MachineKeySection or the internal key members, $obj.ValidationKey
# property access, GetSection("system.web/machineKey"), XML dot access, ConfigurationManager ConnectionStrings) or
# aspnet_regiis -pd / -pdf / -px in command position: High alone (AIA-03), the only KEY form that may act. SEARCH = a
# targeted element search of a .config (findstr / Select-String / grep for the element name): a KEY step for the sequence
# but ambiguous alone (an admin or app helper does the same) -> AIA-02 step signal, alert only. KEY_LITERAL = an output-only
# command (echo / Write-Host / Write-Output ... of a literal and nothing else): never KEY, whatever it prints.
STEP_KEY_READ = r'''\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[""']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+""?)aspnet_regiis(\.exe)?""?\s+(.*\s)?[-/]p(d|df|x)\b'''
STEP_KEY_SEARCH = r'''\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b'''
STEP_KEY = STEP_KEY_READ + "|" + STEP_KEY_SEARCH
# the key expression alone (script-block content is PowerShell by definition: no interpreter token needed)
STEP_KEY_EXPR = r'''\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[""']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings'''
assert STEP_KEY_EXPR in STEP_KEY_READ
# review 11 (design decision 2026-12-13): three KEY tiers. A command-line regex cannot separate executed code
# from a quoted string inside a larger command (`powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"`),
# so only a STRUCTURAL proof may act on its own:
#   KEY PROVEN     = the aspnet_regiis.exe PROCESS IMAGE (FileName, never a command-line string) with web-worker lineage
#                    (parent or grandparent) and a decrypt / export switch on its own command line: AIA-03, High, the only
#                    KEY form that may drive an automated action alone.
#   KEY EXPRESSION = the key expression inside a PowerShell invocation (= STEP_KEY_READ minus the aspnet_regiis
#                    command-position string): High severity, pages, a KEY step for AIA-SEQ, NEVER an automated action
#                    on its own (AIA-03e on Defender / Sentinel / LogScale / FortiSIEM / S1; Falcon 03a/03a2/03b/03b2 Detect).
#   KEY SEARCH     = unchanged (AIA-02 KEY step signal, Medium alone).
# The KEY STEP of every sequence is unchanged (STEP_KEY = READ | SEARCH, NOT KEY_LITERAL): the aspnet_regiis process
# matches the command-position branch, so tiering changes no sequence.
KEY_EXPRESSION = r'''\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(''' + STEP_KEY_EXPR + ''')'''
KEY_REGIIS_CMD = r'''(^|[\\/]|[&|;(]\s*|\s/[ck]\s+""?)aspnet_regiis(\.exe)?""?\s+(.*\s)?[-/]p(d|df|x)\b'''
assert STEP_KEY_READ == KEY_EXPRESSION + "|" + KEY_REGIIS_CMD
KEY_PROVEN_FN = 'aspnet_regiis.exe'                  # FileName =~ (the process image itself)
KEY_PROVEN_SW = r'''\s[-/]p(d|df|x)\b'''             # on the aspnet_regiis process's OWN command line
KEY_LITERAL =r'''(^|\s[-/]c(ommand)?\s+)[""']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|""[^""$]*""|[^'""$&|<>;()]*))?\s*[""']?\s*$'''
STEP_IMPAIR_CMD = r'set-mppreference\b.*-disable|add-mppreference\b.*-exclusion|disablerealtimemonitoring|disableantispyware|exclusionpath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|clear-eventlog|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot|wdnissvc|mssense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(windefend|sense)|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete'
STEP_DECODE_VERB = r'certutil|[-/]decode(hex)?\b|frombase64string|base64\s+(-d|--decode)'
# review 9: a FILE event is classified by its WRITER's command line with the full precedence - a page written by a
# process that is itself a KEY / PRIVESC / PERSIST / IMPAIR step is that action (Defender + Sentinel FileSteps, verbatim)
WRITER_ABOVE = ('| where not(tolower(InitiatingProcessCommandLine) matches regex @"%s" or tolower(InitiatingProcessCommandLine) '
                'matches regex @"%s" or tolower(InitiatingProcessCommandLine) matches regex @"%s" or '
                'tolower(InitiatingProcessCommandLine) matches regex @"%s" or tolower(InitiatingProcessFileName) matches regex @"%s")'
                % (STEP_KEY, STEP_PRIVESC, SPERSIST, STEP_IMPAIR_CMD, STEP_PRIVESC_FN))


# review 9: the AIA-01 marker rule applies the SPEC precedence like every step emitter - a marker echo on a line that is
# also a higher step (KEY .. RECON) is that step only. Page steps are excluded with the AIA-04b branch superset (no
# destination parser: conservative, an event that only looks like a page write is no VERIFY either).
PAGE_BRANCHES = r'(frombase64string|base64\s+(-d|--decode)|[-/]decode(hex)?\b|\b(echo|set-content|out-file|add-content|writeallbytes|writealltext)\b).*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
ABOVE_VERIFY = ('| where not(Cmd matches regex @"%s" or Cmd matches regex @"%s" or Fn matches regex @"%s" or Cmd matches regex @"%s" '
                'or Cmd matches regex @"%s" or Cmd matches regex @"%s" or Cmd matches regex @"%s" or Fn matches regex @"%s" or '
                'Cmd matches regex @"%s" or Fn matches regex @"%s" or Cmd matches regex @"%s")' % (
                    STEP_KEY, STEP_PRIVESC, STEP_PRIVESC_FN, SPERSIST, STEP_IMPAIR_CMD, SDL, PAGE_BRANCHES, STEP_RECON_FN,
                    STEP_RECON_CMD, STEP_NETRECON_FN, STEP_NETRECON_CMD))


def above_verify(row):
    """True when a process row matches any step ranked above VERIFY (the ABOVE_VERIFY clause)."""
    cmd, fn = (row.get("ProcessCommandLine") or "").lower(), (row.get("FileName") or "").lower()
    return bool(_SRX["key"].search(cmd) or _SRX["privesc"].search(cmd) or _SRX["privesc_fn"].search(fn) or
                _SRX["persist"].search(cmd) or _SRX["impair"].search(cmd) or _SRX["dl"].search(cmd) or
                _PAGEB_RX.search(cmd) or _SRX["recon_fn"].search(fn) or _SRX["recon"].search(cmd) or
                _SRX["netrecon_fn"].search(fn) or _SRX["netrecon"].search(cmd))


def writer_above(row):
    """True when the writer (Initiating*) of a file event is itself a step ranked above DOWNLOAD/DECODE/WRITE."""
    ic, fn = (row.get("InitiatingProcessCommandLine") or "").lower(), (row.get("InitiatingProcessFileName") or "").lower()
    return bool(_SRX["key"].search(ic) or _SRX["privesc"].search(ic) or _SRX["persist"].search(ic) or
                _SRX["impair"].search(ic) or _SRX["privesc_fn"].search(fn))


STEP_TEXT = [STEP_VERIFY_FN, STEP_VERIFY_CMD, STEP_RECON_FN, STEP_RECON_CMD, STEP_NETRECON_FN, STEP_NETRECON_CMD, STEP_PRIVESC, STEP_PRIVESC_FN, STEP_KEY, STEP_KEY_READ, KEY_LITERAL,
             STEP_IMPAIR_CMD, STEP_DECODE_VERB, SDL, SPERSIST]
STEP_PRECEDENCE = ("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE", "NETRECON", "RECON", "VERIFY")
_SRX = {k: kql_regex(v) for k, v in (
    ("verify_fn", STEP_VERIFY_FN), ("verify", STEP_VERIFY_CMD), ("recon_fn", STEP_RECON_FN), ("recon", STEP_RECON_CMD),
    ("dl", SDL), ("persist", SPERSIST), ("privesc", STEP_PRIVESC), ("privesc_fn", STEP_PRIVESC_FN), ("key", STEP_KEY),
    ("impair", STEP_IMPAIR_CMD), ("decode_verb", STEP_DECODE_VERB), ("netrecon", STEP_NETRECON_CMD),
    ("netrecon_fn", STEP_NETRECON_FN), ("key_read", STEP_KEY_READ), ("key_lit", KEY_LITERAL))}
_MARKER_RX = kql_regex(MARKER)
_PAGEB_RX = kql_regex(PAGE_BRANCHES)


def process_steps(row, page_dest=None):
    """Every step a worker-lineage process row matches (caller checks lineage). page_dest(row) -> True when the row's
    parsed output destination is a script page in a web root (the AIA-04b destination predicate of the platform);
    a page destination with decode verbs = DECODE, without = WRITE. MARKER (case rules as in the rule) = VERIFY."""
    raw = row.get("ProcessCommandLine") or ""
    cmd, fn = raw.lower(), (row.get("FileName") or "").lower()
    out = set()
    if _SRX["key"].search(cmd) and not _SRX["key_lit"].search(cmd):    # review 10: never a literal
        out.add("KEY")
    if _SRX["privesc"].search(cmd) or _SRX["privesc_fn"].search(fn):
        out.add("PRIVESC")
    if _SRX["persist"].search(cmd):
        out.add("PERSIST")
    if _SRX["impair"].search(cmd):
        out.add("IMPAIR")
    if _SRX["dl"].search(cmd):
        out.add("DOWNLOAD")
    if page_dest is not None and page_dest(row):
        out.add("DECODE" if _SRX["decode_verb"].search(cmd) else "WRITE")
    if _SRX["netrecon_fn"].search(fn) or _SRX["netrecon"].search(cmd):
        out.add("NETRECON")
    if _SRX["recon_fn"].search(fn) or _SRX["recon"].search(cmd):
        out.add("RECON")
    if _SRX["verify_fn"].search(fn) or _SRX["verify"].search(cmd) or _MARKER_RX.search(raw):
        out.add("VERIFY")
    return out


def process_step(row, page_dest=None):
    """The ONE step of a process event under the SPEC precedence, or None."""
    m = process_steps(row, page_dest)
    for s in STEP_PRECEDENCE:
        if s in m:
            return s
    return None


# ---- 2026-12-13 (design addition) NETRECON network / identity forms, Defender text (RULE AIA-14 and RULE AIA-SEQ carry
# the same block verbatim). Per device on its own SLIDING timeline (self-joins), never bin() (design decision A).
NET_ACTIONS = '| where ActionType in ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt", "ConnectionRequest")'
NET_INTERNAL = '| where RemoteIPType == "Private" or ipv4_is_in_any_range(RemoteIP, "__AIA_INTERNAL_NET_1__", "__AIA_INTERNAL_NET_2__")'
NET_ROLES = '| where DeviceManualTags has_any ("AIA-Role-Scanner", "AIA-Role-Management", "AIA-Role-DC")'
NET_LDAP = 'and RemotePort in (389, 636, 3268, 3269)'
DEF_NET_TEXT = [NET_ACTIONS, NET_INTERNAL, NET_ROLES, NET_LDAP, '| where RemoteIP != LocalIP',
                '| join kind=inner (NetConn | project DeviceId, T2 = Timestamp, IP2 = RemoteIP, Port2 = RemotePort, L2 = LdapChild, K2 = EvKey) on DeviceId',
                '| where T2 between ((Timestamp - 5m) .. Timestamp)',
                '| summarize PortsOnIp = dcount(Port2), LdapKeys = make_set_if(K2, L2) by DeviceId, DeviceName, ReportId, Timestamp, Ingested, IP2',
                # 2026-12-13 (verified HIGH): one key per EVENT, the LDAP burst counts distinct keys (_seq.scan_bursts ldap_count)
                'EvKey = strcat(DeviceId, "|", ReportId, "|", tostring(Timestamp));',
                '| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30',
                '| where ActionType == "LogonFailed" and isnotempty(DeviceName)',
                '| join kind=inner (Fails | project SrcName, T2 = Timestamp, A2 = Account) on SrcName',
                '| where T2 between ((Timestamp - 10m) .. Timestamp)', '| where Accounts >= 10',
                '| join kind=leftanti RoleExcluded on DeviceId', 'Step = "NETRECON", Via = "auth"',
                '| summarize Ips = dcount(IP2), MaxPorts = max(PortsOnIp), Ldap = sum(array_length(LdapKeys)) by DeviceId, DeviceName, ReportId, Timestamp, Ingested']
NET_ACTION_SET = ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt", "ConnectionRequest")
LDAP_PORT_SET = (389, 636, 3268, 3269)


def _worker_name(n):
    from _framework import WEB_WORKERS
    n = (n or "").lower()
    return n in WEB_WORKERS or n.startswith("php-fpm")


def device_conns(tables, ctx, ident_fn, tcol="Timestamp"):
    """NetConn of the rule: outbound connections / attempts from the device to an internal destination (MDE RemoteIPType
    Private; the __AIA_INTERNAL_NET_n__ placeholders are not modelled), the device's own IP excluded, allowlisted /
    role-tagged devices excluded (lab: ctx.netrecon_excluded = AIA_Allowlist + the inventory Role, standing in for the
    AIA-Role-* device tags). LdapChild = a CHILD of the web worker (InitiatingProcessParentFileName) on an LDAP port."""
    out = []
    for r in tables.get("DeviceNetworkEvents", []):
        if r.get("ActionType") not in NET_ACTION_SET or r.get("RemoteIPType") != "Private":
            continue
        if r.get("RemoteIP") == r.get("LocalIP"):
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.netrecon_excluded(hk) or ctx.netrecon_excluded(r.get("LocalIP")):
            continue
        port = int(r.get("RemotePort") or 0)
        # 2026-12-13 (verified HIGH): EvKey = DeviceId + ReportId + Timestamp, the event's unique key (Microsoft: ReportId is
        # unique only together with the device and Timestamp); the LDAP burst counts DISTINCT keys
        out.append({"host": hk, "ident": ident_fn(r), "t": ts(r.get(tcol)), "dst": r.get("RemoteIP"), "port": port,
                    "via": "edr", "lineage": _worker_name(r.get("InitiatingProcessParentFileName")) and port in LDAP_PORT_SET,
                    "ek": (r.get("DeviceId"), r.get("ReportId"), r.get("Timestamp"))})
    return out


def identity_fails(tables, ctx, ident_fn, tcol="Timestamp"):
    """Fails of the rule: IdentityLogonEvents LogonFailed with the SOURCE device in DeviceName (auth-log evidence)."""
    out = []
    for r in tables.get("IdentityLogonEvents", []):
        if r.get("ActionType") != "LogonFailed" or not r.get("DeviceName"):
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.netrecon_excluded(hk) or ctx.netrecon_excluded(r.get("IPAddress")):
            continue
        out.append({"host": hk, "ident": ident_fn(r), "t": ts(r.get(tcol)), "account": r.get("AccountName"), "via": "auth"})
    return out
