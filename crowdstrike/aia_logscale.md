# AIA: LogScale / Next-Gen SIEM queries and alerts (T1 correlation, T2 notify, T3 score)

Spec: `../docs/SPEC.md`. Authored 2026-12-12. **[ASSUMPTION]** marks syntax or field names that couldn't be checked against
documentation or a live tenant. Run each query once by hand before you save it as an alert.

These queries cover what the custom IOAs can't: anything that needs counting, timing, a negative ("no child process"),
HTTP data (IIS, WAF, firewall), or the agent score. Falcon process data is near-real-time. IIS data in LogScale is
**3 to 10 minutes late** (SPEC). The web-log alerts therefore use a 15-minute window, and they are for notification
and network-wide blocking, not for stopping the first request.

## Data and field assumptions

| Source | Fields used | Assumption |
|---|---|---|
| Falcon telemetry | `#event_simpleName`, `event_platform`, `aid`, `ComputerName`, `ParentBaseFileName`, `FileName`, `CommandLine`, `TargetProcessId`, `ParentProcessId`, `TargetFileName`, `ContextImageFileName`, `ContextBaseFileName`, `RemoteAddressIP4`, `DomainName`, `DetectName`, `PatternDisposition` | The same names as the working NemesIIS LogScale hunts (the public NemesIIS-Project repository (`crowdstrike/`)). **[ASSUMPTION]** Some names may differ in your tenant: `DriverLoad`, `ScriptControlScanTelemetry` / `ScriptContent` (needs Script-Based Execution Monitoring), `IOARuleName`, and the `aid_master_main.csv` lookup with `ProductType` (1 = workstation, 2 = DC, 3 = server) |
| Process joins (review 4) | `TargetProcessId`, `ParentProcessId`, `ContextProcessId` | Every process join in this file (03b script → process, 04b grandparent, AIA-01/02/03 grandparent) uses Falcon's own process IDs, which are **unique per process instance** (not the OS PID that Windows reuses; that is `RawProcessId`, never used for a join). **[ASSUMPTION]** as documented for Falcon telemetry; if your data only has `RawProcessId`, the grandparent and script-block joins are hunting only |
| IIS W3C (Falcon LogScale Collector / NG-SIEM IIS parser) | `source.ip`, `url.path`, `url.query`, `http.response.status_code`, `user_agent.original`, `host.name` (the web server) | **[ASSUMPTION]** ECS-style names as normalised by NG-SIEM parsers. In raw-W3C parsers they are `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)`, `s-computername`. Every query starts with `<IIS>`. Replace it with your source filter (e.g. `#Vendor=microsoft #event.module=iis`, or `#repo=iis`) |
| IIS custom request-header fields (AIA-05a) | `<HDR_CMD>` | IIS logs request headers only when you add **custom fields** (IIS Manager → Logging → Select Fields → Add Field → Request Header `X-C`, `X-Cmd`, …). The parser must extract them. The field name is site-specific |
| FortiGate / PAN | `source.ip`, `destination.ip`, `url.domain` (or `dns.question.name`), `rule.name` (IPS signature name), `event.action` | **[ASSUMPTION]** NG-SIEM normalised names. `<FW>` = your firewall source filter |
| Lookups (upload under **Files**) | `aia_asset_class.csv` (`host,class,ip,role`; 2026-12-13: `ip` maps a firewall / logon source address to its host, `role` `scanner` / `management` / `dc` is never a NETRECON source), `aia_netrecon_exclusions.csv` (`host,reason`: allowlisted NETRECON sources by name or address, 2026-12-13), `aia_agentic_infra.csv` (`ip,source,added`), `aia_block_exclusions.csv` (`cidr,reason`: proxies, load balancers, own servers, scanners, partners; review 2) | Templates in this folder. A host with **two or more rows of different classes** is a class conflict (review 2): route it as notify-only (`AIA-Class-Conflict`, `fusion_workflows.md`); never let the lookup pick one silently - run the conflict check below weekly. Untagged hosts default to **B** for **response routing** (`default(field=class, value="B")`). That default never makes a host a *server*: AIA-11o needs a **positive** A–D row (`strict=true`, no default; review 1) |
| Unsigned-image test (AIA-06) | `<UNSIGNED>` | **[ASSUMPTION]** your tenant's signature state for the image, e.g. `SignInfoFlags` on `ProcessRollup2` / the image's PE signature telemetry. If your tenant has no signature field, **delete the branches that use `<UNSIGNED>`** (no signature check = no signal; review 1) |

## Building blocks (paste-in regexes)

```
WEBWORKER   /^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i         (Linux: /^(php-fpm[\w.-]*|lsphp|httpd|apache2|nginx|java)$/i)
SHELL       /^(cmd|powershell|pwsh)\.exe$/i
MARKER      /\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+\/[Aa]/
CREDKEY     /\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b/i
CREDKEY_READ /\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b/i
KEYLIT      /(^|\s[-\/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$/i
EXPLOIT     /WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|%E2%80%A8|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|%c0%af|::\$DATA|aspnet_client\/system_web\/\d+_\d+_\d+/i
CODESHAPE   /End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i
EXECTOK     /WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell/i
SECRETTOK   /MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i
LLMPATH     /^\/(v1\/(models|chat\/completions|completions|messages|embeddings)|api\/(chat|generate|tags)|ollama\/|\.well-known\/ai-plugin\.json|openai\/)/i
UPLOADPAGE  /\/(attach|upload|files?|media|temp|tmp)[^\/]*\/[^\/]+\.(aspx|ashx|asmx|asp|jsp|jspx|php)$/i      (hunting only since review 1)
HDRCMD      /(^|[\s+&|;"'`(\\])(cmd(\.exe)?(\s|\+)*\/c|net1?(\s|\+)+user|(powershell|pwsh|whoami|certutil)(\.exe)?([\s+&|;"'`)>]|$))/i                (review 2: a bare base64 header value is no longer command evidence; HDRB64)
HDRB64      /^(?<b64h>[A-Za-z0-9+\/]{16,}={0,2})$/                                  base64-looking header value: decode, then DECCMD
CMDPARAM    /(^|&)(p|cmd|c|x|code|exec|command|run)=([^&]*[\s+&|;"'`(\\])?(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr)(\.exe)?([\s+&|;"'`)>]|$))/i
B64PARAM    /(^|&)(p|cmd|c|x|code|exec)=(?<b64p>[A-Za-z0-9+\/%]{12,}(%3D|=){0,2})(&|$)/i   raw query; urlDecode + base64Decode the value, then DECCMD
DECCMD      /(^|[\s+&|;"'`(\\])(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|dir\s|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr|wmic|rundll32|regsvr32|mshta|schtasks|iex)(\.exe)?([\s+&|;"'`)>]|$))|Invoke-(Expression|WebRequest)|Start-Process|Net\.WebClient/i
AGENTUA     /^(Mozilla\/5\.0|curl\/7\.88\.\d+|python-requests\/[\d.]+|python-httpx\/[\d.]+|aiohttp\/[\d.]+|Go-http-client\/[\d.]+|norma\/0\.4)$|\(NemesIIS\)|nemesiis/i
LLMDOMAIN   /(^|\.)(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro)$/i
```

HDRCMD / CMDPARAM / DECCMD: **review 7: command evidence = a whole command token.** A command word counts only at the start of the value or after a space / shell metacharacter / quote / `(` / `\`, and only when followed by the end of the value, a space, `.exe` or a metacharacter; the argument forms (`net user`, `cmd /c`, `reg query`, `type` / `dir` + argument) keep their own shape. An application value that merely contains a command word (`cmd=netstat_report`, `c=whoamiReport`, `run=hostname-lookup`, `cmd=tasklist.csv`) is not command evidence (test lab bn30; atk35 = the positive control: `netstat -ano`, `ipconfig.exe /all`, `whoami`, `powershell.exe -nop -c whoami` still count). The same boundaries apply to the copies inside the WEBSHELL rows and the
score query (each predicate is written once per use; keep them identical).

Sources: MARKER and CREDKEY are the same as the custom IOAs (`falcon_custom_ioa.md`). MARKER was revised on 2026-12-12:
only sentinel-like tokens after `echo`/`Write-Output`/`Write-Host` count (forms and must-not-match lines in
`falcon_custom_ioa.md`); its **tokens** are deliberately case-sensitive (no `/i`), so `echo Converting & conv.exe … &
echo Done` does not match, while the command verbs (`echo`, `Write-Output`, `Write-Host`, `whoami … set /a`) are spelled
case-insensitively since review 1 (`CMD /C WHOAMI & ECHO NEMESIIS-END` matches). EXPLOIT = NemesIIS FortiSIEM
hunt 1 / Sentinel hunt 15 shapes, plus traversal/encoding variants and build-number paths (SPEC AIA-07). LLMPATH = ARTEX
H1. UPLOADPAGE = ARTEX H2. AGENTUA = ARTEX H3 plus SPEC AIA-13. LLMDOMAIN = ARTEX H5. CODESHAPE / EXECTOK / SECRETTOK (added 2026-12-12) = the
analyzer's web-view token lists (`../analyzer/aia_analyze.py`, RE_CODE / RE_EXEC / RE_SECRET) used by AIA-03w, AIA-05d
and AIA-08w; the ASP tag only counts as `<%` followed by `@ = # $ :` or a space, so an XSS probe's `<%2Fscript>` is not
page code. Match them against path **and** query; IIS logs `+` for spaces.

**STEPCASE and WEBSTEP (2026-12-13, SPEC "High = sequence").** The step of one event, used by AIA-02 (step signals),
AIA-06 (anchors) and AIA-SEQ. One event = one step: `case{}` is first-match, and its order **is** the SPEC precedence
(KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY; 2026-12-13: NETRECON added, `net group "Domain Admins" /domain` / `nltest` are NETRECON, never also RECON), so `cmd /c net user` followed by a marker echo is
RECON and a `DownloadFile(...); echo NEMESIIS-DL:OK` line is DOWNLOAD. STEPCASE runs on a `ProcessRollup2` that already
passed the web-worker lineage join (AIA-01); a page written by the worker itself (the AIA-04a predicate, file event) is
WRITE; host-scoped impairment (the AIA-06 tamper kinds) is IMPAIR only with another step of the host in the 30 min
before it. KEY = CREDKEY (tightened 2026-12-13: an **actual** key / config-secret read - MachineKeySection reflection,
`.ValidationKey` / `.DecryptionKey`, `aspnet_regiis -pd/-pdf/-px`, a targeted `findstr` / `Select-String` of the
`<machineKey>` / `<connectionStrings>` element; never a bare key name such as `MachineKeyMonitor.exe`, which is hunting
H-03n; a whole-file `type web.config` is RECON).

```
// STEPCASE (ProcessRollup2 with web-worker lineage)
| case {
    CommandLine=/\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b/i CommandLine!=/(^|\s[-\/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$/i | step := "KEY" ;
    CommandLine=/Potato|PrintSpoofer|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+\/list|vaultcmd|mimikatz|procdump|ntdsutil|findstr\b.*\bpassword|\/etc\/shadow/i | step := "PRIVESC" ;
    FileName=/Potato|PrintSpoofer|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+\/list|vaultcmd|mimikatz|procdump|ntdsutil|findstr\b.*\bpassword|\/etc\/shadow/i | step := "PRIVESC" ;
    CommandLine=/schtasks(\.exe)?\s+\/create|\bsc(\.exe)?\s+(create|config)\b|New-Service|Register-ScheduledTask|New-ScheduledTask|CurrentVersion\\Run|reg(\.exe)?\s+add\s.*\\(Run|RunOnce|Winlogon)|\s\/add\b|New-LocalUser|crontab|systemctl\s+enable|__EventFilter|CommandLineEventConsumer|\buseradd\b/i | step := "PERSIST" ;
    CommandLine=/Set-MpPreference\b.*-Disable|Add-MpPreference\b.*-Exclusion|DisableRealtimeMonitoring|DisableAntiSpyware|ExclusionPath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|Clear-EventLog|\bsc(\.exe)?\s+(stop|delete|config)\s+(WinDefend|Sense|WdFilter|WdBoot|WdNisSvc|MsSense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(WinDefend|Sense)|bcdedit|auditpol(\.exe)?\s+\/clear|vssadmin(\.exe)?\s+delete/i | step := "IMPAIR" ;
    CommandLine=/certutil(\.exe)?\b.*[-\/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*\/transfer|DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|Net\.WebClient|\b(curl|wget)(\.exe)?\b.*https?:\/\//i | step := "DOWNLOAD" ;
    FileName=/^(certutil|powershell|pwsh|cmd)\.exe$/i CommandLine=/^(([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-\/](c|command)\s+"([^"']|'[^']*')*)([-\/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)/i CommandLine!=/\\(App_Data|aspnet_client)\\/i CommandLine=/-decode(hex)?\s|FromBase64String|base64\s+-d/i | step := "DECODE" ;
    FileName=/^(certutil|powershell|pwsh|cmd)\.exe$/i CommandLine=/^(([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-\/](c|command)\s+"([^"']|'[^']*')*)([-\/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)/i CommandLine!=/\\(App_Data|aspnet_client)\\/i | step := "WRITE" ;
    FileName=/^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\.exe)?$/i | step := "NETRECON" ;          // 2026-12-13: NETRECON command form (between WRITE and RECON)
    CommandLine=/\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s\/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+\/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp/i | step := "NETRECON" ;
    FileName=/^(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|route|nslookup|dsquery|query|uname|ifconfig)(\.exe)?$/i | step := "RECON" ;
    CommandLine=/\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|nslookup|dsquery)(\.exe)?\b|Get-AD(User|Computer|Group)|Get-(WmiObject|CimInstance)\s+Win32_|\/etc\/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bGet-ChildItem\b|Directory(\]::|\.)Get(Files|Directories)|\b(type|more|Get-Content|gc|cat)\b.*\b(web|machine)\.config\b/i | step := "RECON" ;
    FileName=/^(whoami|hostname|id)(\.exe)?$/i | step := "VERIFY" ;
    CommandLine=/(^|[\s"'&|;(\\\/])(whoami|hostname)(\.exe)?([\s"'&|;)]|$)/i | step := "VERIFY" ;
    CommandLine=/\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+\/[Aa]/ | step := "VERIFY" ;
  }

// WEBSTEP (IIS row logged BY the host - host.name = the server that wrote the log, never the client Host header -
// answered 200 or 500, that is a WEBSHELL row (is_cmd / is_secret) or inline page code answered 200 (the AIA-08w
// marker probe)). cmdtxt = each command the request hands to a SHELL: a logged command header value (HDRCMD), a B64DEC
// value that is a command (DECCMD), the value of a CMDPARAM parameter to a script page, the string arguments of an
// in-code Process.Start( / .Exec( call. Each cmdtxt is classified with STEPCASE (as CommandLine, FileName "cmd.exe")
// and the request takes the highest-precedence step; only a request without one uses the in-code tokens below.
| regex("(Process\.Start|\.Exec)\((?<execargs>[^)]*)\)", field=u, strict=false)
| case { cmdtxt=* | has_cmd := 1 ; * | has_cmd := 0 ; }        // review 9: shell command content PRESENT (classified or not)
| case { u=/<CODESHAPE>/i | in_code := 1 ; * | in_code := 0 ; }   // inline page code that runs inside the worker
| case {
    cmd_step=* | step := cmd_step ;                                   // STEPCASE over cmdtxt (split / mvexpand)
    has_cmd=1 | step := "-" ;                                         // a shell command that is no step never falls through to the in-code tokens
    in_code!=1 | step := "-" ;                                        // in-code tokens apply only to in-process code
    u=/MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i | step := "KEY" ;
    u=/DownloadString|DownloadData|HttpWebRequest|WebRequest\.Create/i u!=/File\.(WriteAllBytes|WriteAllText|AppendAllText)|StreamWriter|\.SaveAs\(|DownloadFile\(|FromBase64String/i | step := "DOWNLOAD" ;
    u=/File\.(WriteAllBytes|WriteAllText|AppendAllText)|StreamWriter|\.SaveAs\(|DownloadFile\(|FromBase64String/i | step := "WRITE" ;
    u=/MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories|Enumerate)|GetLogicalDrives/i | step := "RECON" ;
    http.response.status_code=200 u!=/WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell/i u!=/WriteFile|TransmitFile|BinaryWrite|ReadAll(Text|Bytes)/i | step := "VERIFY" ;     // the marker probe only (AIA-08w shape)
  }
| step!="-"
```

Web-step rules (SPEC "Web steps", design refinement 2026-12-13): **a command handed to a shell is classified with
the host predicates (STEPCASE)**, so `cmd=type web.config` is RECON (not KEY) and `findstr connectionString web.config` is
KEY, exactly as the EDR process event of the same action - one action never lands on two step names. The in-code tokens
apply only to inline code that runs **inside the worker**, with the same precedence at 200 and 500: a secret token read in-process = KEY (AIA-03w tokens; `TransmitFile(MapPath("~/web.config"))` answered 500 is KEY), a file write
(`File.WriteAll*`, `StreamWriter`, `SaveAs(`, including `FromBase64String` into a file and `DownloadFile(`) = WRITE,
`DownloadString` / `DownloadData` / `HttpWebRequest` / `WebRequest.Create` without a write = DOWNLOAD, `MapPath` /
`AppDomainAppPath` / `Directory.*` = RECON, and VERIFY is **only the marker probe**: inline code answered 200 with no exec / file / secret token (the AIA-08w shape); a `Response.WriteFile` / `TransmitFile` read-back of staged output is not a step. **[ASSUMPTION]** a
`split()` / multi-value pass over cmdtxt before STEPCASE (else run STEPCASE once per command source field).

**JAVALINEAGE (2026-12-13, round-8 finding).** In every web-worker lineage join (AIA-01, 02, 03a, 04b, 06 anchors,
STEPCASE / AIA-SEQ) a `java` / `javaw` parent or grandparent counts as the web worker **only when that JVM's own command
line proves an application server** (as AIA-04a's writer check since review 4). A non-web Java service
(`java -jar report-svc.jar`) running `cmd /c type web.config` is not a web-worker step (test lab bn31). Append to the
lineage join:

```
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^(java|javaw)\.exe$/i | rename(field=CommandLine, as=JvmCommandLine)},
       field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[JvmCommandLine], mode=left)
| ParentBaseFileName!=/^(java|javaw)\.exe$/i or JvmCommandLine=/org\.apache\.catalina\.startup\.Bootstrap|-Dcatalina\.base=|jboss-modules\.jar|weblogic\.Server|com\.ibm\.ws\.runtime/
// (same join on the grandparent's process ID for GrandParentBaseFileName)
```

**WEBNORM (review 1): decode before matching.** `%4Dachine%4Bey` is `MachineKey` and `END+SUB` is `End Sub`:
literal matching on the raw fields is evaded by percent-encoding and case. Every web query that matches CODESHAPE /
EXECTOK / SECRETTOK / CMDPARAM therefore starts with this block and matches the decoded `u` (path `?` query); all the
token regexes are `/i`. B64PARAM stays on the **raw** `url.query` (base64 is a raw shape).

```
| replace("\\+", with=" ", field=url.path, as=upath) | replace("\\+", with=" ", field=url.query, as=uquery)
| urlDecode(field=upath, as=upath) | urlDecode(field=uquery, as=uquery)
| u := format("%s?%s", field=[upath, uquery])
```

**[ASSUMPTION]** `urlDecode()` and `format()` names/parameters. Plus-as-space is replaced **before** decoding (so an
encoded `%2B` stays a `+`). One decoding pass: double-encoded payloads (`%2525`) are not unwrapped. **If your version
has no `urlDecode()`**, drop that line and match the raw fields: CODESHAPE still carries the `%20` / `%3C%25` forms,
but percent-encoded **letters** (`%4Dachine`) then evade the token lists. Say so in your deployment log.

**B64DEC (review 2): a long base64 value is not a command by itself.** `p=abcdefghijklmnop`, an encoded view
state or an app token all look like base64. The value is decoded and only counts when the **decoded** text carries
command content (DECCMD). Because the decoded text is the gate, the raw value only needs 12 characters before the
padding (the earlier `{16,}` missed `p=d2hvYW1pIC9hbGw=`, i.e. `whoami /all`):

```
| regex("(^|&)(p|cmd|c|x|code|exec)=(?<b64p>[A-Za-z0-9+\/%]{12,}(%3D|=){0,2})(&|$)", field=url.query, strict=false)
| urlDecode(field=b64p, as=b64p) | base64Decode(field=b64p, as=b64p_dec)
| regex("^(?<b64h>[A-Za-z0-9+\/]{16,}={0,2})$", field=<HDR_CMD>, strict=false) | base64Decode(field=b64h, as=b64h_dec)
```

**[ASSUMPTION]** `base64Decode()` name/parameters (and that it yields nothing on invalid input). PowerShell
`-EncodedCommand` payloads are UTF-16LE: add `charset="UTF-16LE"` copies if you see them. **If your version has no
`base64Decode()`**, delete the two base64 branches from WEBSHELL rows: a base64 parameter or header then stays a
**hunting** signal (H-05b below) and never alerts or blocks.

**Tempo block.** This is reused by AIA-05, 07, 09 and the score. It computes the gap between consecutive requests of
one source **to one server** (2026-12-13, design decision A: every window is keyed per host - `srv` is the server that
logged the request, never the client `Host` header - and may additionally key on the source; a source's requests to two
servers are never one timeline). **[ASSUMPTION]** The syntax and output names of `sort` with multiple fields,
`neighbor()` and `percentile()` haven't been checked. If your version lacks `neighbor()`, the mean-rate approximation
(`count(as=n) | n >= 10` over fixed 30-second time slices) is an **ALERT-ONLY** fallback: it feeds the score and
notification only, never the ATTACKERIP block set (a fixed time slice can split or merge a source's requests).

```
| ts := @timestamp | src := source.ip | srv := lower(host.name)
| sort(field=[src, srv, ts], order=[asc, asc, asc], limit=200000)
| neighbor(include=[src, srv, ts], prefix=prev)
| test(src == prev.src and srv == prev.srv)
| gap_s := (ts - prev.ts) / 1000
```

**Class-conflict check (review 2, run weekly and before every promotion):** a host or IP with more than one
class in the lookup must be fixed; until then Fusion treats it as `AIA-Class-Conflict` (notify only).

```
readFile("aia_asset_class.csv") | groupBy([host], function=count(class, distinct=true, as=classes)) | classes > 1
```

**[ASSUMPTION]** `readFile()` on an uploaded lookup; otherwise check the CSV before upload.

## Alert conventions (built-in actions only)

- **Action:** one built-in **Email** action per audience: `AIA-Email-SOC` (all) and `AIA-Email-Page` (class A and
  paging). Subject template: `[{alert_name}] {event_count} hit(s)`. Body: `{events_str}` + `{url}`. **[ASSUMPTION]**
  about the template variable names. No webhook, Slack, or custom actions.
- **Names** start with the AIA ID and confidence (`AIA-01 High: ...`). **Labels:** `AIA-High` / `AIA-Medium` /
  `AIA-Low`, plus `AIA-Class{A..E}` where the query outputs a class.
- **Class routing:** every host-keyed query ends with the asset-class lookup. **Save each High/Medium alert twice**:
  once with `| class="A"` → `AIA-Email-Page`, once with `| class!="A"` → `AIA-Email-SOC`.

  ```
  | match(file="aia_asset_class.csv", field=ComputerName, column=host, include=[class], strict=false)
  | default(field=class, value="B")
  ```
- **Confidence and evidence (review 2):** every alert outputs `aia_confidence` (the confidence of *this* hit, e.g.
  AIA-05 Medium for one request, High when corroborated) and `evidence` = `endpoint` (Falcon telemetry / IOA) or `web`
  (IIS / firewall). Routing and Fusion use both: a `web` alert never contains or kills (SPEC rule 4).
- **ATTACKERIP (review 2, rewritten in review 3): the only address any block may use.** Every alert that can
  drive an edge block ends with this block. It names exactly one candidate (`attacker_ip` = the request's remote
  client, or for AIA-11o the listed remote destination) and **starts from `block_ok="false"`**: it becomes `"true"`
  only when the candidate **parses** as exactly one address (strict IPv4 octets plus `cidr()`, or an IPv6 address
  `cidr()` places in global unicast `2000::/3`; review 4) that is **public unicast** and is not a proxy / load
  balancer / CDN / NAT egress, one of your own servers, a scanner, a partner or the security-center egress (all listed
  in `aia_block_exclusions.csv`, `cidr,reason`), and no host the source targeted is in a class conflict. Whatever
  consumes the alert (FortiSIEM → FortiGate, a firewall EDL) blocks **only** `attacker_ip`, **only** when
  `block_ok="true"`, applies `block_mode` and `block_from` (below) and still checks its own allowlist. Behind a reverse
  proxy `source.ip` is the proxy: it is in the exclusions, so nothing is blocked. If your parser derives `source.ip`
  from `X-Forwarded-For`, set `block_ok="false"` for that source unless the proxy overwrites (sanitises) the header and
  the parser takes the address the trusted proxy appended (docs/DEPLOY.md); a client-supplied header can name an innocent
  victim.

  **Set `attacker_ip` from the field the query kept.** Queries that `groupBy([src])` (AIA-07, AIA-09) no longer have
  `source.ip` after the aggregation: they set `attacker_ip := src` (review 3: the round-2 block referenced the
  discarded `source.ip`, so it was empty on those alerts). Every other web alert sets `attacker_ip := source.ip`;
  AIA-11o sets `attacker_ip := destination.ip`.

  **NONPUBLIC (review 3).** The earlier list (RFC 1918, CGNAT, loopback, link-local, ULA) let multicast,
  reserved, documentation and benchmarking addresses through. Anything in this list, anything that is not exactly one
  address, and a missing value block nothing:

  ```
  NONPUBLIC  ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
              "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
              "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "64:ff9b::/96", "100::/64",
              "2001::/23", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"]
  ```

  ```
  | attacker_ip := <SRCFIELD>                       // source.ip; src after groupBy([src]); destination.ip for AIA-11o
  | block_ok := "false" | block_why := "not validated"
  // review 4: validity by PARSING, not a loose regex (999.999.999.999 and "::::" passed the old one and then fell
  // through to block_ok="true"). IPv4: strict octets (0-255, no leading zeros) AND cidr() parses it into 0.0.0.0/0.
  // IPv6: cidr() must parse it into global unicast 2000::/3. Anything that does not parse stays block_ok="false".
  | case {
      attacker_ip=/^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/ cidr(attacker_ip, subnet=["0.0.0.0/0"]) | ip_valid := "v4" ;
      attacker_ip=/^[0-9A-Fa-f:.]+$/ attacker_ip=/:/ cidr(attacker_ip, subnet=["2000::/3"]) | ip_valid := "v6" ;
      * | ip_valid := "no" ;
    }
  | case {
      ip_valid="no" | block_why := "missing / malformed / not exactly one address (does not parse)" ;
      cidr(attacker_ip, subnet=NONPUBLIC) | block_why := "not public unicast" ;
      * | block_ok := "true" | block_why := "" ;
    }
  | match(file="aia_block_exclusions.csv", field=attacker_ip, column=cidr, mode=cidr, strict=false, include=[reason])
  | case { reason=* | block_ok := "false" | block_why := reason ; * ; }
  | match(file="aia_asset_class.csv", field=attacker_ip, column=host, strict=false, include=[class], as=own)
  | case { own=* | block_ok := "false" | block_why := "own server" ; * ; }
  // TARGETS: every host this candidate touched in the window, all memberships resolved (CLASSRES below)
  | case { t_conflict > 0 | block_ok := "false" | block_why := "class conflict on a targeted host" ; * ; }
  // review 5: the block carries its target list for later revalidation; a list the consumer cannot hold in full
  // (more than 50 distinct targets) is a truncated alias set = fail closed
  | case { t_hosts > 50 | block_ok := "false" | block_why := "more than 50 targets: cannot be revalidated (truncated)" ; * ; }
  | case { t_classA = 0 | t_classBCD = 0 | block_ok := "false" | block_why := "class E targets only: notify (SPEC matrix)" ; * ; }
  | block_mode := if(t_classA > 0, then="hold", else="expire")
  | block_from := last                              // newest event that supports THIS alert's block decision
  // review 5: RELEASE WATERMARK. A person who releases a block (any class; class A holds are only released by a
  // person) adds `ip,watermark_ms` to aia_released.csv (watermark = later of the release time and the block's newest
  // supporting event, epoch ms). Evidence at or before the watermark never blocks again; only a newer block_from does.
  // The file keeps its marker row 0.0.0.0: without it every block fails closed (a missing file would read as "never released").
  | match(file="aia_released.csv", field=attacker_ip, column=ip, include=[watermark_ms], strict=false)
  | case { watermark_ms=* | test(block_from <= watermark_ms) | block_ok := "false" | block_why := "released by a person; no newer evidence than the release watermark" ; * ; }
  | join(query={readFile("aia_released.csv") | ip="0.0.0.0" | count(as=rel_marker)}, field=[], key=[], include=[rel_marker], mode=left)
  | case { rel_marker >= 1 ; * | block_ok := "false" | block_why := "aia_released.csv missing (marker row): fail closed" ; }
  ```

  **CLASSRES / TARGETS (review 3: conflicts verified at action time, across ALL targeted hosts).** `match()` on
  `aia_asset_class.csv` returns one row, so a host listed twice silently got one class. Every alert that can act joins
  the **whole** membership list and counts the classes; a source's block decision looks at every host it touched in the
  alert window, not only the host of the row:

  ```
  // CLASSRES on a host field: class = the single class, "X" on a conflict (two or more classes), "B" when untagged
  | join(query={readFile("aia_asset_class.csv") | groupBy([host], function=[count(class, distinct=true, as=n_classes), collect([class], separator="+", as=classes)])},
         field=<HOSTFIELD>, key=host, include=[n_classes, classes], mode=left)
  | default(field=n_classes, value=0)
  | class := if(n_classes >= 2, then="X", else=if(n_classes = 1, then=classes, else="B"))

  // TARGETS on the candidate (review 5: ALL aliases, not coalesce()): every request / connection's host name AND its
  // target IP are resolved, and their memberships are COMBINED per target; a name in C with an address in D is a conflict,
  // and a row with neither alias is unresolved (= conflict, fail closed). Same window, web log + firewall.
  | join(query={(<IIS>) or (<FW>)
                | tgt := format("%s|%s", field=[host.name, destination.ip])
                | CLASSSET(host.name, h_classes) | CLASSSET(destination.ip, i_classes)
                | u := format("%s+%s", field=[h_classes, i_classes])
                | case { u=/A/ | uA := 1 ; * | uA := 0 ; } | case { u=/B/ | uB := 1 ; * | uB := 0 ; } | case { u=/C/ | uC := 1 ; * | uC := 0 ; }
                | case { u=/D/ | uD := 1 ; * | uD := 0 ; } | case { u=/E/ | uE := 1 ; * | uE := 0 ; }
                | n_union := uA + uB + uC + uD + uE
                | case { host.name!=* destination.ip!=* | class := "X" ;          // unresolved target: fail closed
                         n_union >= 2 | class := "X" ;
                         n_union = 1 | class := replace("[^A-E]", with="", field=u) | class := substring(class, begin=0, length=1) ;
                         * | class := "B" ; }                                     // untagged on every alias = B
                | groupBy([source.ip], function=[{class="X" | count(as=t_conflict)}, {class="A" | count(as=t_classA)}, {class=/^[BCD]$/ | count(as=t_classBCD)}, count(tgt, distinct=true, as=t_hosts), collect([tgt], limit=51, separator=" ", as=targets)])},
         field=attacker_ip, key=source.ip, include=[t_conflict, t_classA, t_classBCD, t_hosts, targets], mode=left)
  | default(field=[t_conflict, t_classA, t_classBCD, t_hosts], value=0)

  // CLASSSET(<FIELD>, <OUT>): every class of one alias, "+"-joined, empty when untagged (the CLASSRES join without the X/B mapping)
  | join(query={readFile("aia_asset_class.csv") | groupBy([host], function=[collect([class], separator="+", as=<OUT>)])},
         field=<FIELD>, key=host, include=[<OUT>], mode=left)
  | default(field=<OUT>, value="")
  ```

  **[ASSUMPTION]** `neighbor(direction=succeeding)` (WEBSHELL rows; without it, run the same `neighbor()` over the
rows sorted in descending time order). **[ASSUMPTION]** `cidr()` does not match a value it cannot parse as an address
  (test in Audit: `999.999.999.999`, `::::`, `1.2.3` and `01.2.3.4` must all end with `block_ok="false"`).
  **[ASSUMPTION]** `readFile()` inside a `join()` subquery and `collect(separator=)`; if your version cannot, generate
  a resolved lookup (`host,class` with `X` for every conflicted host) from the weekly conflict check and match that:
  the action-time property then depends on the check having run since the last inventory change, so re-run it after
  every change. **A conflicted host or a conflicted target = notification only** (no block, no kill, no containment).

  **block_mode and block_from (review 3).** `block_mode="expire"`: the consumer blocks for **7 days counted from
  `block_from`** (the newest event that independently supports the block: the last qualifying request of this alert,
  not the alert run, not the consumer's execution time) and **refuses** when `block_from + 7 d` is already past (a
  replayed or late alert never renews a block). `block_mode="hold"` (any targeted host is class A): **never** the
  FortiGate IPS quarantine / banned-user API (its expiry is finite); the consumer adds the address to a separate
  **human-release** address group (`AIA-Hold`, its own deny policy, released only by a person: `../fortinet/fortisiem/`,
  `../docs/DEPLOY.md`) or, where it has none, notifies only.

  **Class E targets (2026-12-12 matrix fix).** The SPEC matrix has no IP block for class E at any confidence (E High =
  auto-isolate on endpoint evidence, E Medium = notify). A source whose targets are **all** class E (`t_classA = 0` and
  `t_classBCD = 0`; untagged targets count as B) gets `block_ok="false"`, `block_why="class E targets only"`: notify
  only. A source that also reached an A–D (or untagged) host keeps that host's block decision (A = hold).

  **Block lifecycle: revalidation and mode changes (review 5).** A block is only as good as the classification and
  mode it was made under, so the consumer keeps, for every block it makes, the alert's `attacker_ip`, `targets` (every
  alias the source reached; more than 50 = `block_ok="false"`), `block_from`, `block_mode` and the alert name, and
  exports the active set as `aia_active_blocks.csv` (`ip,targets,block_mode,block_from,alert`; FortiSIEM: the
  `AIA-Active-Blocks` report, `../fortinet/fortisiem/aia_response_fortisiem.md` § 7). The scheduled search
  **`AIA-Block-Revalidate`** (hourly, and run by hand after every upload of `aia_asset_class.csv` and every mode switch)
  re-resolves every stored target through CLASSSET (all aliases combined) and emits one **revoke** row per block that
  is no longer authorised; the consumer removes it (FortiGate: clear the quarantine / remove the address-group member)
  and records why:

  ```
  readFile("aia_active_blocks.csv")
  | split(field=targets, by=" ") | tgt := targets
  | tn := splitString(field=tgt, by="\|", index=0) | ti := splitString(field=tgt, by="\|", index=1)
  | CLASSSET(tn, h_classes) | CLASSSET(ti, i_classes) | u := format("%s+%s", field=[h_classes, i_classes])
  | (same uA..uE / n_union / class mapping as TARGETS)
  | groupBy([ip, block_mode], function=[{class="X" | count(as=t_conflict)}, {class="A" | count(as=t_classA)}, {class=/^[BCD]$/ | count(as=t_classBCD)}, count(as=t_n)])
  | case { t_n = 0 | revoke := "no stored targets: cannot be revalidated" ;
           t_conflict > 0 | revoke := "a target is now in a class conflict" ;
           t_classA = 0 t_classBCD = 0 | revoke := "targets are now class E only" ;
           block_mode="expire" t_classA > 0 | revoke := "a target is now class A: never the expiring quarantine (a person decides on a hold)" ;
           block_mode="hold" t_classA = 0 | revoke := "no target is class A any more: the human-release hold is not authorised" ;
           * | revoke := "" ; }
  | revoke!=""
  ```

  **Entering Audit** revokes every automated block the AIA alerts caused, as an audited transition: the consumer
  empties the AIA block group / EDL and clears the AIA quarantines (`../fortinet/fortisiem/aia_response_fortisiem.md` § 7,
  `../fortinet/fortigate/fortigate_t0.md` "Audit transition"), keeps the exported list as the record, and stops acting on
  `block_ok` (the alerts keep firing). Test (DEPLOY Phase 2 and every promotion): block a documentation address in a
  lab, add a second class to its target in `aia_asset_class.csv`, run `AIA-Block-Revalidate`: one revoke row; switch
  to Audit: the block group / EDL is empty.

  **The automated block set.** Only these alerts may carry `block_ok="true"` to a consumer: AIA-03w, AIA-05 (Medium /
  High), AIA-07 / 07b, AIA-08w, AIA-09, AIA-11o. **Inbound AIA-11 and 11n (Low) are never in it** (`block_ok="false"`,
  digest only), nor are the score, AIA-10 and AIA-13.
- **Alert types:** single-event queries → **Filter alert** (near-real-time, per event, throttle by host). Aggregations →
  **Standard (aggregate) alert** with the interval and window given per query.
- **Falcon Next-Gen SIEM:** save the same queries as **correlation rules** (severity High / Medium / Low, name `AIA-...`)
  instead of alerts. They then create detections that the Fusion workflows (`fusion_workflows.md`) route by host group
  and severity. That is the only way a LogScale-only behaviour (AIA-SEQ, 2026-12-13) can lead to Falcon
  **containment** natively. **[ASSUMPTION]** that correlation rules exist in your NG-SIEM SKU.
- **Rollout (2026-12-13, SPEC "High = sequence"):** alerts are notification-only in every mode. Containment comes only
  through Fusion (Full mode), and only from **AIA-SEQ High** (≥ 3 distinct steps on one host in a sliding 60 min, at
  least one Falcon / EDR step) and **AIA-03 High** (KEY: an actual key / config-secret read with web-worker lineage).
  The step signals AIA-01, AIA-02, AIA-04 and AIA-06 are **Medium** (notify / page; class A pages) and never contain;
  their custom IOA forms keep only the approved T0 prevention (page-write Block, AIA-06a-d Kill / Block).
  **Web-only correlation detections (AIA-03w, AIA-05, AIA-07/07b, AIA-08w, AIA-09, AIA-10, AIA-11/11o, AIA-13) never
  contain** (review 1, SPEC rule 4): web corroboration stays High for the edge block and the page only. They carry
  `source.ip` for the edge block and notify.

---

## AIA-01 Medium: web worker command echoes a marker (VERIFY step signal)

**2026-12-13 (SPEC "High = sequence"):** a marker command is the VERIFY step: Medium, notify / page, never contains.
High comes from AIA-SEQ (≥ 3 distinct steps on the host in 60 min) or AIA-03 (KEY).

Derived from: NemesIIS LogScale hunts 1 and 2, ARTEX H4.

```
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+\/[Aa]/
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | rename(field=ParentBaseFileName, as=GrandParentBaseFileName)},
       field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[GrandParentBaseFileName], mode=left)
| ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or GrandParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
| <STEPCASE>          // review 9: SPEC precedence (building block) - a marker on a line that is also a higher step is that step only
| step="VERIFY"
| match(file="aia_asset_class.csv", field=ComputerName, column=host, include=[class], strict=false) | default(field=class, value="B")
| table([@timestamp, ComputerName, class, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine], limit=200)
```

Alert: Standard alert (the join needs one). Interval 1 min, window 5 min, throttle 30 min per `ComputerName`.
Label `AIA-Medium`. Linux: swap `event_platform=Lin` and the Linux WEBWORKER regex.

## AIA-02 Medium: risky step under a web worker (step signal; the 3-stage High is superseded by AIA-SEQ)

**2026-12-13 (SPEC "High = sequence").** The old "≥ 3 kill-chain stages in 120 s = High" is superseded: three distinct
steps inside 120 s are inside 60 min, so AIA-SEQ (below) raises the High at the same event. AIA-02 is now the
**step-signal** rule: one Medium row per step event under the web worker for the steps no other rule names - VERIFY by
`whoami` / `hostname` (the marker form is AIA-01), RECON, DOWNLOAD, PRIVESC, PERSIST and lineage IMPAIR (KEY is AIA-03,
DECODE / WRITE are AIA-04). Derived from: NemesIIS LogScale hunt 1 (web-worker children), ARTEX H4.

```
#event_simpleName=ProcessRollup2 event_platform=Win
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | rename(field=ParentBaseFileName, as=GrandParentBaseFileName)},
       field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[GrandParentBaseFileName], mode=left)
| ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or GrandParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
// + STEPCASE (building blocks); a VERIFY row counts here only by whoami / hostname (the marker form is AIA-01)
| step=/^(RECON|DOWNLOAD|PRIVESC|PERSIST|IMPAIR)$/ or (step="KEY" CommandLine!=/\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b/i) or (step="VERIFY" (FileName=/^(whoami|hostname|id)(\.exe)?$/i or CommandLine=/(^|[\s"'&|;(\\\/])(whoami|hostname)(\.exe)?([\s"'&|;)]|$)/i))
| aia_confidence := "Medium" | evidence := "endpoint"
| match(file="aia_asset_class.csv", field=ComputerName, column=host, include=[class], strict=false) | default(field=class, value="B")
| table([@timestamp, ComputerName, class, step, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine], limit=200)
```

Alert: Standard (the join needs one). Interval 1 min, window 5 min, throttle 30 min per `aid` **and** `step`. Label
`AIA-Medium` (class A pages: save it twice per the class-routing convention). Never contains: the Fusion containment
condition names only AIA-SEQ and AIA-03 (`fusion_workflows.md`).

## AIA-03 High: machineKey / secret extraction (KEY PROVEN: High on its own, the only KEY form that may act)

**2026-12-13 (SPEC "High = sequence"): KEY stays High alone, and needs an ACTUAL key / config-secret read.** CREDKEY is
tightened (building blocks): the bare `machineKey|validationKey|decryptionKey|AutoGenKeys|OpenWebConfiguration|web\.config`
alternation matched a helper named `MachineKeyMonitor.exe --health` under the worker (round-8 finding) and a whole-file
`type web.config` (now RECON). Those are hunting only (H-03n). Response note (KEY PROVEN, 03p): a key compromise -
rotate the machineKey **and** the connection strings on this server and every server sharing them; KEY EXPRESSION
(AIA-03e) and the KEY search step (AIA-02 KEY): verify first, rotate when confirmed or unresolved (review 12).

**Review 11 (design decision 2026-12-13): three KEY tiers.** A command-line regex cannot separate executed code from
a quoted string inside a larger command (`powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"` reads
nothing), so only a **structural** proof may act on its own:
- **KEY PROVEN = this query `AIA-03 High` (03p):** the `aspnet_regiis.exe` **process image** (`FileName`, never a
  command-line string) with web-worker lineage (parent or grandparent) and a decrypt / export switch (`-pd` / `-pdf` /
  `-px`) on its own command line. The NG-SIEM correlation rule `AIA-03 High` is a Fusion containment trigger
  (`fusion_workflows.md` WF-CDE-H-C, Full, C/D/E).
- **KEY EXPRESSION = `AIA-03e High` (below):** every PowerShell / reflection / GetSection / `$obj.ValidationKey` /
  ConnectionStrings form. High severity, pages, a KEY step for AIA-SEQ (STEPCASE), **never** a containment trigger.
- **KEY SEARCH:** unchanged (AIA-02 KEY step signal, Medium).

Derived from: NemesIIS LogScale hunt 8 (process form); aspnet_regiis decryption of protected config sections.

```
// 03p: KEY PROVEN - the aspnet_regiis.exe process image, web-worker lineage (same join as AIA-01)
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^aspnet_regiis\.exe$/i
| CommandLine=/\s[-\/]p(d|df|x)\b/i
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | rename(field=ParentBaseFileName, as=GrandParentBaseFileName)},
       field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[GrandParentBaseFileName], mode=left)
| ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or GrandParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
| table([@timestamp, ComputerName, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine], limit=200)

// H-03n (HUNTING ONLY, no alert; 2026-12-13): bare key-name tokens under the worker that are NOT an actual read
//      (a helper or tool NAMED like the key, e.g. MachineKeyMonitor.exe --health; a whole-file type web.config = RECON).
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/machineKey|validationKey|decryptionKey|AutoGenKeys|OpenWebConfiguration|web\.config/i
| CommandLine!=/\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b/i
| ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
| table([@timestamp, ComputerName, ParentBaseFileName, FileName, CommandLine], limit=200)
```

Alert: 03p Standard (interval 1 min, window 5 min). Throttle 30 min per host. Label `AIA-High`, `AIA-KeyProven`.
**Any hit (KEY PROVEN) means a key compromise: rotate the machine keys** on that server and on every server sharing them
**and the connection-string credentials** (NemesIIS README; review 12).

### AIA-03e High: machineKey / secret expression in a PowerShell command (KEY EXPRESSION, page only)

**Review 11 (design decision 2026-12-13).** The key expression inside a PowerShell invocation (03a: process
command line; 03b: script content of a worker-lineage script host), never an output-only literal (KEYLIT). **High
severity, pages, a KEY step for AIA-SEQ - never an automated action on its own:** the literal exclusion only covers a
command that is *entirely* an output literal, so a mixed statement (`Write-Output` of the words, then `Get-Date`) still
matches. Deploy as the NG-SIEM correlation rule **`AIA-03e High`**; it is **not** a Fusion containment trigger (WF-CDE-H-C
names `AIA-SEQ High` and `AIA-03 High` only; `AIA-03e High` does not start with `AIA-03 High`). **Residual risk:** a printed
key string inside a larger script still counts as one KEY step in AIA-SEQ; a sequence High also needs two other distinct
steps on the same host within 60 min, at least one EDR-seen.

```
// 03a: process form, web-worker lineage (same join as AIA-01): the PowerShell key expression (KEY EXPRESSION)
#event_simpleName=ProcessRollup2 event_platform=Win
| CommandLine=/\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)/i
| CommandLine!=/(^|\s[-\/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$/i
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | rename(field=ParentBaseFileName, as=GrandParentBaseFileName)},
       field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[GrandParentBaseFileName], mode=left)
| ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or GrandParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
| table([@timestamp, ComputerName, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine], limit=200)

// 03b: script-content form, WEB-WORKER LINEAGE REQUIRED (review 2)
//      [ASSUMPTION: event and field names; needs script-based execution monitoring]
//      review 9: an ACTUAL read only (reflection verb with the key member names, property access, targeted element
//      read = CREDKEY); a script that merely names MachineKeySection is hunting H-03b
#event_simpleName=/^ScriptControl/ event_platform=Win
| ScriptContent=/\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings/i
| ScriptContent!=/(^|\s[-\/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$/i
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | rename(field=FileName, as=ScriptHost) | rename(field=ParentBaseFileName, as=ScriptHostParent) | rename(field=GrandParentBaseFileName, as=ScriptHostGrandParent)},
       field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ScriptHost, ScriptHostParent, ScriptHostGrandParent], mode=inner)
| ScriptHost=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or ScriptHostParent=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or ScriptHostGrandParent=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
| table([@timestamp, ComputerName, ScriptHostGrandParent, ScriptHostParent, ScriptHost, ScriptContent], limit=200)

// H-03b (HUNTING ONLY, no alert): the same script content with no web-worker lineage - an administrator, a
//      configuration-management agent or a backup tool inspecting MachineKeySection. Review weekly.
#event_simpleName=/^ScriptControl/ event_platform=Win
| ScriptContent=/ValidationKeyInternal|DecryptionKeyInternal|MachineKeySection|s_autogenKeys|GetApplicationConfig/i
| table([@timestamp, ComputerName, FileName, ScriptContent], limit=200)
```

**03b needs web-worker lineage (review 2).** The script host (the process that ran the script block, joined on
`ContextProcessId`) must be the web worker or have it as parent or grandparent. Before, any administrative script that
inspected `MachineKeySection` was a High detection and could reach Full-mode containment of a class C/D/E host. Without
lineage it is hunting (H-03b). **[ASSUMPTION]** `ContextProcessId` on script-control events and
`GrandParentBaseFileName` on `ProcessRollup2`; if the latter is missing, add the grandparent join of AIA-01.

Alert: 03a Standard (interval 1 min, window 5 min). 03b Standard (the join needs one; interval 1 min, window 5 min).
Throttle 30 min per host. Label `AIA-High`, `AIA-PageOnly` (no containment).
**KEY EXPRESSION - verify before you rotate (review 12):** did the expression run (key material in a response, a
page or a file written by the worker) or is it a printed / quoted string? Treat it as a potential key exposure and
rotate the machine keys (on every server sharing them) and the connection-string credentials when the read is
confirmed **or cannot be ruled out** (NemesIIS README).

### AIA-03w Medium / High: machineKey / connection-string code in a web request, answered 200 (web view)

It carries `source.ip`, so it can drive the edge block; the EDR forms above stay authoritative. **Review 1:** one
request is **Medium** (block the source + notify); **High** needs corroboration: ≥ 2 secret- or command-bearing
requests from the same source within 30 min (the WEBSHELL rows below, shared with AIA-05). Matching is on the decoded
request (WEBNORM).

**Review 2 (corroboration).** Each request is **one row** however many branches it matches, so a single request
carrying both inline exec code and a command parameter counts once (Medium). Rows are counted **per source** (any of
your web servers; **2026-12-13: and per server** - corroboration never combines requests to two hosts) in a **sliding 30-min window** (since review 4: each request's own window, i.e. another
qualifying request from the same source to the same host within 30 min before or after it, `neighbor()`), and secret-bearing (03w) and command-bearing
(05) requests count **together**: one secret request and one command request from the same source within 30 min make
both AIA-03w and AIA-05 High. Base64 values count only when the decoded text is a command (B64DEC).

**WEBSHELL rows** (used by AIA-03w and AIA-05):

```
<IIS>
| replace("\\+", with=" ", field=url.path, as=upath) | replace("\\+", with=" ", field=url.query, as=uquery)
| urlDecode(field=upath, as=upath) | urlDecode(field=uquery, as=uquery)
| u := format("%s?%s", field=[upath, uquery])
| regex("(^|&)(p|cmd|c|x|code|exec)=(?<b64p>[A-Za-z0-9+\/%]{12,}(%3D|=){0,2})(&|$)", field=url.query, strict=false)
| urlDecode(field=b64p, as=b64p) | base64Decode(field=b64p, as=b64p_dec)
| regex("^(?<b64h>[A-Za-z0-9+\/]{16,}={0,2})$", field=<HDR_CMD>, strict=false) | base64Decode(field=b64h, as=b64h_dec)
| case {
    <HDR_CMD>=/(^|[\s+&|;"'`(\\])(cmd(\.exe)?(\s|\+)*\/c|net1?(\s|\+)+user|(powershell|pwsh|whoami|certutil)(\.exe)?([\s+&|;"'`)>]|$))/i | is_cmd := 1 ;
    b64h_dec=/(^|[\s+&|;"'`(\\])(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|dir\s|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr|wmic|rundll32|regsvr32|mshta|schtasks|iex)(\.exe)?([\s+&|;"'`)>]|$))|Invoke-(Expression|WebRequest)|Start-Process|Net\.WebClient/i | is_cmd := 1 ;
    http.response.status_code=/^(200|500)$/ u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i u=/WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell/i | is_cmd := 1 ;
    url.path=/\.(aspx|ashx|asmx|asp|php|jsp|jspx)$/i uquery=/(^|&)(p|cmd|c|x|code|exec|command|run)=([^&]*[\s+&|;"'`(\\])?(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr)(\.exe)?([\s+&|;"'`)>]|$))/i | is_cmd := 1 ;
    url.path=/\.(aspx|ashx|asmx|asp|php|jsp|jspx)$/i b64p_dec=/(^|[\s+&|;"'`(\\])(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|dir\s|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr|wmic|rundll32|regsvr32|mshta|schtasks|iex)(\.exe)?([\s+&|;"'`)>]|$))|Invoke-(Expression|WebRequest)|Start-Process|Net\.WebClient/i | is_cmd := 1 ;
    * | is_cmd := 0 ;
  }
| case {
    http.response.status_code=200 u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i u=/MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i | is_secret := 1 ;
    * | is_secret := 0 ;
  }
| is_cmd=1 or is_secret=1
// one row per request (each request once, however many branches it matched); per SOURCE AND HOST, in time order
// (2026-12-13, design decision A: corroboration keys on the source AND the server that logged the request, never merges
// hosts): corr = another qualifying request (secret or command) from the SAME source to the SAME host within 30 min
// before or after THIS one
| sort(field=[source.ip, host.name, @timestamp], order=[asc, asc, asc], limit=200000)
| neighbor(include=[source.ip, host.name, @timestamp], prefix=prev)
| neighbor(include=[source.ip, host.name, @timestamp], prefix=next, direction=succeeding)
| corr := if((prev.source.ip == source.ip and prev.host.name == host.name and @timestamp - prev.@timestamp <= 1800000) or (next.source.ip == source.ip and next.host.name == host.name and next.@timestamp - @timestamp <= 1800000), then=1, else=0)
// review 4: High is carried by the request that HAS the behaviour, inside its OWN window: a command row is High
// only when it is itself corroborated (hi_cmd), a secret row likewise (hi_sec). No flag moves from one row to another.
| hi_cmd := if(is_cmd = 1 and corr = 1, then=1, else=0) | hi_sec := if(is_secret = 1 and corr = 1, then=1, else=0)
| groupBy([source.ip, host.name], function=[count(as=rows), sum(is_cmd, as=n_cmd), sum(is_secret, as=n_secret), sum(corr, as=n_corr), max(hi_cmd, as=high_cmd), max(hi_sec, as=high_secret), {hi_cmd = 1 | max(@timestamp, as=last_high_cmd)}, {hi_sec = 1 | max(@timestamp, as=last_high_sec)}, {is_cmd = 1 | max(@timestamp, as=last_cmd)}, {is_secret = 1 | max(@timestamp, as=last_secret)}, collect([url.path, http.response.status_code, user_agent.original], limit=10), min(@timestamp, as=first), max(@timestamp, as=last)])
// + CLASSRES(host.name) (alert conventions; class "X" = conflict = notify only)
| evidence := "web"
// + ATTACKERIP with attacker_ip := source.ip, TARGETS, block_from per behaviour (review 5): AIA-05 High
//   last_high_cmd, AIA-05 Medium last_cmd, AIA-03w High last_high_sec, AIA-03w Medium last_secret
```

AIA-03w = WEBSHELL rows `| n_secret >= 1`. Save it twice: `| high_secret = 1` as **AIA-03w High** and
`| high_secret = 0` as **AIA-03w Medium** (`aia_confidence` accordingly). `high_secret` = a **secret** request on this
host that is itself corroborated: another qualifying (secret or command) request from the same source within 30 min
of it (`corr`, either side). **Review 4:** the round-2/3 form set the flag on any row whose 30-min window held a
qualifying request of the other kind, so a flag earned on host B by an unrelated pair could be combined, after the
`groupBy([source.ip, host.name])`, with an uncorroborated row; each High now rests on its own request's window
(`hi_cmd` / `hi_sec` per row, `max()` per host). **Review 5: expiry per behaviour.** Each alert's `block_from` is
the newest request that supports **that** alert's behaviour: AIA-03w High `last_high_sec` (newest corroborated secret
request), AIA-03w Medium `last_secret`; AIA-05 High `last_high_cmd`, AIA-05 Medium `last_cmd`. The round-4 shared
`last_high` let a later corroborated secret-only request extend an AIA-05 block although it does not support AIA-05. Standard alert, interval 5 min, **window 35 min** (the 30-min
corroboration span plus the IIS lag; review 2: the span is sliding, not the alert window),
throttle 60 min per `source.ip`. Response guidance in the alert text: **rotate the machineKey and the
connection-string credential** on the host (and every host sharing them); the request ran with the app pool's rights.
Web-only: it blocks the source and notifies, never contains (SPEC rule 4).

## AIA-04 Medium: web worker writes a script page, or something decodes one into a web root (WRITE / DECODE step signal)

**2026-12-13 (SPEC "High = sequence"):** 04a is the WRITE step, 04b the DECODE step (decode verb) or WRITE step (`echo`
/ `Set-Content` into the page): Medium, notify / page, never contains. The custom IOA page-write **Block** stays as
approved T0 prevention (`falcon_custom_ioa.md`).

Derived from: NemesIIS LogScale hunts 5 and 10.

```
// 04a: page written by a web worker into a WEB ROOT (review 1: was "anywhere except Temporary ASP.NET Files")
#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/ event_platform=Win
| TargetFileName=/\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$/i
| TargetFileName!=/Temporary ASP\.NET Files/i
| TargetFileName!=/\\(App_Data|aspnet_client)\\/i        // + your approved application write folders (CMS page store, ...)
| TargetFileName!=/[\\\/]work[\\\/]Catalina[\\\/]/i     // Tomcat's JSP compile output (like Temporary ASP.NET Files)
// review 4: WRITER IDENTITY VERIFIED. Native workers by image; java / javaw only when the writing JVM's own
// command line proves it is an app server (a Java build tool writes .jsp files into webapps routinely)
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | FileName=/^(java|javaw)\.exe$/i | rename(field=CommandLine, as=WriterCommandLine)},
       field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[WriterCommandLine], mode=left)
| ContextImageFileName=/\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$/i or (ContextImageFileName=/\\(java|javaw)\.exe$/i WriterCommandLine=/org\.apache\.catalina\.startup\.Bootstrap|-Dcatalina\.base=|jboss-modules\.jar|weblogic\.Server|com\.ibm\.ws\.runtime/)
| table([@timestamp, ComputerName, TargetFileName, SHA256HashData, ContextImageFileName, WriterCommandLine], limit=200)

// 04b: certutil / base64 decode into a web root, WEB-WORKER LINEAGE REQUIRED (review 2)
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(certutil|powershell|pwsh|cmd)\.exe$/i
| CommandLine=/-decode(hex)?\s|FromBase64String|base64\s+-d/i
// review 6: the page must be the PARSED OUTPUT DESTINATION (DESTPAGE: certutil -decode's output argument, a > / >> target,
// Set-Content / Out-File / Add-Content -Path, File.WriteAll* / AppendAllText's first argument), not merely named on the line.
// review 7: QUOTE-AWARE - the verb / redirection is outside quotes (the prefix has balanced quotes; a powershell -c / -Command
// "..." or cmd /c "..." wrapper is stripped and its '...' strings skipped). Write-Output 'FromBase64String > ...page.aspx' only prints
// text (test lab bn29). Unresolvable quoting = no 04b alert; the page write itself still fires 04a; H-04b keeps the line for hunting
| CommandLine=/^(([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-\/](c|command)\s+"([^"']|'[^']*')*)([-\/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)/i
| CommandLine!=/\\(App_Data|aspnet_client)\\/i              // APP_WRITE_PATHS: + your approved application write folders
| UserName!=/<DEPLOY_IDENTITY>/i                             // your deployment service accounts (LogScale has the user; an IOA has not)
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win | ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | rename(field=ParentBaseFileName, as=GrandParentBaseFileName)},
       field=[aid, ParentProcessId], key=[aid, TargetProcessId], include=[GrandParentBaseFileName], mode=left)
| ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i or GrandParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i
| table([@timestamp, ComputerName, GrandParentBaseFileName, ParentBaseFileName, FileName, CommandLine], limit=200)

// H-04b (HUNTING ONLY, no alert): the same decode with NO web-worker lineage - an administrator or deployment
//      decoding a page into a web root. Review weekly; add the identity / tool to the 04b exclusions once known.
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(certutil|powershell|pwsh|cmd)\.exe$/i
| CommandLine=/(-decode(hex)?\s|FromBase64String|base64\s+-d).*\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|php|jsp|jspx)/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine], limit=200)
```

****04a writer identity (review 4).** `java.exe` / `javaw.exe` writing a page counts only when the writing JVM's
own command line (joined by its unique Falcon process ID) shows an application server (Tomcat `Bootstrap` /
`-Dcatalina.base=`, JBoss/WildFly, WebLogic, WebSphere); Tomcat's `work\Catalina` compile output is excluded.
**Deployment exclusion:** Tomcat unpacks WAR files as the JVM (`unpackWARs="true"`, the default), so each deployment
writes JSPs: deploy exploded applications through your deployment tool and set `unpackWARs="false"`, or add the
deployed application folders to the exclusions. The AIA-06 anchor's 04a branch takes native workers only (a
Java-server write anchors through its AIA-04a High detection).

**04b destination (review 6).** The script page must be the **parsed output destination** of the decode: certutil
`-decode`'s second (output) argument, a `>` / `>>` redirection target, the `-Path` / `-FilePath` / `-LiteralPath` (or first
positional) argument of `Set-Content` / `Out-File` / `Add-Content`, or the first argument of `File.WriteAllBytes` /
`WriteAllText` / `AppendAllText`. Decoding **from** a page into a temp file, or a page path that is only echoed, is not a
page write. A write the parser cannot see still fires 04a from the file-write event.

**04b needs web-worker lineage (review 2).** A deployment or an administrator running `certutil -decode
page.b64 C:\inetpub\wwwroot\app\page.aspx` (or a `FromBase64String` write) used to be a High detection that could
reach Full-mode containment. Now the decoder (or the shell that ran it) must descend from the web worker; approved
write folders and deployment identities are excluded; everything else is hunting (H-04b).

Alert: Filter alert, throttle 30 min per host. Label `AIA-Medium`. 04a only counts writes under a web root (add your
own app roots, e.g. `D:\Apps`, to the include). Deployment tools (Web Deploy / WMSvc, build agents) never match: the
writer must be the web worker itself. Exclude your CMS / upload-feature folders (`TargetFileName!=/\\App_Data\\cms\\/i`)
and any app that legitimately writes pages as the app-pool identity before Contain-light.

## AIA-05 Medium / High: header- or parameter-command web shell

Derived from: observed intrusions (`X-C`/`X-Cmd` headers, base64 `p` parameter, inline exec code), ARTEX H2.
**Revised in review 1:** every alert needs **command content** (a command header, a base64 or command-token
parameter to a script page, or inline page code with an exec token answered 200/500), matched on the decoded request.
One command-bearing request = **Medium** (block the source + notify); **High** = ≥ 2 command- or secret-bearing requests
from the same source within 30 min. A script page in an upload folder answered 200 (old 05c), or a new page polled at
tempo, without command content is **hunting only**: a legitimate `/files/report.aspx` or a load balancer polling a new
`/health.aspx` is not a web shell.

AIA-05 = the **WEBSHELL rows** block (under AIA-03w) `| n_cmd >= 1`. Save it twice: `| high_cmd = 1` as **AIA-05 High**
(a **command** request on this host that is itself corroborated, review 4; `block_from := last_high_cmd`, review 5) and
`| high_cmd = 0` as **AIA-05 Medium**. Standard alert, interval 5 min, **window 35 min** (sliding 30-min
corroboration, review 2), throttle 60 min per `source.ip`.
Output carries `source.ip`, so FortiSIEM / the firewall can block it: AIA-05 ends with ATTACKERIP (the WEBSHELL rows
block: `attacker_ip := source.ip`, TARGETS, `block_from := last_high_cmd` for High / `last_cmd` for Medium, review 5). Web-only: never
contains (SPEC rule 4).

Branches inside WEBSHELL rows (all `is_cmd`):

| Branch | What | Note |
|---|---|---|
| 05a | command-like custom request header `<HDR_CMD>` (HDRCMD) | needs IIS custom-field logging, see "Data and field assumptions" |
| 05d | inline page code (CODESHAPE) with an exec token (EXECTOK), 200 or 500 | a 500 on a Process.Start payload still ran the command |
| 05p | command-token parameter (CMDPARAM) to a script page | decoded: `cmd=type+C%3A%5C...web.config` = `type C:\...web.config` |
| 05b | base64 `p`/`cmd`/... parameter (≥ 12 chars + padding) to a script page (B64PARAM, raw query) **whose decoded value is a command** (B64DEC / DECCMD); a base64 header value (HDRB64) likewise | review 2: an undecodable or non-command value (app token, view state) is not evidence: hunting H-05b only |

```
// 05a-alt: no custom-field logging, but the FortiGate custom IPS signature AIA.WebShell.HeaderCmd is deployed (../fortinet/fortigate/fortigate_t0.md)
<FW>
| rule.name="AIA.WebShell.HeaderCmd"                       // exact name: the prefix also matched HeaderCmd.Rate (review 4)
| groupBy([source.ip, destination.ip], function=[count(network.session.id, distinct=true, as=n), min(@timestamp, as=first)])
| n >= 2                                                     // distinct sessions = distinct requests, never log rows [ASSUMPTION: session field]
```

05a-alt is **Medium at most** (the IPS saw a header, not what ran) and needs ≥ 2 hits in the window; a single
signature hit goes to the Low digest (SPEC rule 4: single signature hits are logged, not acted on).

```
// 05b+: optional enrichment: only pages Falcon saw written in the last 24 h ("recently created page")
//       append to WEBSHELL rows:  | regex("(?<page>[^/]+)$", field=url.path) | page := lower(page)
//       | join(query={#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/ | regex("(?<page>[^\\\\]+)$", field=TargetFileName) | page := lower(page)},
//              field=page, include=[TargetFileName, ComputerName], start=24h)      [ASSUMPTION: join start= parameter]

// H-05b (HUNTING ONLY, no alert; review 2): long base64-looking p/cmd/... values to script pages whose decoded
//       text is not a command (or a tenant without base64Decode()). Review by hand; never blocks.
<IIS>
| url.path=/\.(aspx|ashx|asmx|asp|php|jsp|jspx)$/i
| url.query=/(^|&)(p|cmd|c|x|code|exec)=(?<b64p>[A-Za-z0-9+\/%]{12,}(%3D|=){0,2})(&|$)/i
| groupBy([source.ip, host.name, url.path], function=[count(as=hits), min(@timestamp, as=first)])

// H-05c (HUNTING ONLY, no alert; review 1): script served from an upload-like folder (ARTEX H2). Review by hand,
//       or alert on it only after joining "page written in the last 24 h" (05b+) AND a command branch above.
<IIS>
| http.response.status_code=200
| url.path=/\/(attach|upload|files?|media|temp|tmp)[^\/]*\/[^\/]+\.(aspx|ashx|asmx|asp|jsp|jspx|php)$/i
| groupBy([source.ip, host.name], function=[count(as=hits), collect([url.path, user_agent.original], limit=20), min(@timestamp, as=first)])
```

## AIA-06 Medium: defence impairment within 30 min of a step on the same host (IMPAIR step signal)

**2026-12-13 (SPEC "High = sequence"): AIA-06 folds in as the IMPAIR step.** Its anchor is now **any step signal of
the same host** in the 30 min before the impairment (an AIA-01..04 IOA / NG-SIEM detection of any confidence, a
STEPCASE step under the web worker, the full AIA-04a page-write predicate, or a web step detection AIA-03w / AIA-05).
AIA-06 itself is **Medium** (notify / page, never contains); it raises the host to High only by completing an AIA-SEQ
sequence. The anchor's kind and detection are carried (`anchor_kind`, `anchor_detect`); an endpoint anchor gives
`evidence="endpoint"`, a web-only anchor `evidence="web"`. Earlier history: reviews 1-3 and 6 made the anchor real
evidence (never "any shell child"), joined every impairment to any anchor in the 30 min before it, required an
**unsigned** service binary (`<UNSIGNED>`), and gave the AIA-04a anchor its full exclusions (Temporary ASP.NET Files,
App_Data / aspnet_client, Tomcat `work\Catalina`). Covers what the custom IOAs can't: the timed correlation, driver
**loads**, and service creation by any route.

```
#event_simpleName=/^(ProcessRollup2|NewScriptWritten|WebScriptFileWritten|DriverLoad|ServiceStarted|ModifyServiceBinary)$/ event_platform=Win
  or DetectName=/^AIA-0[1-5]/
| case {
    // defence impairment FIRST: case{} is first-match, and a tamper command run by the web shell's own cmd/powershell
    // child would otherwise be taken as an anchor and never as "tamper" (test lab atk08, 2026-12-12)
    #event_simpleName=ProcessRollup2 CommandLine=/Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion|sc(\.exe)?\s+(stop|delete|config)\s+\S*(WinDefend|Sense|MsMpSvc|WdFilter|CSFalcon|SentinelAgent|ekrn|SAVService)|type=\s*kernel|fltmc(\.exe)?\s+unload|wevtutil(\.exe)?\s+cl/i | kind := "tamper" | tamperts := @timestamp ;
    #event_simpleName=ProcessRollup2 ImageFileName=/\\(EDRKillShifter|edrsandblast|RealBlindingEDR|AuKill|Terminator|spyboy|Backstab|KillAV|Blackout|gmer)[^\\]*\.exe$/i | kind := "tamper" | tamperts := @timestamp ;
    #event_simpleName=ProcessRollup2 ImageFileName=/\\(ProgramData|Users\\Public)\\[^\\]+\\[^\\]+\.exe$/i ParentBaseFileName=/^(services|cmd|powershell)\.exe$/i <UNSIGNED> | kind := "tamper" | tamperts := @timestamp ;
    #event_simpleName=DriverLoad ImageFileName=/\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public)\\/i | kind := "tamper" | tamperts := @timestamp ;
    #event_simpleName=/^(ServiceStarted|ModifyServiceBinary)$/ ImageFileName=/\\(ProgramData|Temp|Users\\Public)\\/i <UNSIGNED> | kind := "tamper" | tamperts := @timestamp ;
    // anchors (2026-12-13: any step signal of the host): web = AIA-03w / AIA-05 correlation detections; endpoint = an
    // AIA-01..04 IOA / correlation detection of any confidence, a STEPCASE step under the web worker, or AIA-04a in full
    DetectName=/^AIA-0(3w|5)/i | kind := "anchor_web" | webts := @timestamp | anchor_detect := DetectName ;
    DetectName=/^AIA-0[1-4][a-z0-9]* (High|Medium)/i | kind := "anchor" | edrts := @timestamp | anchor_detect := DetectName ;
    #event_simpleName=ProcessRollup2 lineage=1 step=* | kind := "anchor" | edrts := @timestamp | anchor_detect := step ;     // STEPCASE + AIA-01 lineage (lineage := 1) ran before this case{}
    // AIA-04a in full (review 3 / 6): web root, NOT Temporary ASP.NET Files, NOT the approved write folders, NOT work\Catalina
    #event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/ ContextImageFileName=/\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$/i TargetFileName=/\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$/i TargetFileName!=/Temporary ASP\.NET Files/i TargetFileName!=/\\(App_Data|aspnet_client)\\/i TargetFileName!=/[\\\/]work[\\\/]Catalina[\\\/]/i | kind := "anchor" | edrts := @timestamp | anchor_detect := "AIA-04a" ;
  }
| sort(field=@timestamp, order=asc, limit=200000)
| groupBy([aid], function=slidingTimeWindow([max(edrts, as=last_edr_anchor), max(webts, as=last_web_anchor), collect([anchor_detect], limit=5)], span=30m), limit=max)
| kind="tamper"
| d_edr := (tamperts - last_edr_anchor) / 1000 | d_web := (tamperts - last_web_anchor) / 1000
| case {
    d_edr >= 0 d_edr <= 1800 | aia_confidence := "Medium" | evidence := "endpoint" | anchor_kind := "endpoint" ;
    d_web >= 0 d_web <= 1800 | aia_confidence := "Medium" | evidence := "web" | anchor_kind := "web (AIA-03w/05)" ;
  }
| match(file="aia_asset_class.csv", field=ComputerName, column=host, include=[class], strict=false) | default(field=class, value="B")
```

Prepend STEPCASE (with the AIA-01 grandparent join) for the `ProcessRollup2` rows before this `case{}`; `step=*` is a
row STEPCASE gave a step. Alert: Standard. Interval 5 min, window 35 min, throttle 60 min per `aid`. Saved once as
**AIA-06 Medium** (label `AIA-Medium`; class A pages via the class-routing copy). Never contains (Fusion names only
AIA-SEQ and AIA-03). **[ASSUMPTION]** `DriverLoad`, `ServiceStarted` and `ModifyServiceBinary` are the right event names
in your tenant (drop any that error), `DetectName` carries the custom IOA / correlation rule name, and
`slidingTimeWindow()` keeps the per-event rows. Fallback without it: `groupBy([aid, ComputerName],
function=[max(edrts, as=last_anchor), max(tamperts, as=tamper_last)])` over the 35-min window, `tamper_last >=
last_anchor` and `tamper_last - last_anchor <= 1800000`. `<UNSIGNED>`: see "Data and field assumptions"; without a
signature field, delete those two branches.

## AIA-SEQ High: three distinct steps on one host in a sliding 60 min (2026-12-13)

**Window 60 min** (design decision 2026-12-13, was 30 min). The host-scoped IMPAIR anchor stays AIA-06's own 30 min
(`last_other` below), so an IMPAIR step exists exactly when AIA-06 fires.

SPEC "High = sequence": the **only** LogScale detection that may drive Fusion containment besides AIA-03 (KEY). One
event = one step (STEPCASE / WEBSTEP precedence); ten RECON commands are one step. Steps:

| Source | Rows | Step |
|---|---|---|
| Falcon `ProcessRollup2`, web-worker parent or grandparent (AIA-01 join) | STEPCASE | VERIFY, RECON, DECODE, WRITE, DOWNLOAD, PRIVESC, KEY, PERSIST, IMPAIR |
| Falcon `NewScriptWritten` / `WebScriptFileWritten` | the AIA-04a predicate in full (native worker writes a page in a web root, exclusions incl. `work\Catalina`) | WRITE |
| Falcon tamper kinds (AIA-06 `kind="tamper"`, no lineage) | only with another step of the host in the 30 min before (AIA-06's anchor, not the sequence window) | IMPAIR |
| IIS, logged **by that host** (`host.name` = the server that wrote the log; never the client `Host` header) | WEBSTEP over WEBSHELL rows / inline code answered 200 | shell commands: any step (STEPCASE on the command); inline code: KEY, DOWNLOAD, WRITE, RECON, VERIFY |
| 2026-12-13: the AIA-14 rows of the host (Falcon `NetworkConnectIP4` burst = `via="edr"`, FortiGate east-west burst with the host as the source = `via="fw"`, `UserLogonFailed2` spray with the host as the source = `via="auth"`) | the AIA-14 14n / 14s thresholds (sliding, per host) | NETRECON (one step; only the Falcon form is EDR evidence) |
| 2026-12-13: FPROWS - the host's fingerprint detections (any source), keyed by the server that logged them | AIA-07 / 07b, AIA-08w not answered as the VERIFY marker probe, AIA-09, AIA-10 requests WEBSTEP gave no step; the AIA-08 compile / detection without a child (Falcon); **targeted only** (design decision 2026-12-13): exploit-shaped (`fp_x`) or from a source that probed at most 2 servers of the site (`AIA-FP breadth`) | FINGERPRINT: **one** step, up to **24 h before the window's first post-exploit step**, never the EDR step, never a window end |

**Host kill chain (2026-12-13, SPEC "Host kill chain + per-host windows").** The chain is everything that happened to
and on the entry-point host. FINGERPRINT (probing of THIS host by any source, attributed by the logging server, never the
client `Host` header) counts once toward the three distinct steps when it lies in the 24 h before the window's first
post-exploit step (and not after the completing step); the post-exploit steps still lie inside the sliding 60 min, and
the window ends only at a post-exploit row (FINGERPRINT rows are joined, never in the step stream). The EDR requirement
(`edr_60m >= 1`) is met only by a Falcon post-exploit row: a fingerprint, a firewall NETRECON and an auth-log NETRECON
never satisfy it. NETRECON (the host scanning / spraying) is a post-exploit step between WRITE and RECON.

**FINGERPRINT = targeted probing only (design decision 2026-12-13, SPEC "FINGERPRINT = targeted probing").** Internet-facing servers are probed every day by background scanners, so a fingerprint row counts only when
it is (a) **exploit-shaped** (`fp_x = 1`: the NemesIIS directive quote, the inline-code / web-shell markers, the AIA-08w
code shape, or the Falcon AIA-08 row - the exploit reached the code) or (b) from a **narrow source** (`AIA-FP breadth`:
the source probed at most **N = 2** distinct servers of the site in the 26-h search, the `FP_MAX_SERVERS` tunable; set
`0` for exploit-shaped only, recommended when this repository holds the IIS logs of fewer than three servers - every
source then looks narrow). The breadth is counted over the whole 26-h join range, a superset of the SPEC's lookback
window `[first post-exploit step - 24 h, completing step]`: it can only make a source broader (miss), never promote.

**FPROWS** (the fingerprint rows; saved search `AIA-FP rows`, run over **26 h**):

```
// the requests of a fingerprint DETECTION of that source on that host (AIA-07 / 07b / 09 per source AND host, AIA-08w,
// AIA-10) that WEBSTEP gave no step, plus the AIA-08 rows (Falcon compile / detection without a child); one row each
(<IIS>) or (#event_simpleName=NewScriptWritten event_platform=Win) or (DetectName=/Script Written Under IIS Tree|Webshell|SuspVbBreakOut/i)
| case { #event_simpleName=* | fp_host := lower(format("%s.%s", field=[ComputerName, MachineDomain])) | fp_kind := "AIA-08" ;
         * | fp_host := lower(host.name) | fp_kind := "web" ; }
| case { fp_host=/\./ ; * | seq_short := fp_host | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=true) | fp_host := full ; }
| join(query={$"AIA-07 Medium"() or $"AIA-07b Medium"() or $"AIA-09 Medium"() or $"AIA-08w Medium"() or $"AIA-10 Low"() | fp_src := attacker_ip | fp_srv := lower(coalesce([srv, host.name]))},
       field=[source.ip, host.name], key=[fp_src, fp_srv], include=[fp_rule], mode=left)
// 2026-12-13 (design decision: FINGERPRINT only for TARGETED probing) (a) EXPLOIT-SHAPED (fp_x = 1): the payload-free shapes of the
// exploited flaw - the NemesIIS directive quote, the inline-code / web-shell markers (FPX on the decoded u, WEBNORM) or the
// AIA-08w code shape (CODESHAPE) - or the exploit reaching the host's code (AIA-08); such a row counts with or without a
// detection. Build enumeration, traversal, sweeps and LLM-endpoint probes are never exploit-shaped on their own.
| case { fp_kind="AIA-08" | fp_x := 1 ; u=/”|“|＂|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current/i | fp_x := 1 ; u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i | fp_x := 1 ; * | fp_x := 0 ; }
| fp_kind="AIA-08" or fp_rule=* or fp_x=1
| step!=*                                                          // WEBSTEP gave no step: a post-exploit request is never also FINGERPRINT
| not (u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i (http.response.status_code=200 or u=/WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell|MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i))   // code that RAN (200, or 500 with an exec / secret token) is a step or the read-back tail of one, never FINGERPRINT
| fp_ts := @timestamp
// (b) NARROW SOURCE: the source probed at most FP_MAX_SERVERS (N = 2, the SPEC tunable; 0 = exploit-shaped only) distinct
// servers of the site (AIA-FP breadth, over the same 26 h: a superset of the 24-h lookback window - can only miss)
| join(query={$"AIA-FP breadth"()}, field=[source.ip], key=[fp_bsrc], include=[fp_breadth], mode=left)
| fp_x=1 or test(fp_breadth <= 2)                                  // FP_MAX_SERVERS (N)
```

**AIA-FP breadth** (saved search, run over the same **26 h**; 2026-12-13, design decision: targeted probing only): per source,
the distinct servers of the site it probed - a request answered 4xx or a probe-shaped request (the AIA-07 shapes, the
AIA-10 paths, the AIA-08w code shape), keyed by the server that logged it (`host.name`, resolved or not: an unresolved
server still counts toward the breadth, so it can only make a source broader):

```
(<IIS>)
// WEBNORM (u = decoded path ? query)
| test(http.response.status_code >= 400 and http.response.status_code < 500) or url.path=/WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|%c0%af|::\$DATA|aspnet_client\/system_web\/\d+_\d+_\d+/i or url.query=/Shared.Sub|#If.P|X-Marker|WScript\.Shell|HttpContext\.Current|%E2%80%A8|\.\.(\/|\\|%2f|%5c)|%2e%2e/i or url.path=/^\/(v1\/(models|chat\/completions|completions|messages|embeddings)|api\/(chat|generate|tags)|ollama\/|\.well-known\/ai-plugin\.json|openai\/)/i or u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i
| fp_bsrv := lower(host.name)
| groupBy([source.ip], function=count(fp_bsrv, distinct=true, as=fp_breadth), limit=max)
| fp_bsrc := source.ip
```

```
(#event_simpleName=/^(ProcessRollup2|NewScriptWritten|WebScriptFileWritten|DriverLoad|ServiceStarted|ModifyServiceBinary)$/ event_platform=Win) or (<IIS>)
  or ($"AIA-14 rows"())          // 2026-12-13: the AIA-14 14n / 14s rows (step := "NETRECON", via "edr" / "fw" / "auth", seq_host := nr_host)
// Falcon rows: AIA-01 grandparent join + lineage, then STEPCASE; page writes: AIA-04a predicate -> step := "WRITE";
// tamper kinds (AIA-06 case{} tamper branches) -> step := "IMPAIR", imp_host := 1 (needs a prior step, below)
// IIS rows: WEBNORM + B64DEC + the WEBSHELL rows flags, then WEBSTEP; via := "web"
| case { via=* ; #event_simpleName=* | via := "edr" ; * | via := "web" ; }
// review 9 (host identity): the FULL host name, never a truncated short name. Falcon rows: ComputerName.MachineDomain
// (aid_master enrichment); IIS rows: the log's own server name (host.name) when it is a full name, else the identity map
// aia_host_identity.csv (short -> full, built from the aia_asset_class.csv full names + the aid_master full names, ONLY short
// names that map to exactly ONE full name); an unresolved / ambiguous IIS host never joins (its web steps do not count).
| match(file="aid_master_main.csv", field=aid, include=[MachineDomain], strict=false)
| case { via="edr" MachineDomain=* | seq_host := lower(format("%s.%s", field=[ComputerName, MachineDomain])) ;
         via="edr" | seq_host := lower(format("edr:%s", field=[ComputerName])) ;
         host.name=/\./ | seq_host := lower(host.name) ;
         * | seq_short := lower(host.name) | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=true) | seq_host := full ; }
| case { nr_host=* | seq_host := nr_host ; * ; }      // 2026-12-13: AIA-14 rows carry their own resolved full name
| seq_host=*
| step=*
| sort(field=@timestamp, order=asc, limit=200000)
// review 9: a host-scoped IMPAIR is validated BEFORE the window counts it - pass 1 keeps an imp_host row only with another
// step of the host in the 30 min before it (AIA-06's anchor); an unanchored impairment never enters the 60-min count
| groupBy([seq_host], function=slidingTimeWindow([{imp_host!=1 | max(@timestamp, as=last_other)}], span=30m), limit=max)
| imp_host!=1 or test(@timestamp - last_other <= 1800000)   // a host-scoped IMPAIR needs another step of the host in the 30 min before it (AIA-06's anchor)
// pass 2: the sliding 60-min window over the anchored step rows only
| groupBy([seq_host], function=slidingTimeWindow([count(step, distinct=true, as=steps_60m), {via="edr" | count(as=edr_60m)}, max(@ingesttimestamp, as=ing_60m), min(@timestamp, as=first_60m), collect([step, via, @timestamp], limit=20)], span=60m), limit=max)
// 2026-12-13 FINGERPRINT: ONE step when the host has a fingerprint row (FPROWS, any source) in the 24 h before the window's
// FIRST post-exploit step and not after this (completing) step; joined, never a row of the step stream
| join(query={$"AIA-FP rows"() | groupBy([fp_host], function=[collect([fp_ts], limit=500, as=fp_ts)])}, field=seq_host, key=fp_host, include=[fp_ts], mode=left, start=26h)
| array:filter(array="fp_ts[]", var="t", function={test(t >= first_60m - 86400000 and t <= @timestamp)}, asArray="fp_in[]")
| fp_ok := if(array:length("fp_in[]") > 0, then=1, else=0)
| steps_60m >= 3 or (steps_60m >= 2 and fp_ok = 1)
| edr_60m >= 1
// review 9: only window ends that became eligible since the last run (the window's newest row was ingested in the last
// 5-min interval), so the 95-min search window never re-reports an old window after the throttle expires
| test(ing_60m >= now() - 300000)
| aia_confidence := "High" | evidence := "endpoint"
| match(file="aia_asset_class.csv", field=seq_host, column=host, include=[class], strict=false) | default(field=class, value="B")
| table([@timestamp, seq_host, class, steps_60m, step, via, _collect], limit=200)
```

Saved alert **AIA-SEQ High** (label `AIA-High`): Standard, interval 5 min, **window 95 min** (review 9: the 60-min span
+ the 5-min interval + 30 min IIS ingestion lag, so every window ending at a step is complete when it is evaluated),
**throttle 60 min per `seq_host`** (a rolling suppression: once per host per 60 min) and the `ing_60m` filter (each run
reports only newly eligible window ends; an expired throttle never re-reports an old window). Deploy it as an NG-SIEM correlation rule named
`AIA-SEQ High: ...` so Fusion WF-CDE-H-C can contain on it. It carries no `attacker_ip` / `block_ok` (host actions
only; the edge block comes from the web alerts' ATTACKERIP path). **At least one step must be Falcon (EDR) evidence**:
an all-web window never makes AIA-SEQ (web corroboration stays the web rules' High = edge block + page).

**[ASSUMPTION]** `slidingTimeWindow()` over a mixed Falcon + IIS stream, `count(distinct=true)` inside it, and
`format()` / `match()` inside `case{}`, `@ingesttimestamp` and `now()`; (2026-12-13) a saved-search reference inside the
source filter and `join()` (`$"AIA-14 rows"()`, `$"AIA-FP rows"()`; paste the queries otherwise), `join(start=26h)` over a
longer range than the alert window, and `array:filter()` / `array:length()` on the collected fingerprint times (without
them: `fp_first := min(fp_ts)` and `fp_last := max(fp_ts)` and count FINGERPRINT only when one of the two lies in the
range - stricter, never counts a fingerprint outside the 24 h). **Host identity (review 9):** build
`aia_host_identity.csv` (`short,full`) from your asset list and aid_master, keep only short names with exactly one full name;
two servers sharing a short name (`web01.a.example`, `web01.b.example`) then never combine, and a short IIS source name
that is ambiguous drops its web steps (fail closed). **Fallback without `slidingTimeWindow()`:** run the same `groupBy([seq_host])` with
`count(step, distinct=true)` on fixed 60-min time slices shifted by 0 / 20 / 40 min: exact for step sets spanning ≤ 40 min,
may miss 40-60 min spans, never fires on a span over 60 min - **ALERT-ONLY** (2026-12-13, design decision A: a fixed
slice can split a host's chain, test lab atk50; save it as a notify-only alert, never the NG-SIEM correlation rule
that Fusion contains on). Host tie: Falcon `ComputerName` and the IIS log's own
server name must reduce to the same short name; a site whose IIS parser has no server name cannot join web steps (EDR
steps still count; review 9: the tie is the full name above, never a short-name truncation). The `MapPath` / `WriteAllBytes` of an in-process chain (case ordering) are web steps only: the custom IOAs
see none of them, so this query is where such a chain reaches High.

## AIA-07 Medium: exploit-shaped requests at agent tempo

Derived from: NemesIIS FortiSIEM hunt 1 / Sentinel hunt 15 (shapes). The tempo comes from observed intrusions.
Revised 2026-12-12: **≥ 5** shaped requests (was 10) with at least half of the gaps ≤ 3 s
in 30 min, **or** ≥ 3 distinct .NET build paths (`_4.0.<build>_` in WinSxS / aspnet_webadmin paths) from one source in
5 min (07b): build iteration is kit/agent behaviour regardless of pace. Single-target agents sent 5-12 shaped requests.

```
<IIS>
| url.path=/WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|%c0%af|::\$DATA|aspnet_client\/system_web\/\d+_\d+_\d+/i
    or url.query=/Shared.Sub|#If.P|X-Marker|WScript\.Shell|HttpContext\.Current|%E2%80%A8|\.\.(\/|\\|%2f|%5c)|%2e%2e/i
| ts := @timestamp | src := source.ip | srv := lower(host.name)
| sort(field=[src, srv, ts], order=[asc, asc, asc], limit=200000)
| neighbor(include=[src, srv, ts], prefix=prev)
| test(src == prev.src and srv == prev.srv)          // 2026-12-13: per source AND host (one timeline per server)
| gap_s := (ts - prev.ts) / 1000
| fast := if(gap_s <= 3, then=1, else=0)
| groupBy([src, srv], function=[count(as=gaps), sum(fast, as=fast_gaps), percentile(field=gap_s, percentiles=[50]), collect([http.response.status_code], limit=10), min(ts, as=first), max(ts, as=last)])
| median_gap := _50
| requests := gaps + 1
| requests >= 5 and fast_gaps * 2 >= gaps
// + ATTACKERIP with attacker_ip := src (review 3: source.ip is gone after groupBy([src])), TARGETS, block_from := last
```

AIA-07b: .NET build-number enumeration (any pace)

```
<IIS>
| url.path=/(WinSxS|aspnet_webadmin).*_4\.0\.(?<build>\d{4,5}\.\d{1,4})_/i
| sort(field=@timestamp, order=asc, limit=200000)
| groupBy([source.ip, host.name], function=slidingTimeWindow([count(build, distinct=true, as=builds_5m)], span=5m), limit=max)
| builds_5m >= 3
| groupBy([source.ip, host.name], function=[max(builds_5m, as=builds), collect([build, http.response.status_code], limit=20), min(@timestamp, as=first), max(@timestamp, as=last)])
// + ATTACKERIP with attacker_ip := source.ip, TARGETS, block_from := last
```

**[ASSUMPTION]** a named group in a `/.../` filter extracts the field `build` (documented LogScale behaviour; check it in
your version), and `slidingTimeWindow()` as in AIA-02. **Sliding 5 min (review 2):** each build probe is counted
with the distinct builds of the 5 min before it, so three builds in one minute fire even when an earlier probe from the
same source sits more than 5 min before them (the earlier first-to-last check over the whole 15-min window missed
that). **2026-12-13 (design decision A): per source AND host** - three builds probed on three different servers are
three single-build timelines, not an enumeration of one host. Fallback without `slidingTimeWindow()`: fixed 5-min time
slices at offsets 0 / 150 s, never first-to-last over the alert window - an **ALERT-ONLY** approximation (notify; never
`block_ok="true"`).

Alert: Standard. Interval 5 min, window 30 min (07) / 15 min (07b), throttle 60 min per `src`. Label `AIA-Medium`.
Both end with ATTACKERIP (`evidence="web"`; never contains). Status 200 in the output
means the payload may have run (NemesIIS README). **A 404 doesn't mean safe.**

## AIA-08 Medium: reached the code without execution

Derived from: NemesIIS LogScale hunts 3 and 4 (compile bursts, Falcon IIS detections).

```
(#event_simpleName=NewScriptWritten event_platform=Win TargetFileName=/Temporary ASP\.NET Files\\.*\\App_Web_[^\\]+\.(vb|cs)$/i)
  or (#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^w3wp\.exe$/i FileName!=/^(conhost|WerFault)\.exe$/i)
  or (DetectName=/Script Written Under IIS Tree|Webshell|SuspVbBreakOut/i)
| case { #event_simpleName=ProcessRollup2 | kind := "child" ; DetectName=* | kind := "detect" ; * | kind := "compile" ; }
// 2026-12-13 (design decision A): per host, SLIDING - the w3wp children in the 2 min before AND after each compile /
// detection of the same aid (two passes: ascending, then descending time order); was a fixed 2-min bucket that split a
// compile from its compiler child across a boundary
| sort(field=@timestamp, order=asc, limit=200000)
| groupBy([aid], function=slidingTimeWindow([{kind="child" | count(as=children_before)}], span=2m), limit=max)
| sort(field=@timestamp, order=desc, limit=200000)
| groupBy([aid], function=slidingTimeWindow([{kind="child" | count(as=children_after)}], span=2m), limit=max)
| default(field=[children_before, children_after], value=0)
| kind!="child" children_before = 0 children_after = 0
```

**[ASSUMPTION]** `slidingTimeWindow()` over rows sorted in descending time order looks forward in time (the window
holds the 2 min after each row). If it does not, keep only the ascending pass and evaluate each compile 2 min after it
(interval 5 min, window 10 min); never a fixed time bucket. AIA-08 is notify-only (never in the block set) and since
2026-12-13 a FINGERPRINT source of the host's sequence (AIA-SEQ).

Alert: Standard. Interval 5 min, window 10 min, throttle 60 min per `aid`. Label `AIA-Medium`.
Revised 2026-12-12 (test lab bn02/bn03): "compile" is now the generated page **source** (`App_Web_*.vb/.cs`, a
NewScriptWritten) and "child" is **any** w3wp child, the compiler included. The earlier form (any App_Web_* write, no
non-compiler child) matched every ordinary compile after a deploy or app-pool recycle, because a normal compile never
has a non-compiler child. An ordinary compile always runs vbc/csc; a source that AV removed (or the compiler never got)
does not. A successful exploit compile is not visible here: AIA-01..04 and AIA-08w cover it.

### AIA-08w Medium: injected page code reached, no execution (web view, added 2026-12-12)

A code-shaped request (`End+Sub`, `Sub+New`, `__ctrl`, `#If+P=`, `#Const`, `HttpContext`, an ASP tag) answered **200
or 500** means the page compiled: the host is still vulnerable even if nothing ran. Requests that also carry exec or
secret tokens are AIA-05d / AIA-03w instead.

```
<IIS>
| http.response.status_code=200 or http.response.status_code=500
| replace("\\+", with=" ", field=url.path, as=upath) | replace("\\+", with=" ", field=url.query, as=uquery)
| urlDecode(field=upath, as=upath) | urlDecode(field=uquery, as=uquery)
| u := format("%s?%s", field=[upath, uquery])
| u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i
| u!=/WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell|MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i
| groupBy([source.ip, host.name], function=[count(as=n), collect([url.path, http.response.status_code, user_agent.original], limit=5), min(@timestamp, as=first), max(@timestamp, as=last)])
// + CLASSRES(host.name) (alert conventions; class "X" = conflict = notify only)
| evidence := "web"
// + ATTACKERIP with attacker_ip := source.ip, TARGETS, block_from := last (alert conventions)
```

Matching is on the decoded request (WEBNORM, review 1). Medium is the ceiling: a web view never contains.
**Review 4 (class check):** AIA-08w is in the automated block set, but its query ended with a single-row
`match()` on the asset list (one class per host, conflicts invisible) and no ATTACKERIP block, so `block_ok` was never
computed for it. It now uses CLASSRES and ends with ATTACKERIP like the other block-set alerts.
Alert: Standard, interval 5 min, window 15 min, throttle 60 min per `source.ip`. Label `AIA-Medium`. Send it to
`AIA-Email-SOC` **and the host's patch owner**: a 200/500 to this shape means the server is unpatched. Allowlist your
own patch-verification scanners (payload-free checks don't match, marker-payload checks do).

## AIA-09 Medium: systematic probing, then a 200 on an exploit-like path

Derived from: ARTEX H3 (pacing and variance) and the `artex_iis_hunt.py` "cadence" signal, with SPEC thresholds.

**Review 4: everything is evaluated AT sweep completion, before any later 200 is accepted.** The round-3 query
computed the 4xx ratio, the path count and the cadence over the whole window, including requests made **after** the
follow-up 200: 50 distinct 404s mixed with enough 200s to keep the ratio under 80 %, then an exploit-like 200, then
many more 404s qualified retroactively. Now each request carries the statistics of the trailing 5-min window that
**ends at that request** (`slidingTimeWindow`, as the analyzer does); the sweep is complete at the **first** request
whose own window holds ≥ 50 distinct paths, ≥ 80 % 4xx and in-burst cadence `sd <= median` (`sweep_done`); only a
qualifying 200 **strictly after** that request counts. Requests after the 200 cannot change the decision.

```
<IIS>
| url.path!=/\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$/i
| ts := @timestamp | src := source.ip | srv := lower(host.name)
| is4xx := if(http.response.status_code >= 400 and http.response.status_code < 500, then=1, else=0)
| sort(field=[src, srv, ts], order=[asc, asc, asc], limit=200000)
| neighbor(include=[src, srv, ts], prefix=prev)
| gap_s := if(prev.src == src and prev.srv == srv, then=(ts - prev.ts) / 1000, else=-1)
| bgap := if(gap_s >= 0 and gap_s <= 20, then=gap_s, else=null)          // in-burst gaps only (gaps > 20 s split bursts)
// per request: the trailing 5-min window that ENDS at this request (nothing after it), per source AND host (2026-12-13)
| groupBy([src, srv], function=slidingTimeWindow([count(as=w_n), sum(is4xx, as=w_4xx), count(url.path, distinct=true, as=w_paths), percentile(field=bgap, percentiles=[50], as=w_b), stdDev(bgap, as=w_sd)], span=5m), limit=max)
| qual := if(w_paths >= 50 and w_4xx / w_n >= 0.8 and w_sd <= w_b_50, then=1, else=0)
// SWEEPDONE: the first request at which the sweep of THIS host qualified (evaluated at completion)
| join(query={<same rows as above> | qual = 1 | groupBy([src, srv], function=min(ts, as=sweep_done))}, field=[src, srv], key=[src, srv], include=[sweep_done], mode=inner)
// the follow-up: a qualifying 200 strictly AFTER sweep completion
| ts > sweep_done
| http.response.status_code=200 url.path!="/" url.path!=/^\/(default|index)\.(aspx?|html?|php)$/i url.path=/WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|\.(bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|pfx|key|env)$/i
| groupBy([src, srv], function=[min(ts, as=first_hit200), max(ts, as=last_hit200), count(as=hit200), collect([url.path], limit=5), min(sweep_done, as=sweep_done)])
| evidence := "web"
// + ATTACKERIP with attacker_ip := src (review 3), TARGETS, block_from := last_hit200
```

Alert: Standard. Interval 5 min, **window 10 min of data** (the 5-min sweep window plus the follow-up; run with a
10-minute delay offset if your alert UI has one, to absorb IIS lag). Throttle 60 min per `src`. Label `AIA-Medium`.
**Ordering (reviews 2, 3 and 4):** the qualifying 200 must follow the **completed** sweep, and "completed" is
decided from the requests **up to that point only**: one 404, a 200, then 49 more 404s does not fire (test lab
bn19), and neither does a sweep whose ratio only reaches 80 % with requests made after the 200 (test lab bn21).
**[ASSUMPTION]** `slidingTimeWindow()` with `count(distinct=true)`, `percentile()` and `stdDev()` inside it, its
per-event output, and `<same rows as above>` as a saved-search reference (paste the first nine lines otherwise).
Without `slidingTimeWindow()`, fixed 5-min time slices evaluated only over requests before the slice's first
qualifying 200 are an **ALERT-ONLY** approximation (2026-12-13: a sweep straddling a slice boundary is split - test lab
atk51; notify only, never `block_ok="true"`).
The follow-up 200 stays required (tuning: the burst alone matched many non-attacker sources
per dataset), and a 200 on the site root / default page **does not count**: it answers 200 to any query string.
Backup/config/archive files count as follow-ups (added 2026-12-12). Gap variation is measured **within bursts**
(gaps > 20 s left out of the median / stdDev), as the SPEC, the analyzer and Sentinel do (atk10: a sweep with one
26 s pause).

## AIA-10 Low: LLM / agent-endpoint probing (ARTEX H1)

```
<IIS>
| url.path=/^\/(v1\/(models|chat\/completions|completions|messages|embeddings)|api\/(chat|generate|tags)|ollama\/|\.well-known\/ai-plugin\.json|openai\/)/i
| groupBy([source.ip, host.name], function=[count(as=probes), collect(url.path, limit=20), min(@timestamp, as=first)])
```

No alert: it goes into the **Low digest** and the score. Exclude servers that really host an LLM API.

## AIA-11 Low / AIA-11o Medium: known agentic infrastructure (ARTEX H6, NemesIIS IOC lists)

Split by direction. **Inbound** (a listed IP reaches you) = Low, digest. **Server-initiated outbound** (one of your
servers connects TO a listed IP, e.g. a download cradle) = **AIA-11o Medium**: block + notify.

```
// 11 (inbound, Low): listed IP as the source. NEVER in the automated block set (review 3): digest only.
(<FW>) or (<IIS>)
| match(file="aia_agentic_infra.csv", field=source.ip, column=ip, mode=cidr, strict=true, include=[source, added])
| groupBy([source.ip, source, added], function=[count(as=n), collect([destination.ip, event.action, url.path], limit=10), min(@timestamp, as=first)])
| block_ok := "false" | block_why := "inbound list hit (Low): never blocked automatically"

// 11o (outbound from a SERVER, Medium): listed IP as the destination, internal source POSITIVELY classified A-D
<FW>
| match(file="aia_agentic_infra.csv", field=destination.ip, column=ip, mode=cidr, strict=true, include=[source, added])
| cidr(source.ip, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
| match(file="aia_asset_class.csv", field=source.ip, column=host, include=[class], strict=true)
| class=/^[A-D]$/
| groupBy([source.ip, destination.ip, source, added], function=[count(as=n), collect([event.action, url.domain], limit=10), min(@timestamp, as=first), max(@timestamp, as=last)])
// review 3: ALL memberships of the internal server (CLASSRES on source.ip): a server in two classes (or in A-D
// and E) is "X" = notification only; class A -> human-release block (block_mode="hold"), never a 7-day expiry
// + CLASSRES over source.ip AND the server's name where the firewall parser supplies it (host.name / FortiGate
//   srcname), memberships COMBINED as in TARGETS (review 5: a C name on a D address = "X"); targets := the aliases
| case { class="X" | t_conflict := 1 | t_classA := 0 ; class="A" | t_conflict := 0 | t_classA := 1 ; * | t_conflict := 0 | t_classA := 0 ; }
| t_classBCD := 1                                   // the 11o server is A-D by construction (class E never reaches 11o)
// + ATTACKERIP with attacker_ip := destination.ip (the LISTED REMOTE address: one public unicast address, not a
//   proxy / own server / allowlisted - a listed address that is also your CDN or partner is never blocked),
//   block_from := last (the newest outbound connection), block_mode from t_classA; no TARGETS join (the target
//   here is this server)

// 11n (outbound from anything else, Low): listed destination, internal source NOT positively classified A-D
//      (unlisted / untagged hosts and class E) -> Low digest, like inbound
<FW>
| match(file="aia_agentic_infra.csv", field=destination.ip, column=ip, mode=cidr, strict=true, include=[source, added])
| cidr(source.ip, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
| match(file="aia_asset_class.csv", field=source.ip, column=host, include=[class], strict=false)
| class!=/^[A-D]$/
| groupBy([source.ip, destination.ip, source, added], function=[count(as=n), collect([event.action, url.domain], limit=10), min(@timestamp, as=first)])
```

11o needs the server IPs in `aia_asset_class.csv` (`host` column holding the IP, or a second row per server) so the
class lookup works on `source.ip`. **Review 1:** an internal source with **no** row is not a server: "untagged = B"
is a response-routing default, not a classification, so an unlisted workstation browsing to a listed host is AIA-11
(Low, 11n), never 11o (the earlier `default(value="B")` made it a Medium block). Add your own internal ranges to
`cidr()`. **[ASSUMPTION]** `cidr()` function name and `subnet=` array syntax. Every list hit must carry its list
`source` and `added` date (feed age/attribution) in the alert.

Fill `aia_agentic_infra.csv` from the ARTEX threat feed (`threatfeed` output), the NemesIIS `iocs/blocklist_ip.txt`,
and your own TI, citing the published source in the `source` column. AIA-11 (inbound) has no alert of its own: it goes
into the Low digest and the score, and becomes High through the score when paired with AIA-01..06. AIA-11o: Standard
alert, interval 5 min, window 15 min, throttle 60 min per `destination.ip`, label `AIA-Medium`. **Review 3:** the
consumer blocks `attacker_ip` (= `destination.ip`) **only** when `block_ok="true"` (one validated public unicast
remote address, not in `aia_block_exclusions.csv`, not one of your own servers, the server not in a class conflict):
`block_mode="expire"` = 7 days from `block_from` (the newest supporting connection; refused when already past),
`block_mode="hold"` (class A server) = the separate human-release address group, never the IPS quarantine /
banned-user API. FortiSIEM address-group auto-block ships disabled until the district verifies an expiring mechanism
(SPEC rule 2). The 11n branch (non-server) is Low and never blocks.

## AIA-12 Medium: internal server talks to LLM APIs / resellers (ARTEX H5)

```
#event_simpleName=DnsRequest event_platform=Win
| DomainName=/(^|\.)(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro)$/i
| match(file="aid_master_main.csv", field=aid, include=[ProductType], strict=false)
| ProductType=/^[23]$/
| groupBy([aid, ComputerName], function=[count(as=lookups), collect([DomainName, ContextBaseFileName], limit=10)])
// firewall variant: <FW> | url.domain=<LLMDOMAIN> | match(file="aia_asset_class.csv", field=source.ip, column=host, ...) -- needs host IPs in the lookup
```

Alert: Standard, interval 60 min, window 60 min, throttle 24 h per host. Label `AIA-Medium`. Maintain an allowlist of
sanctioned AI-using servers (`ComputerName!=/.../`).

## AIA-13 Booster: agent user agents on exploit-like paths (never alone)

```
<IIS>
| user_agent.original=/^(Mozilla\/5\.0|curl\/7\.88\.\d+|python-requests\/[\d.]+|python-httpx\/[\d.]+|aiohttp\/[\d.]+|Go-http-client\/[\d.]+|norma\/0\.4)$|\(NemesIIS\)|nemesiis/i
| url.path=/WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|^\/(v1|api|ollama)\//i
| groupBy([source.ip], function=[count(as=n), collect(user_agent.original, limit=5)])
```

**No alert.** It only feeds the score (+5). Most agents send browser UAs (observed intrusions), so no hit proves nothing.

## AIA-14 Medium: the server conducts internal network / identity reconnaissance (NETRECON step signal, 2026-12-13)

**Design addition 2026-12-13 (SPEC "Host kill chain + per-host windows", NETRECON).** The host itself as the **source**
of reconnaissance is part of its kill chain. Three observed forms, each evaluated on the host's own sliding timeline
(`nr_host` = the full host name; never merged across hosts), plus the command form that STEPCASE already classifies:

| Form | Rows | Threshold (sliding, per host) | Evidence |
|---|---|---|---|
| 14n network burst | Falcon `NetworkConnectIP4` from the host to an internal address (EDR); FortiGate east-west sessions whose **source** is the server (inventory IP -> host) | ≥ 20 distinct internal destination IPs, or ≥ 15 distinct ports on one internal destination, in 5 min; or ≥ 30 LDAP (389 / 636 / 3268 / 3269) connections in 5 min from a **child** of the web worker (the worker's own LDAP binds are application behaviour) | `via="edr"` (Falcon) / `via="fw"` (FortiGate) |
| 14s authentication spray | Falcon `UserLogonFailed2` on the DC whose `RemoteAddressIP4` is the server (inventory IP -> host) | ≥ 10 distinct accounts failing in 10 min | `via="auth"` (not EDR) |
| 14c command form | STEPCASE `step="NETRECON"` under the web-worker lineage (AD enumeration, PowerView-style, scanners, ping / Test-NetConnection loops) | one event | `via="edr"` |

**Exclusions:** the host's inventory `role` (`aia_asset_class.csv` column, 2026-12-13) `scanner` / `management` / `dc`
(district scanners, monitoring / backup / management servers, SCCM / Intune, DC replication) and
`aia_netrecon_exclusions.csv` (`host,reason`: allowlisted sources by name or address). A connection to the host's own
address is not counted. **AIA-14 is Medium, notify / page only:** no `attacker_ip` (the source is our own server), no
`block_ok`, never a Fusion containment trigger; the host reaches High only through AIA-SEQ (NETRECON is one of its
steps). Web servers should rarely trip it: tune the thresholds up, never down, and allowlist before Contain-light.

```
// 14n: network burst (EDR + firewall east-west), per host, sliding 5 min
(#event_simpleName=NetworkConnectIP4 event_platform=Win) or (<FW>)
| case { #event_simpleName=* | via := "edr" | nr_ip := LocalAddressIP4 | nr_dst := RemoteAddressIP4 | nr_port := RemotePort
           | match(file="aid_master_main.csv", field=aid, include=[MachineDomain], strict=false)
           | nr_host := lower(format("%s.%s", field=[ComputerName, MachineDomain])) ;
         * | via := "fw" | nr_ip := source.ip | nr_dst := destination.ip | nr_port := destination.port
           | match(file="aia_asset_class.csv", field=source.ip, column=ip, include=[host], strict=true) | nr_host := lower(host) ; }
| cidr(nr_dst, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "<INTERNAL_NETS>"])      // internal destinations only
| nr_dst != nr_ip                                                                                  // never the host's own address
| case { nr_host=/\./ ; * | seq_short := nr_host | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=true) | nr_host := full ; }
| match(file="aia_asset_class.csv", field=nr_host, column=host, include=[role], strict=false)
| role!=/^(scanner|management|dc)$/i
| match(file="aia_netrecon_exclusions.csv", field=nr_host, column=host, include=[reason], strict=false) | reason!=*
| match(file="aia_netrecon_exclusions.csv", field=nr_ip, column=host, include=[reason_ip], strict=false) | reason_ip!=*
// LDAP from a CHILD of the web worker (the worker's own binds never count): the connecting process's parent is the worker
| join(query={#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | worker_child := 1},
       field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[worker_child], mode=left)
| case { nr_port=/^(389|636|3268|3269)$/ worker_child=1 | ldap := 1 ; * | ldap := 0 ; }
| nr_pair := format("%s|%s", field=[nr_dst, nr_port])
| sort(field=@timestamp, order=asc, limit=200000)
| groupBy([nr_host, via], function=slidingTimeWindow([count(nr_dst, distinct=true, as=ips_5m), sum(ldap, as=ldap_5m)], span=5m), limit=max)
| groupBy([nr_host, via, nr_dst], function=slidingTimeWindow([count(nr_port, distinct=true, as=ports_5m)], span=5m), limit=max)
| ips_5m >= 20 or ports_5m >= 15 or ldap_5m >= 30
| step := "NETRECON" | aia_confidence := "Medium" | evidence := via

// 14s: authentication spray with the host as the SOURCE (UserLogonFailed2 on the DC), per host, sliding 10 min
#event_simpleName=UserLogonFailed2
| match(file="aia_asset_class.csv", field=RemoteAddressIP4, column=ip, include=[host, role], strict=true) | nr_host := lower(host) | nr_ip := RemoteAddressIP4
| case { nr_host=/\./ ; * | seq_short := nr_host | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=true) | nr_host := full ; }
| role!=/^(scanner|management|dc)$/i
| match(file="aia_netrecon_exclusions.csv", field=nr_ip, column=host, include=[reason_ip], strict=false) | reason_ip!=*
| sort(field=@timestamp, order=asc, limit=200000)
| groupBy([nr_host], function=slidingTimeWindow([count(UserName, distinct=true, as=accts_10m)], span=10m), limit=max)
| accts_10m >= 10
| step := "NETRECON" | via := "auth" | aia_confidence := "Medium" | evidence := "auth"

// 14c: the command form = STEPCASE step="NETRECON" under the web-worker lineage (AIA-02's join), via := "edr"
```

Saved alerts **AIA-14 Medium** (label `AIA-Medium`; class A pages via the class-routing copy): Standard, interval 5 min,
window 20 min, throttle 30 min per `nr_host` and form. **[ASSUMPTION]** `UserLogonFailed2` / `RemoteAddressIP4` on the DC
(Falcon Identity / the sensor's logon telemetry; if your tenant has none, ingest Windows 4625 / 4771 and key on the
source address the same way), `destination.port` in the FortiGate parser, `ContextProcessId` on `NetworkConnectIP4`, two
`slidingTimeWindow()` passes, and the `ip` / `role` columns in `aia_asset_class.csv`. **Fallback without
`slidingTimeWindow()`:** fixed 5-min / 10-min time slices are an **ALERT-ONLY** approximation and never feed AIA-SEQ.

---

## Agent score

Weights from the SPEC: High 40, Medium 20, Low 5, tempo booster 15 (median gap ≤ 3 s across **≥ 5** events, and
**not added when AIA-07 is the only core behaviour**: AIA-07 already requires tempo, and double-counting put every
commodity exploit scanner at 35), AIA-13 booster 5. AIA-11 inbound = 5, AIA-11o outbound-from-server = 20. Revised
2026-12-12. **Each ID counts once** (its weight, not per event). Bands: **≥ 60 agent intrusion likely**, **30–59 agent
activity**, < 30 noise. The score drives T2/T3 triage and **never contains** (SPEC).

### Score by source IP and host (web + firewall), 30 min

```
(<IIS>) or (<FW>)
| url.path!=/\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$/i     // browsers fetch 30+ assets a second: keep them out of the tempo
| replace("\\+", with=" ", field=url.path, as=upath) | replace("\\+", with=" ", field=url.query, as=uquery)
| urlDecode(field=upath, as=upath) | urlDecode(field=uquery, as=uquery)
| u := format("%s?%s", field=[upath, uquery])
| case {
    http.response.status_code=/^(200|500)$/ u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i u=/WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell/i | ws_cmd := 1 ;
    url.path=/\.(aspx|ashx|asmx|asp|php|jsp|jspx)$/i uquery=/(^|&)(p|cmd|c|x|code|exec|command|run)=([^&]*[\s+&|;"'`(\\])?(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr)(\.exe)?([\s+&|;"'`)>]|$))/i | ws_cmd := 1 ;
    url.path=/\.(aspx|ashx|asmx|asp|php|jsp|jspx)$/i b64p_dec=/(^|[\s+&|;"'`(\\])(cmd(\.exe)?\s*\/c\b|net1?\s+(user|group|localgroup)\b|reg\s+(save|query|add)\b|type\s+\S*\\|dir\s|(powershell|pwsh|whoami|certutil|bitsadmin|ipconfig|systeminfo|tasklist|netstat|cmdkey|nltest|findstr|wmic|rundll32|regsvr32|mshta|schtasks|iex)(\.exe)?([\s+&|;"'`)>]|$))|Invoke-(Expression|WebRequest)|Start-Process|Net\.WebClient/i | ws_cmd := 1 ;   // B64DEC lines first
    * | ws_cmd := 0 ;
  }
| case { http.response.status_code=200 u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i u=/MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i | ws_secret := 1 ; * | ws_secret := 0 ; }
| ws := if(ws_cmd + ws_secret > 0, then=1, else=0)
// 2026-12-13 (design decision A): the score window is per source AND host (the logging server; a firewall row's
// destination): a source's activity against two servers is two scores, never one merged timeline
| ts := @timestamp | src := source.ip | srv := lower(coalesce([host.name, destination.ip]))
| sort(field=[src, srv, ts], order=[asc, asc, asc], limit=200000)
| neighbor(include=[src, srv, ts], prefix=prev)
| gap_s := if(src == prev.src and srv == prev.srv, then=(ts - prev.ts) / 1000, else=-1)
| groupBy([src, srv], function=[
    count(as=n),
    {gap_s >= 0 | percentile(field=gap_s, percentiles=[50])},
    {rule.name="AIA.WebShell.HeaderCmd" | count(network.session.id, distinct=true, as=x05ips)},
    {ws_cmd=1 | count(as=x05cmd)},
    {ws_secret=1 | count(as=x03s)},
    {ws=1 | count(as=xws)},
    {url.path=/WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|Shared.Sub|#If.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|aspnet_client\/system_web\/\d+_\d+_\d+/i | count(as=x07)},
    {gap_s >= 0 url.path=/WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|Shared.Sub|#If.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|%252e|aspnet_client\/system_web\/\d+_\d+_\d+/i | fast := if(gap_s <= 3, then=1, else=0) | sum(fast, as=x07fast)},
    {http.response.status_code=/^(200|500)$/ u=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$:\s]|%3C%25(%40|%3D|%23|%24|%3A|%20|\+)/i u!=/WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20|\s)*\/c|powershell|MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i | count(as=x08w)},
    {test(http.response.status_code >= 400 and http.response.status_code < 500) | count(as=c4xx)},
    {test(http.response.status_code >= 400 and http.response.status_code < 500) | min(ts, as=sweep_start)},
    count(url.path, distinct=true, as=paths),
    {http.response.status_code=200 url.path!="/" url.path!=/^\/(default|index)\.(aspx?|html?|php)$/i url.path=/WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|\.(bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|pfx|key|env)$/i | count(as=hit200)},
    {http.response.status_code=200 url.path!="/" url.path!=/^\/(default|index)\.(aspx?|html?|php)$/i url.path=/WinSxS|aspnet_webadmin|Shared.Sub|HttpContext\.Current|\.\.(\/|\\|%2f|%5c)|%2e%2e|\.(aspx|ashx|asmx|php|jsp)$|\.(bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|pfx|key|env)$/i | max(ts, as=last_hit200)},
    {gap_s >= 0 gap_s <= 20 | percentile(field=gap_s, percentiles=[50], as=b)},
    {gap_s >= 0 gap_s <= 20 | stdDev(gap_s, as=bsd)},
    {url.path=/^\/(v1\/(models|chat\/completions|completions|messages)|api\/(chat|generate|tags)|ollama\/|\.well-known\/ai-plugin\.json)/i | count(as=x10)},
    {match(file="aia_agentic_infra.csv", field=src, column=ip, mode=cidr, strict=true) | count(as=x11)},
    {match(file="aia_agentic_infra.csv", field=destination.ip, column=ip, mode=cidr, strict=true) | match(file="aia_asset_class.csv", field=src, column=host, include=[class], strict=true) | class=/^[A-D]$/ | count(as=x11o)},
    {user_agent.original=/^(Mozilla\/5\.0|curl\/7\.88\.\d+|python-requests\/[\d.]+|python-httpx\/[\d.]+|aiohttp\/[\d.]+|Go-http-client\/[\d.]+)$|nemesiis/i | count(as=x13)},
    collect(host.name, limit=10)])
| default(field=[x05ips, x05cmd, x03s, xws, x08w, x07, x07fast, c4xx, hit200, x10, x11, x11o, x13], value=0)
| median_gap := _50
| ws_w := if(xws >= 2, then=40, else=20)                                   // corroborated web shell = High, single = Medium
| s05 := if(x05cmd > 0, then=ws_w, else=if(x05ips >= 2, then=20, else=0))
| s03w := if(x03s > 0, then=ws_w, else=0)
| s07 := if(x07 >= 5 and x07fast * 2 >= x07 - 1, then=20, else=0)
| s08w := if(x08w > 0 and s05 + s03w = 0, then=20, else=0)
| join(query={$"AIA-09 Medium"()}, field=[src, srv], key=[src, srv], include=[first_hit200], mode=left)   // the AIA-09 alert query itself (evaluated at sweep completion, review 4) [ASSUMPTION: saved-search call]
| s09 := if(first_hit200 = *, then=20, else=0)   // authoritative AIA-09: only a source the AIA-09 query returned
| s10 := if(x10 > 0, then=5, else=0)
| s11 := if(x11o > 0, then=20, else=if(x11 > 0, then=5, else=0))
| core := s05 + s03w + s07 + s08w + s09 + s10 + s11
| tempo := if(n >= 5 and median_gap <= 3 and core > s07, then=15, else=0)    // not when AIA-07 is the only core behaviour
| s13 := if(x13 > 0 and core > 0, then=5, else=0)
| score := core + tempo + s13
| score >= 30
| band := if(score >= 60, then="agent intrusion likely", else="agent activity")
| sort(score, order=desc, limit=200)
```

### Score by host (EDR + Falcon detections + web hits on that host), 30 min

```
(#event_simpleName=/^(ProcessRollup2|NewScriptWritten|WebScriptFileWritten|DnsRequest)$/ event_platform=Win) or (DetectName=/AIA-|Script Written Under IIS Tree|Webshell/i) or (<IIS>)
| host := coalesce([ComputerName, host.name])
// review 9: x03 (a KEY command line) counts only under a NATIVE web worker parent; a Java parent counts through its
// verified AIA-03 detection (xkey: 03a2 / 03b2 or the LogScale AIA-03 with JAVALINEAGE), never an unverified JVM
// review 6: web corroboration is per SOURCE (one web client's own requests), never summed across clients: the first
// groupBy keeps each source's web counts apart (EDR rows: src "-"), the second takes the host's maximum per source
| src := coalesce([source.ip, "-"])
| groupBy([host, src], function=[
    {CommandLine=/\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+\/[Aa]/ ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$/i | count(as=x01)},
    {DetectName=/^AIA-SEQ High/i | count(as=xseq)},
    {DetectName=/^AIA-0[26][a-z]? (High|Medium)/i | count(as=x0206)},
    {CommandLine=/\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web\/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\\/]|[&|;(]\s*|\s\/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-\/]p(d|df|x)\b/i CommandLine!=/(^|\s[-\/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$/i ParentBaseFileName=/^(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$/i | count(as=x03)},
    {#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/ ContextImageFileName=/\\w3wp\.exe$/i TargetFileName!=/Temporary ASP\.NET Files/i | count(as=x04)},
    {DetectName=/^AIA-03[ab]? High/i | count(as=xkey)},
    {DetectName=/^AIA-0[14][a-z0-9]* (High|Medium)/i DetectName!=/^AIA-03w/i | count(as=xioa)},
    {#event_simpleName=NewScriptWritten TargetFileName=/Temporary ASP\.NET Files\\.*\\App_Web_/i | count(as=x08)},
    {url.path=/WinSxS|aspnet_webadmin|Shared.Sub|#If.P|End.Sub|HttpContext\.Current|%E2%80%9[CD]/i | count(as=x07)},
    {#event_simpleName=DnsRequest DomainName=/(^|\.)(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro)$/i | count(as=x12)},
    {url.path=/^\/(v1\/(models|chat\/completions|completions|messages)|api\/(chat|generate|tags)|ollama\/)/i | count(as=x10)},
    {http.response.status_code=200 url.path=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|HttpContext|<%[@=#$:\s]/i url.path=/MachineKey|ValidationKey|DecryptionKey|ConnectionStrings|web\.config/i | count(as=x03w)},
    {http.response.status_code=/^(200|500)$/ url.path=/End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|HttpContext|<%[@=#$:\s]/i | count(as=x08w)}])
| default(field=[x01, xseq, x0206, x03, xkey, x04, xioa, x08, x07, x12, x10, x03w, x08w], value=0)
| x03w_hi := if(x03w >= 2, then=1, else=0)          // corroborated by THIS source's own requests (30-min search window)
| groupBy([host], function=[sum(x01, as=x01), sum(xseq, as=xseq), sum(x0206, as=x0206), sum(x03, as=x03), sum(xkey, as=xkey), sum(x04, as=x04), sum(xioa, as=xioa),
    sum(x08, as=x08), sum(x07, as=x07), sum(x12, as=x12), sum(x10, as=x10), sum(x03w, as=x03w), max(x03w_hi, as=x03w_hi), sum(x08w, as=x08w)])
// 2026-12-13 (SPEC "High = sequence"): AIA-SEQ and KEY (AIA-03) are High = 40; the step signals (AIA-01 marker, AIA-04
// page write, AIA-02 / 06 detections, IOA step detections) are Medium = 20 each
| score := if(xseq > 0, then=40, else=0) + if(x03 + xkey > 0, then=40, else=0)
         + if(x01 > 0, then=20, else=0) + if(x0206 > 0, then=20, else=0) + if(x04 > 0, then=20, else=0)
         + if(xioa > 0 and x01 + x04 = 0, then=20, else=0)
         + if(x03w > 0 and x03 = 0, then=if(x03w_hi = 1, then=40, else=20), else=0)
         + if(x08 + x08w > 0, then=20, else=0) + if(x07 > 0, then=20, else=0) + if(x12 > 0, then=20, else=0) + if(x10 > 0, then=5, else=0)
| score >= 30
| band := if(score >= 60, then="agent intrusion likely", else="agent activity")
| match(file="aia_asset_class.csv", field=host, column=host, include=[class], strict=false) | default(field=class, value="B")
| sort(score, order=desc, limit=200)
```

Notes and limits:
- x01 (marker command line) counts only when a web worker is the parent (review 3, test lab bn17: a scheduled
  task running as an app-pool / NETWORK SERVICE identity echoed `WARMUP-END` and scored 40 with no worker anywhere in
  its ancestry; a shared service identity is not lineage). `xioa` no longer counts a web-only `AIA-03w High`.
- x03 (key names in a command line) counts only when a web worker is the parent (2026-12-12, test lab bn04: a backup
  agent's `appcmd list config -section:system.web/machineKey`, run from the agent's PowerShell, scored 40 on its own).
  One level only (no join here): the grandchild form (w3wp > cmd > powershell) reaches the score through the AIA-03
  alert / IOA detections (`xioa`).
- **2026-12-13 weights:** AIA-SEQ (its own detection, `xseq`) and KEY (`x03` / the AIA-03 IOA `xkey`) = 40; every step
  signal (marker, page write, AIA-02 / AIA-06 detections, IOA step detections) = 20. The score never contains.
- AIA-02 and the timed AIA-06 are expensive, so the host score takes them from their **own detections**
  (`DetectName=AIA-02/06 … High`; review 2: a web-anchored AIA-06 Medium or a Medium detection no longer adds 40;
  `xioa` counts only High endpoint detections AIA-01..04 / 06). Review 10: `xioa` counts only the marker / page-write
  IOA detections (AIA-01 / 04): an AIA-02 / 06 detection is already `x0206` (one Medium step signal scored 40 before). That works when the queries above are deployed as NG-SIEM correlation rules. In
  standalone LogScale, run those two alerts and add 40 by hand.
- **Per-source web corroboration (review 6):** x03w is 40 only when **one source** sent ≥ 2 secret-reading requests to
  the host (`x03w_hi`, first `groupBy` by host **and** `source.ip`); one request from each of two unrelated clients stays 20.
  Both requests lie in the 30-min search window, i.e. within 30 min of each other (each request's own window). **[ASSUMPTION]**
  `coalesce()` with a literal and a second `groupBy` over the first one's output.
- The host score's web counts (x03w, x08w, x07, x10) match the raw `url.path` (no WEBNORM): they only add triage
  weight. The per-IP score and the alerts decode.
- The tempo booster is per source IP only. A host has no single "tempo". It is not added when AIA-07 is the only core
  behaviour (`core > s07`), and needs ≥ 5 events (was 10).
- **AIA-09 in the per-IP score** is the AIA-09 alert query itself (review 4: joined, so the score uses exactly
  the at-completion evaluation - ≥ 50 paths, ≥ 80% 4xx and in-burst cadence over the requests up to sweep completion,
  then an exploit-like non-default 200 strictly after it). The score never blocks or contains; the AIA-09
  alert is the authoritative Medium. 07b (build enumeration) is not in the score; its alert counts through NG-SIEM
  correlation detections.
- **Web shell weight (review 1):** a single command- or secret-bearing request scores 20 (Medium), two or more
  from the source score 40 (High), matching the AIA-05 / AIA-03w alerts. The upload-folder page hit (old x05u / host
  x05) no longer scores: path-only is hunting. A single FortiGate IPS header-command hit scores nothing; 2+ score 20.
- AIA-11o in the per-IP score needs the internal source positively classified A–D (`strict=true`, no default), as the
  11o alert does.
- The score sums once per window, not over the analyzer's sliding 30-min windows; a source can therefore score slightly
  higher here than in `../analyzer/` when its behaviours are spread across the window.
- **[ASSUMPTION]** `percentile(..., as=b)` names its output `b_50`; `if()`, `coalesce()`, sub-pipelines inside `groupBy(function=[{...}])`, and `match(... mode=cidr)`
  behave as documented in recent LogScale. `sort` before `neighbor` is capped (200 000 events). On a busy site, add
  `url.path!=/\.(css|js|png|jpg|gif|svg|woff2?|ico)$/i` before the sort.

Alerts: **Score by IP** and **Score by host**: Standard, interval 10 min, window 30 min, throttle 60 min per
entity. Add `| score >= 60` and send to `AIA-Email-SOC` (and to `AIA-Email-Page` for class A hosts). The 30–59 band
goes into the digest.

## Low digest (SPEC "digest" cells)

A daily scheduled search (**Scheduled searches → New**, run 07:00 local, window 24 h, built-in email action
`AIA-Email-SOC`) that unions the AIA-10, AIA-11 (inbound) and AIA-11 11n (non-server outbound) queries, single
FortiGate `AIA.WebShell.HeaderCmd` hits, and the 30–59 score band. AIA-11o (server outbound to a listed
IP) is Medium and alerts on its own; it is not in the digest. It is one email per day and
never pages.

## Undo

The alerts only notify. Disable an alert or a scheduled search to stop it. Lookup changes take effect on the next run.
Any containment triggered through NG-SIEM correlation → Fusion is released as described in `fusion_workflows.md`.
