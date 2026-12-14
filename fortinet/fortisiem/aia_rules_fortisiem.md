# AIA: FortiSIEM rules (correlation, T2 notify, network-wide block)

Spec: `../../docs/SPEC.md`. Authored 2026-12-12. **Not imported into a FortiSIEM yet.**

**Format.** The NemesIIS FortiSIEM content (the public NemesIIS-Project repository (`fortisiem/nemesiis_hunts_fortisiem.txt`)) is plain
filter text, not an XML export, so this pack uses the same convention. Each rule is given **in the fields of the rule
editor** (RESOURCES → Rules → New): name, severity, category, sub-patterns with filters / aggregate / group-by,
relationship, time window, incident title and attributes. The filter lines paste into a SubPattern's filter editor
the same way the NemesIIS hunts do. A rule-export XML file (`<Rules><Rule>…<PatternClause window=…><SubPattern>
<SingleEvtConstr>…<GroupEvtConstr>…`) isn't shipped: its full schema (`IncidentDef`, argument mapping) couldn't be
checked against Fortinet documentation, and a malformed import is worse than a five-minute build in the editor. Once a
district has built and tested the rules, **export** them (RESOURCES → Rules → Export) and share that file.

## Attribute and event-type sources

| Confirmed (FortiSIEM 7.5.1 Event Data Model, used and tested in the NemesIIS hunts) | **[ASSUMPTION]** (check them in your Event Data Model / parser) |
|---|---|
| `Win-Sysmon-1-Create-Process`, `Win-Security-4688`: `procName`, `parentProcName`, `command`, `hashSHA256` | `user` holding the Sysmon `User` / 4688 subject (e.g. `IIS APPPOOL\<pool>`); `procId` / `parentProcId` (Sysmon `ProcessId` / `ParentProcessId`), `procId` on Sysmon 11 and on 4104; `grandparentProcName` (FortiEDR parsers only) |
| `Win-Sysmon-11-FileCreate`: `fileName`, `procName` | `Win-Sysmon-6-Driver-Load` (driver load), `Win-System-Service-Control-Manager-7045` (service installed), `Win-Sysmon-22-DNS-Query` (DNS), `Win-PowerShell-4104` (script block), and their path/name attributes |
| `IIS-Web-*`: `uriStem`, `uriQuery`, `httpStatusCode`, `srcIpAddr`, `httpUserAgent`, `hostName` | `httpCmdHeader` (review 6: a custom-parser attribute holding **only the value** of the logged command header fields `cs(X-C)` / `cs(X-Cmd)` / `cs(X-Command)` / `cs(X-Exec)`; without it AIA-05a1 is a hunting report); `rawEventMsg` (raw log line: hunting only, never High or block evidence) |
| `FortiGate-ips-signature-*`: `attackName`, `ipsSignatureId`, `vulnCVEId`, `srcIpAddr` | Microsoft Defender AV event types (`Win-Defender-*`) and the threat-name attribute (`virusName`) |
| `destIpAddr` | FortiEDR event types (`FortiEDR-*`) mapping process data to `procName` / `command` |
| | FortiGate web-filter / DNS host-name attribute (`destName` / `infoURL`) and PAN threat logs (`PAN-OS-*`) |
| | `IN Group:<name>` filter syntax for CMDB / Resources groups (in the editor, pick the group instead of typing) |
| | The incident-event form (`phEventCategory = 1`, `ruleName`) used by the score rules |
| | `AND NOT` / `FOLLOWED_BY` sub-pattern relationships and cross-sub-pattern attribute equality (`SP1.hostName = SP2.hostName`) |

Regex is Java-style. `(?i)` makes matching case-insensitive. If your version rejects it, delete it (NemesIIS README).
If your filter box wants escaped backslashes, double every `\`.

## Conventions

- **Name:** `AIA-<id> <confidence>: <behaviour>`. Notification policies select rules by these names (see
  `aia_response_fortisiem.md`).
- **Severity:** High confidence = **9** (HIGH). Medium = **6** (MEDIUM). Low = **3** (LOW). Booster-only = **1**, with
  no notification policy.
- **Category:** Security. **Sub-category / technique** as given per rule.
- **Allowlist:** every IIS/firewall rule ends with `AND NOT srcIpAddr IN Group:AIA-Allowlist` (partners, your
  scanners, your security provider's scanning egress). This is written once below as `<NOT_ALLOW>`.
- **Lineage = verified process ancestry, never a shared identity (review 3).** Sysmon/4688 give the **parent**
  only. `<LINEAGE>` = the parent image is a web worker, or (parsers that supply it, e.g. FortiEDR) the grandparent
  image is. A grandchild on Sysmon/4688 (w3wp → cmd → powershell) counts only through a **process-ID join**:
  `<LINEAGE-JOIN>` = a second sub-pattern `Shell` = `eventType = "Win-Sysmon-1-Create-Process" AND procName REGEXP
  "<SHELL>" AND ( parentProcName REGEXP "<WEBWORKER_PAGE>" OR parentProcName REGEXP "<JAVAAPP>" )`, `Shell FOLLOWED_BY X` with `Shell.hostName = X.hostName AND
  Shell.procGuid = X.parentProcGuid` (for a Sysmon 11 file event X: `Shell.procGuid = X.procGuid`), inside the rule
  window. **Review 4: the join key is the Sysmon `ProcessGuid`, never the process ID.** A PID is reused once
  its process exits, so a worker-launched shell that ended inside the window could hand its PID to an unrelated
  process and make it "worker lineage"; the ProcessGuid is unique for the life of one process. 4688 carries no GUID,
  so on 4688-only hosts the grandchild forms (`AIA-01g`, `AIA-04b2`) are **not built** (hunting only: `AIA-LIN
  Hunt`). Script blocks (4104) carry only a PID and no GUID, and a FortiSIEM rule can't require "no termination
  between start and script" (the start/termination boundary), so the 4104 join is **hunting only** (`AIA-03b Hunt`,
  below) **[ASSUMPTION: `procGuid` / `parentProcGuid` parsed from Sysmon `ProcessGuid` / `ParentProcessGuid` on
  events 1 and 11; cross-sub-pattern equality]**. The **app-pool
  identity** (`IIS APPPOOL\*`, `NETWORK SERVICE`, `DefaultAppPool`) is **not lineage**: scheduled tasks, services and
  admin tooling run under the same identities (review 3: an unrelated `NETWORK SERVICE` task matched the High
  process and decoder rules and could trigger EDR containment). Identity-only matches are the hunting report
  `AIA-LIN Hunt` (below), never an incident.
- **Confidence and evidence travel with the incident (review 2).** The rule name carries the confidence
  (`… High:` / `… Medium:` / `… Low:`), and every rule belongs to exactly one **evidence class**: *endpoint* (Sysmon /
  4688 / 7045 / AV / FortiEDR: AIA-01, 02v/r/d/x/p/i, 03a, 04a/04b/04b2/04c, 06, 06s, 08; the 4104 form 03b is hunting only since review 4), *web* (IIS / IPS request rules:
  03c/03c1, 05*, 07*, 08w, 09, 10, 13, the `AIA-SEQ-w*` web step rules) or *network* (firewall: 11, 11n, 11o, 12).
  AIA-SEQ is endpoint evidence: it needs at least one endpoint step. The rule sets in
  `aia_response_fortisiem.md` § 3 are split the same way, so a policy can never treat a web-only incident as
  endpoint evidence (web-only = block + notify, never host action). Since 2026-12-13 AIA-06 anchors on **any step
  signal** of the host (it is a Medium IMPAIR step itself).
- **Blockable source (`<BLOCKABLE>`, reviews 2 and 3).** A rule that may carry the `[R]` block is built as a
  separate copy named `… [block]` whose every sub-pattern adds `<BLOCKABLE>` = `<PUBLIC> AND NOT srcIpAddr IN
  Group:AIA-Internal-Nets AND NOT srcIpAddr IN Group:AIA-Proxies AND NOT srcIpAddr IN Group:AIA-Allowlist AND NOT
  hostName IN Group:AIA-Proxied-Sites` **AND `<ONECLASS>`**, and that groups by **`srcIpAddr, hostName, destIpAddr`**
  (one incident = exactly one candidate address and one target name + address pair, so the notification policy that
  resolves the class when the incident is created sees a target whose aliases already agree). **Review 7: every
  target alias, resolved together, before the action.** The round-6 copies grouped by `srcIpAddr, hostName` only, so
  the incident carried the host name alone: a server whose NAME is in `AIA-Class-C` while its ADDRESS (`destIpAddr`,
  IIS `s-ip`) is also a member of `AIA-Class-D` (a second CMDB record, a re-used address) matched the C policy and was
  blocked although its aliases conflict (test lab atk36). `<ONECLASS>` = `hostName IS NOT NULL AND destIpAddr IS NOT
  NULL AND ( <ONLY:A> OR <ONLY:B> OR <ONLY:C> OR <ONLY:D> OR ( NOT hostName IN Group:AIA-Class-All AND NOT destIpAddr IN
  Group:AIA-Class-All ) )`, with `<ONLY:X>` = `( hostName IN Group:AIA-Class-X OR destIpAddr IN Group:AIA-Class-X ) AND
  NOT hostName IN Group:AIA-Class-Not-X AND NOT destIpAddr IN Group:AIA-Class-Not-X`. `AIA-Class-Not-X` (CMDB, one per
  class A-D) nests the four other class groups and `AIA-Class-Conflict`; `AIA-Class-All` nests all five class groups
  and `AIA-Class-Conflict` (both names untagged = B, the SPEC default). The memberships of the name and the address are
  therefore **combined** and must be exactly one class A-D (class E never blocks); a missing name or address, an
  address in one class and the name in another, or any conflict on either fails closed: the plain rule notifies, the
  `[block]` copy never matches. The IPS-sourced copies (`AIA-05a-ips*`, `AIA-07a`/`07b` IPS forms) have no target host
  name on the event: their `<ONECLASS>` uses `destIpAddr` alone (and `destName` the same way where your IPS parser
  resolves it), and a missing `destIpAddr` fails closed. `AIA-11o [block]`'s target is the server `srcIpAddr` (traffic
  logs carry no name): `<ONECLASS>` on `srcIpAddr` alone, A-D only **[ASSUMPTION: `IN Group:` on an IP attribute
  matches CMDB devices by address; `IS NOT NULL` syntax]**. **Block eligibility defaults to false:** an incident is
  blockable only through these copies.
  `<PUBLIC>` (review 3: the negative group checks admitted multicast, reserved and other non-public addresses
  that were simply absent from the district lists) = `srcIpAddr IS NOT NULL AND srcIpAddr REGEXP
  "^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$" AND NOT srcIpAddr IN Group:AIA-Non-Public`
  **[ASSUMPTION: `IS NOT NULL` syntax]**. **Review 5: validity by parsing, IPv4 only.** The round-3 regex
  (`\d{1,3}` octets, any colon string) accepted `999.1.1.1` and malformed colon strings, which then passed the negative
  group checks. The anchored pattern above accepts only the dotted-quad grammar (each octet 0-255, no leading zeros),
  which is the whole IPv4 parse. FortiSIEM rules cannot parse or classify IPv6 (no address-type function), so **an
  IPv6 `srcIpAddr` is never blockable: notification only** (block it by hand from the incident). Where your version
  stores `srcIpAddr` as a typed IP attribute and drops unparseable values, keep the pattern anyway: it is the check the
  rule can show. Groups used, where `AIA-Non-Public` (Resources → Networks) holds every IANA
  special-purpose range: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16`,
  `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
  `198.51.100.0/24`, `203.0.113.0/24` (documentation), `224.0.0.0/4` (multicast), `240.0.0.0/4` (reserved, incl.
  broadcast), `::/128`, `::1/128`, `::ffff:0:0/96` (IPv4-mapped: unwrap in the parser or reject), `64:ff9b::/96`,
  `100::/64`, `2001::/23`, `2001:db8::/32`, `2002::/16`, `fc00::/7`, `fe80::/10`, `ff00::/8` (the IPv6 entries are
  kept for the plain rules and the FortiGate exempt list; IPv6 never reaches a `[block]` copy). A missing, malformed,
  out-of-range (`999.1.1.1`, `01.2.3.4`), IPv6 or list-valued `srcIpAddr` fails the pattern and never blocks.
  **Release watermark (review 5).** Every `[block]` copy also carries `AND NOT srcIpAddr IN Group:AIA-Released`
  (`AIA-11o [block]`: `destIpAddr`). FortiSIEM cannot compare an event's time with a release time inside a rule, so a
  person who releases an automated block (any class; § 6 of `aia_response_fortisiem.md`) adds the address to
  `AIA-Released`, and that address is **notify-only from then on** (old or replayed evidence can never re-block it;
  genuinely newer evidence notifies, and a person re-blocks or removes it from `AIA-Released` after reviewing it).
  **Role hosting block address (review 4, 2026-12-13).** Every `[block]` copy also carries
  `AND NOT srcIpAddr IN Group:AIA-Hosting-Addresses` (`AIA-11o [block]`: `destIpAddr`): the address about to be blocked is
  resolved through every inventory alias, not only the incident's affected host. `AIA-Hosting-Addresses` (Resources →
  Networks / IP watch list) = every **address** key of `aia_hosting_keys.csv` (`../../crowdstrike/gen_hosting_keys.py`: the alias
  closure over all inventory rows), re-imported with every inventory change, and it always holds the marker address
  `192.0.0.170/32` (IETF-reserved, never an attacker). **Role hosting server address (review 21, 2026-12-13).**
  Every web `[block]` copy (grouped by `srcIpAddr, hostName, destIpAddr`, <ONECLASS>) also carries
  `AND NOT destIpAddr IN Group:AIA-Hosting-Addresses`: the incident's own server address, so a hosting server logged
  under a virtual host name that the CMDB does not know (the Affected Items exclusion resolves `hostName` only) is
  still alert only. **If the list cannot be kept in step, or the marker is missing, no
  `[block]` copy may carry `[R]` / `[D]` (block nothing, notify only)** - § 2 / § 7 of `aia_response_fortisiem.md`.
  `AIA-Proxies` = your reverse proxies, load balancers, CDN / WAF egress and NAT addresses; `AIA-Proxied-Sites` = IIS
  hosts whose `c-ip` is a proxy (unless your IIS parser puts a **verified** X-Forwarded-For client into `srcIpAddr`
  from a trusted proxy only, tested end to end). Only the `[block]` copies get `[R]`; the plain rule notifies. An
  incident from a proxied site, a proxy, an internal or own-server address, or an allowlisted address is therefore
  never handed to the remediation (it still notifies).
- **Clear condition:** none (every incident is analyst-cleared). **Incident attributes** list the attributes copied into
  the incident. They are what the notification policy, the remediation (needs `srcIpAddr`) and the score report read.

## Paste-in regexes

```
WEBWORKER  (?i)\\(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe$
SHELL      (?i)\\(cmd|powershell|pwsh)\.exe$
WEBWORKER_PAGE (?i)\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe$
MARKER     \b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+[\x22']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))[\x22']?\s*([&;|\x22')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]
CREDKEY    (?i)ValidationKeyInternal|DecryptionKeyInternal|MachineKeySection|s_autogenKeys|AutoGenKeys|GetApplicationConfig|machineKey|validationKey|decryptionKey|OpenWebConfiguration|web\.config
TAMPER     (?i)Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion|sc(\.exe)?\s+(stop|delete|config)\s+\S*(WinDefend|Sense|MsMpSvc|WdFilter|CSFalcon|SentinelAgent|ekrn|SAVService)|sc(\.exe)?\s+create\s.*binPath=\s*\S*\\(ProgramData|Temp|Users\\Public)\\|type=\s*kernel|fltmc(\.exe)?\s+unload|wevtutil(\.exe)?\s+cl|bcdedit.*(safeboot|recoveryenabled\s+no)|vssadmin.*delete\s+shadows
KILLER     (?i)\\(EDRKillShifter|edrsandblast|RealBlindingEDR|AuKill|Terminator|spyboy|Backstab|KillAV|Blackout|gmer)[^\\]*\.exe$
BADDRV     (?i)\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public)\\.*\.sys$
EXPLOIT    (?i)WinSxS|aspnet_webadmin|”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current|\.\.(/|\\|%2f|%5c)|%2e%2e|%252e|%c0%af|::\$DATA|aspnet_client/system_web/\d+_\d+_\d+
EXPLOITSHAPE (?i)”|%E2%80%9[CD]|%EF%BC%82|Shared.Sub|#If.P|#Const.P|End.Sub|X-Marker|WScript\.Shell|HttpContext\.Current
SCRIPTPAGE (?i)\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$
DESTPAGE   (?i)^(([^\x22'^]|\^.|\x22[^\x22]*\x22|'[^']*')*|[^\x22']*\s[-/](c|command)\s+\x22([^\x22']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?(\x22[^\x22]*\x22|'[^']*'|[^\s\x22']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&\x22']|\x22[^\x22]*\x22|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)(\x22[^\x22]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\x22]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)\x22|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s\x22'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s\x22'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s\x22');&|,]|$)
LLMPATH    (?i)^/(v1/(models|chat/completions|completions|messages|embeddings)|api/(chat|generate|tags)|ollama/|\.well-known/ai-plugin\.json|openai/)
UPLOADPAGE (?i)/(attach|upload|files?|media|temp|tmp)[^/]*/[^/]+\.(aspx|ashx|asmx|asp|jsp|jspx|php)$
AGENTUA    (?i)^(Mozilla/5\.0|curl/7\.88\.\d+|python-requests/[\d.]+|python-httpx/[\d.]+|aiohttp/[\d.]+|Go-http-client/[\d.]+|norma/0\.4)$|nemesiis
LLMDOMAIN  (?i)(^|\.)(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro)$
STATIC     (?i)\.(css|js|png|jpe?g|gif|svg|woff2?|ttf|ico|map)$
CODE       (?i)End(\+|%20| )Sub|Sub(\+|%20| )New|__ctrl|#If(\+|%20| )P=|%23If(\+|%20| )P=|#Const|%23Const|HttpContext|<%[@=#$: ]|%3C%25[@=#$:+ ]|%3C%25%(40|3D|23|24|3A|20)
EXECW      (?i)WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(WriteAllBytes|WriteAllText|AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Directory\.(GetFiles|GetDirectories|Enumerate)|AppDomainAppPath|Server\.MapPath|Request\.Headers\(|WebClient|DownloadFile|DownloadString|FromBase64String|cmd(\.exe)?(\+|%20| )*/c|powershell
SECRETW    (?i)MachineKey|ValidationKey|DecryptionKey|MachineKeySection|ConnectionStrings|web\.config
BUILD      (?i)WinSxS.*aspnet_webadmin.*_4\.0\.\d{4,5}\.\d{1,4}_
ENCALNUM   (?i)%(3[0-9]|4[1-9A-F]|5[0-9A]|6[1-9A-F]|7[0-9A])
CMDPARAM   (?i)(^|&)(cmd|c|command|exec|run|shell)=([^&]*(\+|%20|%26|%7C|%3B|%22|%27|%28|%5C|\||;|\(|\\))?(net1?(\+|%20)+(user|group|localgroup|view)|cmd(\.exe)?(\+|%20)*(/|%2F)c(\+|%20|&|$)|reg(\+|%20)+(save|query|add)|(type|dir)(\+|%20)+\S*(%5C|\\|web\.config)|(whoami|hostname|ipconfig|systeminfo|netstat|tasklist|cmdkey|nltest|powershell|pwsh|certutil|findstr|wmic)((\.|%2E)exe)?(\+|%20|%26|%7C|%3B|%3E|%22|%27|%29|&|\||;|>|$))
WEBROOT    (?i)\\(inetpub\\[^\\]+|wwwroot|htdocs|webapps|www|public_html)\\
STG_DISC   (?i)\b(whoami|hostname|ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|nslookup|dsquery)(\.exe)?\b|\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|Get-AD(User|Computer|Group)|Get-(WmiObject|CimInstance)\s+Win32_
STG_CRED   (?i)machinekey|autogenkeys|validationkey|decryptionkey|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\b(password|connectionstring|machinekey)|godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato
STG_DL     (?i)certutil.*-urlcache|bitsadmin.*/transfer|Invoke-WebRequest|\biwr\b|DownloadString|DownloadFile|Start-BitsTransfer|curl(\.exe)?\s.*-o\s|wget\s
STG_PERS   (?i)schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|New-Service|Register-ScheduledTask|CurrentVersion\\Run|\s/add\b
STG_EVADE  (?i)Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|ExclusionPath|advfirewall\s+set|wevtutil(\.exe)?\s+cl\b|Clear-EventLog|fltmc(\.exe)?\s+unload|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete
PROC       eventType IN ("Win-Sysmon-1-Create-Process", "Win-Security-4688")
LINEAGE    ( parentProcName REGEXP "<WEBWORKER_PAGE>" OR parentProcName REGEXP "<JAVAAPP>" OR grandparentProcName REGEXP "<WEBWORKER_PAGE>" OR grandparentProcName REGEXP "<JAVAAPP>" )
SHAREDID   (?i)IIS APPPOOL\\|\\DefaultAppPool$|NETWORK SERVICE
STP_VERIFY (?i)(^|[\s\x22'&|;(\\/])(whoami|hostname)(\.exe)?([\s\x22'&|;)]|$)
STP_RECON  (?i)\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|arp|nslookup|dsquery)(\.exe)?\b|Get-AD(User|Computer|Group)|Get-(WmiObject|CimInstance)\s+Win32_|/etc/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bGet-ChildItem\b|Directory(\]::|\.)Get(Files|Directories)|\b(type|more|Get-Content|gc|cat)\b.*\b(web|machine)\.config\b
STP_DL     (?i)certutil(\.exe)?\b.*[-/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*/transfer|DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|Net\.WebClient|\b(curl|wget)(\.exe)?\b.*https?://
STP_PERS   (?i)schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|New-Service|Register-ScheduledTask|New-ScheduledTask|CurrentVersion\\Run|\s/add\b|crontab|systemctl\s+enable|__EventFilter|CommandLineEventConsumer|\buseradd\b
STP_PRIVESC (?i)godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato|roguepotato|localpotato|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\bpassword|/etc/shadow
STP_PRIVIMG (?i)\\(procdump(64)?|mimikatz|ntdsutil|[^\\]*potato[^\\]*|printspoofer[^\\]*)\.exe$
STP_KEY    (?i)\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[\x22']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+\x22?)aspnet_regiis(\.exe)?\x22?\s+(.*\s)?[-/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b
STP_KEYREAD (?i)\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[\x22']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+\x22?)aspnet_regiis(\.exe)?\x22?\s+(.*\s)?[-/]p(d|df|x)\b
STP_KEYEXPR (?i)\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*[\x22']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)
STP_REGIIS (?i)\\aspnet_regiis\.exe$
STP_KEYSW  (?i)\s[-/]p(d|df|x)\b
STP_KEYLIT (?i)(^|\s[-/]c(ommand)?\s+)[\x22']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|\x22[^\x22$]*\x22|[^'\x22$&|<>;()]*))?\s*[\x22']?\s*$
STP_IMPAIR (?i)Set-MpPreference\b.*-Disable|Add-MpPreference\b.*-Exclusion|DisableRealtimeMonitoring|DisableAntiSpyware|ExclusionPath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|Clear-EventLog|\bsc(\.exe)?\s+(stop|delete|config)\s+(WinDefend|Sense|WdFilter|WdBoot|WdNisSvc|MsSense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(WinDefend|Sense)|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete
STP_DECVERB (?i)certutil|[-/]decode(hex)?\b|FromBase64String|base64\s+(-d|--decode)
STP_NETRECON (?i)\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp
STP_NETRIMG (?i)\\(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)\.exe$
PAGEPROC   (?i)\\(certutil|powershell|pwsh|cmd)\.exe$
WS_DLCODE  (?i)DownloadString|DownloadData|HttpWebRequest|WebRequest\.Create
WS_WRITE   (?i)File\.(WriteAllBytes|WriteAllText|AppendAllText)|StreamWriter|SaveAs\(|DownloadFile\(
WS_FILEREAD (?i)Response\.(WriteFile|TransmitFile)|File\.(ReadAllText|ReadAllBytes)
WS_EXEC    (?i)(Process\.Start|ProcessStartInfo|\.Exec)\s*\(([^)]*)\)
WS_PARAM   (?i)(^|&)(cmd|c|command|exec|run|shell)=([^&]*)
WS_RECON   (?i)MapPath|AppDomainAppPath|Directory\.(GetFiles|GetDirectories|Enumerate)|GetLogicalDrives
HDRCMD     (?i)(^|[\s+\x22'&|;(\\])(cmd(\.exe)?(\s|\+|%20)+/c|powershell(\.exe)?(\s|\+|%20)+-|pwsh(\.exe)?(\s|\+|%20)+-|certutil(\.exe)?(\s|\+|%20)|net1?(\s|\+|%20)+(user|localgroup|group)|(whoami|hostname|ipconfig|systeminfo|tasklist|findstr)(\.exe)?([\s+\x22'&|;)>]|%20|$))
```

**Steps (2026-12-13, SPEC "High = sequence").** `STP_*` are the host step classes (SPEC "Steps", one definition,
mirrored here in FortiSIEM's Java form), `WS_*` the web step tokens, `HDRCMD` the header-command token rule of AIA-05
(listed here once so the web step rules can name it). **One event = one step**, precedence KEY > PRIVESC > PERSIST >
IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY (2026-12-13: NETRECON added between WRITE and RECON;
FINGERPRINT, the lowest step, comes only from the web fingerprint incidents, never from a process event). A rule editor
filter cannot rank, so every step rule carries the negation of the steps above it:
- `<STEP:KEY>` = `command REGEXP "<STP_KEY>" AND NOT command REGEXP "<STP_KEYLIT>"` (review 10: never an output-only
  literal); `<STEP:KEYREAD>` = `command REGEXP "<STP_KEYREAD>" AND NOT command REGEXP "<STP_KEYLIT>"` (review 10; used by
  `AIA-02k` only since review 11). **Review 11 (design decision 2026-12-13): KEY tiers.**
  `<STEP:KEYPROVEN>` = `procName REGEXP "<STP_REGIIS>" AND command REGEXP "<STP_KEYSW>"` (KEY PROVEN: the `aspnet_regiis.exe`
  **process image**, never a command-line string, with a decrypt / export switch: `AIA-03a`, the only KEY rule in
  `AIA-High-Endpoint`); `<STEP:KEYEXPR>` = `command REGEXP "<STP_KEYEXPR>" AND NOT command REGEXP "<STP_KEYLIT>"` (KEY
  EXPRESSION: a PowerShell key expression, `AIA-03e`, High, page only - never a containment key)
- `<STEP:PRIVESC>` = `( command REGEXP "<STP_PRIVESC>" OR procName REGEXP "<STP_PRIVIMG>" ) AND NOT <STEP:KEY>`
- `<STEP:PERSIST>` = `command REGEXP "<STP_PERS>" AND NOT <ABOVE:PERSIST>`; likewise `<STEP:IMPAIR>` (`<STP_IMPAIR>`),
  `<STEP:DOWNLOAD>` (`<STP_DL>`)
- `<STEP:DECODE>` = `procName REGEXP "<PAGEPROC>" AND command REGEXP "<DESTPAGE>" AND command REGEXP "<STP_DECVERB>" AND NOT <ABOVE:DECODE>`;
  `<STEP:WRITE>` = the same with `AND NOT command REGEXP "<STP_DECVERB>"` (a page written by a decoding / downloading
  process is that DECODE / DOWNLOAD action, counted once)
- `<STEP:NETRECON>` = `( command REGEXP "<STP_NETRECON>" OR procName REGEXP "<STP_NETRIMG>" ) AND NOT <ABOVE:NETRECON>`
  (2026-12-13: AD / network enumeration from the worker tree: `net group ... /domain`, `nltest`, `dsquery`, `Get-AD*`,
  PowerView, `nmap` / `adfind`, ping / Test-NetConnection loops; rule `AIA-14c`)
- `<STEP:RECON>` = `command REGEXP "<STP_RECON>" AND NOT <ABOVE:RECON>`; `<STEP:VERIFY>` = `( command REGEXP
  "<STP_VERIFY>" OR command REGEXP "<MARKER>" ) AND NOT <ABOVE:VERIFY>`
- `<ABOVE:X>` = `( <STEP filter of every step ranked above X, OR-ed, without their own NOT clause> )`, e.g.
  `<ABOVE:RECON>` = `( command REGEXP "<STP_KEY>" OR command REGEXP "<STP_PRIVESC>" OR procName REGEXP "<STP_PRIVIMG>"
  OR command REGEXP "<STP_PERS>" OR command REGEXP "<STP_IMPAIR>" OR command REGEXP "<STP_DL>" OR ( procName REGEXP
  "<PAGEPROC>" AND command REGEXP "<DESTPAGE>" ) OR command REGEXP "<STP_NETRECON>" OR procName REGEXP "<STP_NETRIMG>" )`
  (2026-12-13: `<ABOVE:RECON>` and `<ABOVE:VERIFY>` include NETRECON; `<ABOVE:NETRECON>` = `<ABOVE:RECON>` without the
  two NETRECON terms).
Every step incident carries the incident attribute **`aiaStep`** = its step name (a constant in the rule's incident
definition) and the step in its title (`[step=RECON]`) **[ASSUMPTION: constant incident attributes; where your version
cannot set one, the AIA-SEQ rule reads the `[step=...]` title token instead]**. `CREDKEY` (the old AIA-03 alternation:
bare `machineKey` / `web.config` substrings) is now hunting only (`AIA-03n Hunt`, `AIA-LIN Hunt`): round 8 showed a
worker helper named `MachineKeyMonitor.exe --health` matching it.

Review 2 placeholders (district-filled during Audit, never empty: `^$` until filled):
- `<JAVAAPP>` (2026-12-13, round-8 finding) = the **exact image paths** of your verified Java application-server JVMs
  (e.g. `(?i)^C:\\Program Files\\Apache Software Foundation\\Tomcat 9\.0\\jre\\bin\\java\.exe$`). Sysmon 1 carries the
  parent's image but not its command line, so FortiSIEM cannot tell Tomcat's `java.exe` from a reporting service's or a
  build agent's: a bare `java` / `javaw` parent is **not** lineage (`<LINEAGE>` uses `<WEBWORKER_PAGE>` + `<JAVAAPP>`; a
  non-web Java service running `cmd /c type ...\web.config` used to be worker lineage, test lab bn31). Left `^$`, Java
  lineage is hunting only (`AIA-LIN Hunt`).
- `<DEPLOYPATH>` = approved deployment staging / publish paths and tools whose decode or page write is routine
  (e.g. `(?i)\\deploy\\|\\msdeploy|\\Octopus\\`); `<DEPLOYID>` (AIA-04a) = deployment identities.
- `<UNSIGNED>` = the **signature evidence** for a service or driver image: `( signed = "false" OR signatureStatus
  REGEXP "(?i)unsigned|invalid|untrusted" )` on the FortiEDR / Sysmon 6-7 event for that image **[ASSUMPTION:
  attribute names on your parser]**. Windows 7045 carries no signature; without a signature source for service
  images, the AIA-06 service branch is **off** (not "any service under ProgramData").

CODE / EXECW / SECRETW / BUILD (added 2026-12-12, tuning) are the IIS web views: CODE = inline
page code in the request (the ASP tag only counts as `<%` followed by `@ = # $ :` or a space, so `<%2Fscript>` XSS probes
do not), EXECW = code that runs a command or touches files, SECRETW = key / connection-string access, BUILD = a .NET
component-store build path (`WinSxS…aspnet_webadmin…_4.0.<build>_`, the full shape since review 1: a bare
build-like number no longer counts). Apply CODE, EXECW, SECRETW and BUILD to `uriStem` **and** `uriQuery`.

**Review 1 (2026-12-12):**
- **Case.** CODE is now case-insensitive (`END+SUB`, `__CTRL`, `#IF+P=` were a trivial bypass of 03c / 05e / 08w);
  the AIA-01 MARKER matches its command verbs (`echo`, `Write-Output`, `Write-Host`, `whoami … set /a`) in any case
  but keeps the case-sensitive sentinel-token shapes.
- **URL encoding: a FortiSIEM rule filter has no URL-decode function** (none found in the 7.x Event Data Model /
  rule editor: **[ASSUMPTION]** that your version has none either; if your IIS parser offers a decoded URI attribute,
  point the web rules at it instead). Compensations: CODE / EXECW / CMDPARAM already accept `+` and `%20` for spaces
  and the encoded `<%` forms. **ENCALNUM** (a percent-encoded *letter or digit*) inside a CODE request is **no longer
  exec evidence** (review 2: an unrelated encoded character next to inline-code shape made a benign request
  "command-bearing" and could reach High + block; FortiSIEM cannot decode to check what the letters spell). A CODE
  request whose only exec/secret sign is encoded is the hunting report `AIA-05x Hunt` (below) and, answered 200/500,
  the 08w Medium shape alert. What stays blind: exec or secret tokens spelled with encoded letters and nothing else.
  The analyzer, Sigma and LogScale decode first.
- **CMDPARAM** = a command in a `cmd` / `c` / `command` / `exec` / `run` / `shell` / `q` parameter (spaces as `+`
  or `%20`): the ARTEX upload-shell form, which replaces the path-only upload-folder rule (05c) as an alert.
- **WEBROOT** limits AIA-04a to web content folders. **STG_*** are the AIA-02 stage classes (the Defender / Sentinel
  lists, case-insensitive), so AIA-02 counts stages, not tools.

Sources: the same regexes as `../../crowdstrike/` (one regex set across platforms). MARKER (revised 2026-12-12) is the
cross-platform AIA-01 marker pattern with `"` written as `\x22` so it sits inside `command REGEXP "..."` unescaped. It
has no `(?i)`: its command verbs are spelled case-insensitively (`[Ee][Cc][Hh][Oo]`, review 1) while the token shapes stay case-sensitive, so only sentinel-like tokens count (`NEMESIIS-END`, `-DL:OK`, `ENDNMSS`,
`__AGT_DONE__`, mixed hex such as `5f1c9a2e`), never ordinary words. Must NOT match (test in Audit):
`cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe" in.docx out.pdf & echo Done`. EXPLOIT extends NemesIIS FortiSIEM
hunt 1. LLMPATH = ARTEX H1. UPLOADPAGE = ARTEX H2. AGENTUA = ARTEX H3 + SPEC. LLMDOMAIN = ARTEX H5.

---

## Step signals (severity 6) and High = sequence (severity 9) - 2026-12-13

**Design decision 2026-12-13 (SPEC "High = sequence").** AIA-01, AIA-02, AIA-04 and AIA-06 are **Medium step
signals** (severity 6, rule set `AIA-Step`): one incident per step event, carrying `aiaStep`. **High** (severity 9) is
only **AIA-SEQ** (≥ 3 distinct steps on one host in a sliding 60 min, at least one endpoint step; below) and **AIA-03a**
(KEY PROVEN: the aspnet_regiis.exe image under the worker; review 11) as containment keys, plus **AIA-03e** (KEY
EXPRESSION: High severity, **page only**, rule set `AIA-High-Page`, never a containment key). The web corroboration rules (03c, 05 High) stay High for IP block and page
only. FortiSIEM itself never isolates or kills; the EDR's own automation acts, and it may act on **AIA-SEQ / AIA-03a
only** (`aia_response_fortisiem.md` § 3).

### AIA-01 Medium: web worker command echoes a marker (step VERIFY)

Derived from: NemesIIS FortiSIEM hunts 2 and 3, ARTEX H4. Sub-category: Execution. Technique: T1505.003, T1059.003.

| Field | Value |
|---|---|
| SubPattern `Marker` filter | `<PROC> AND command REGEXP "<MARKER>" AND <LINEAGE> AND NOT <ABOVE:VERIFY>` (2026-12-13: a marker on a line whose higher step is RECON / DOWNLOAD / DECODE ... is that step's incident, e.g. `cmd /c net user & echo ENDNMSS` = `AIA-02r`; one event = one step. Review 3: the app-pool identity is not lineage; a grandchild marker command needs the `<LINEAGE-JOIN>` copy `AIA-01g Medium`, same filter without `<LINEAGE>` on Sysmon 1 only, joined to `Shell` on `Shell.procGuid = X.parentProcGuid`: review 4, ProcessGuid, never the reusable PID) |
| FortiEDR variant (OR into the filter, if FortiEDR is present) | `OR ( eventType REGEXP "^FortiEDR-" AND command REGEXP "<MARKER>" AND parentProcName REGEXP "<WEBWORKER>" AND NOT <ABOVE:VERIFY> )` **[ASSUMPTION]** (review 9: the same precedence as the Sysmon form - one event = one step) | |
| Aggregate / group by | `COUNT(*) >= 1` / `hostName, procName, parentProcName, user` |
| Time window | 120 s, sliding per host (`hostName` in the group-by; the incident throttle only) **[ASSUMPTION: FortiSIEM evaluates the window continuously]** |
| Incident title | `AIA-01 Medium: marker-echo command from web worker on $hostName [step=VERIFY]` |
| Incident attributes | `hostName`, `hostIpAddr`, `procName`, `parentProcName`, `command`, `user`, `aiaStep` = `VERIFY` |

### AIA-02 Medium: risky step under a web worker (step signals; superseded as a High by AIA-SEQ)

Derived from: NemesIIS FortiSIEM hunt 2 (web-worker children), ARTEX H4. Sub-category: Execution.

**2026-12-13:** the round-1 "three stages in 120 s" High (ten triple rules `AIA-02 High: 3 stages <DCW>`) is **gone**:
three distinct steps inside 120 s are inside 60 min, so AIA-SEQ covers it. The stage classes are re-cut into the SPEC
steps; each step is its own **Medium** rule, one incident per step event (`COUNT(*) >= 1` / `hostName, command`, 120 s,
every filter also `<PROC> AND <LINEAGE>`, never the app-pool identity):

| Rule | Step (`aiaStep`) | Filter |
|---|---|---|
| `AIA-02k Medium: web worker searched a config for key elements [step=KEY]` | KEY | `<STEP:KEY> AND NOT command REGEXP "<STP_KEYREAD>"` (review 10: a targeted `.config` element search - KEY step for AIA-SEQ, ambiguous alone, alert only; the executable read is AIA-03a) |
| `AIA-02v Medium: web worker ran whoami / hostname [step=VERIFY]` | VERIFY | `command REGEXP "<STP_VERIFY>" AND NOT command REGEXP "<MARKER>" AND NOT <ABOVE:VERIFY>` (the marker form is AIA-01) |
| `AIA-02r Medium: web worker ran recon [step=RECON]` | RECON | `<STEP:RECON>` |
| `AIA-02d Medium: web worker ran a download cradle [step=DOWNLOAD]` | DOWNLOAD | `<STEP:DOWNLOAD>` |
| `AIA-02x Medium: web worker ran a privilege / credential tool [step=PRIVESC]` | PRIVESC | `<STEP:PRIVESC>` |
| `AIA-02p Medium: web worker created persistence [step=PERSIST]` | PERSIST | `<STEP:PERSIST>` |
| `AIA-02i Medium: web worker impaired defences [step=IMPAIR]` | IMPAIR | `<STEP:IMPAIR>` (the lineage form of IMPAIR; the host-scoped form is AIA-06) |

Incident attributes: `hostName`, `hostIpAddr`, `user`, `command`, `aiaStep`. Not a step (hunting only): other decodes,
`-EncodedCommand`, which the old evasion stage counted. Grandchildren on Sysmon (w3wp → cmd → net.exe) are seen through
the parent shell's own command line (`cmd /c net user`); a `<LINEAGE-JOIN>` copy per step may be added like AIA-01g.

### AIA-03 High: machineKey / secret extraction (KEY PROVEN: High on its own and the only KEY rule the EDR may act on)

Derived from: NemesIIS FortiSIEM hunts 4 (process) and 9 (IIS, in-process). Sub-category: Credential Access. T1552.001.

| Rule | SubPattern filter | Aggregate / group by | Window | Incident attributes |
|---|---|---|---|---|
| `AIA-03a High: aspnet_regiis decrypts config under the web worker (KEY PROVEN) [step=KEY]` | `<PROC> AND <STEP:KEYPROVEN> AND ( <LINEAGE> OR <LINEAGE-JOIN> )` (review 11, design decision 2026-12-13: KEY PROVEN only - the `aspnet_regiis.exe` **process image** (`procName`, never a command-line string) with worker lineage: the worker as parent (`<LINEAGE>`), or as the parent of its shell parent through the Sysmon ProcessGuid join `<LINEAGE-JOIN>` (`w3wp -> cmd -> aspnet_regiis`; Sysmon carries no grandparent) and `-pd` / `-pdf` / `-px` on its own command line; the only KEY rule an EDR containment may key on. Before: the review 10 executable read `<STP_KEYREAD>`, which a quoted string in a mixed PowerShell statement could meet) | `COUNT(*) >= 1` / `hostName, command` | 120 s | `hostName`, `command`, `user`, `parentProcName`, `aiaStep` = `KEY` |
| `AIA-03e High: web worker child runs a machine key expression (KEY EXPRESSION, page only) [step=KEY]` | `<PROC> AND <STEP:KEYEXPR> AND <LINEAGE>` (review 11: the key expression inside a PowerShell invocation, never an output-only literal; **High, page only**: Notification Policy `AIA-NP-*-High` via rule set `AIA-High-Page`, **never** in `AIA-High-Endpoint`, never a containment key; a KEY step for AIA-SEQ; a targeted `.config` element search is `AIA-02k`, Medium) | `COUNT(*) >= 1` / `hostName, command` | 120 s | `hostName`, `command`, `user`, `parentProcName`, `aiaStep` = `KEY` |
| `AIA-03n Hunt: key-name substring under a web worker (hunting report, 2026-12-13)` | Scheduled report, **no incident, no remediation**: `<PROC> AND command REGEXP "<CREDKEY>" AND <LINEAGE> AND NOT command REGEXP "<STP_KEY>"` (a name such as `MachineKeyMonitor.exe` is not a key read) | — / `hostName, command` | daily | `hostName`, `command` |
| `AIA-03b Hunt: script block reflects MachineKeySection (hunting report, review 4)` | Scheduled report, **no incident, no remediation, no containment trigger**: `eventType = "Win-PowerShell-4104" AND scriptBlockText REGEXP "(?i)ValidationKeyInternal|DecryptionKeyInternal|MachineKeySection|s_autogenKeys"`, shown beside the host's worker-lineage shells (`<PROC> AND procName REGEXP "<SHELL>" AND <LINEAGE>`) in the same 120 s. Was `AIA-03b High` with `Host.procId = Script.procId`: a 4104 event carries only a **PID**, which Windows reuses once a process exits, and FortiSIEM can't require "no termination between the shell's start and the script block", so a reused PID could pin an unrelated script on the worker (review 4). The process form `AIA-03a` (command-line key reads under the worker) and the EDR platforms (Falcon / Defender, unique process IDs) carry the High | — / `hostName` | 120 s | `hostName`, `user` |
| `AIA-03c1 Medium: exploit request reads keys (IIS, single request) [AIA-03w]` | `<SECRETREQ>` = `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" ) AND ( uriStem REGEXP "<SECRETW>" OR uriQuery REGEXP "<SECRETW>" ) AND httpStatusCode = 200 <NOT_ALLOW>` (replaces the NemesIIS hunt 9 filter, 2026-12-12) | `COUNT(*) >= 1` / `srcIpAddr, hostName` | 300 s, sliding per source + host | **`srcIpAddr`**, `hostName`, `uriStem`, `httpUserAgent` |
| `AIA-03c High: exploit requests read keys, corroborated (IIS) [AIA-03w]` | SubPattern `Any` = `<WEBREQ>` = `<SECRETREQ> OR <CMDREQ>` (one IIS event = one request, so a request matching both counts **once**), `COUNT(*) >= 2`; SubPattern `Secret` = `<SECRETREQ>`, `COUNT(*) >= 1`; `Any AND Secret`, `Any.srcIpAddr = Secret.srcIpAddr AND Any.hostName = Secret.hostName` **[ASSUMPTION: cross-sub-pattern equality]** (2026-12-13: per source **and** per logging server - a source's requests to two servers never corroborate each other) | — / `srcIpAddr, hostName` | 1800 s (sliding per source + host) | as 03c1 |

03c is the **AIA-03w web view**: page code that reads `MachineKey` / `ValidationKey` /
`DecryptionKey` / `ConnectionStrings` / `web.config` and was answered 200. In observed intrusions it hit only attackers.
**Review 1:** one request alone is **Medium** (`03c1`: IP block + notify, never host containment); High needs
corroboration. **Review 2 (one corroboration rule for 03w and 05):** High = **≥ 2 distinct qualifying requests**
(secret-bearing `<SECRETREQ>` and command-bearing `<CMDREQ>` counted **together**, each request once) from one
`srcIpAddr` in a sliding 30 min; 03c needs at least one of them to be a secret request, `AIA-05 High` at least one
command request. Two secret-only requests are now High (the old `Cmd COUNT >= 2` form missed them), and one secret
request plus one command request raises both. If your editor rejects the two-sub-pattern form, build **one** rule
`AIA-05/03c High: corroborated secret/command requests (IIS)` = `<WEBREQ>`, `COUNT(*) >= 2` / `srcIpAddr, hostName`, 1800 s,
and put it in both rule sets (it then also fires on two command-only requests, which is the AIA-05 High anyway). 03c
carries `srcIpAddr`, so the FortiGate block can act on its `[block]` copy. **AIA-03a (KEY PROVEN) is High on its own** (2026-12-13;
Review 11: the aspnet_regiis.exe image) and is the only process rule besides AIA-SEQ the EDR may act on. **AIA-03e (KEY
EXPRESSION) is High and pages but never acts:** the literal exclusion only covers a command that is *entirely* an output
literal, so `powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"` still meets it. Residual risk: such a
printed string still counts as one KEY step in AIA-SEQ (a sequence also needs two other distinct steps on the host within
3600 s, at least one endpoint step). **AIA-03a (KEY PROVEN) incident = a key compromise: rotate the machine keys** on
the server and on every server sharing them, **and rotate the credential in every connection string** the site holds.
**AIA-03e (KEY EXPRESSION), AIA-02k (KEY search) and the web views 03c / 03w: verify first** (did the read run and
return key material, or is it a printed / searched string?), treat it as a potential exposure, and rotate the same
keys and credentials when the read is confirmed **or cannot be ruled out** (review 12).

### AIA-04 Medium: web worker writes a script page, or something decodes one into a web root (steps WRITE / DECODE)

**2026-12-13:** Medium step signals (severity 6): 04a / 04c = WRITE, 04b / 04b2 = DECODE. A page write is no longer
High on its own; it raises the host to High only by completing an AIA-SEQ sequence.

Derived from: NemesIIS FortiSIEM hunt 11 (w3wp page write) and observed intrusions (certutil → `.aspx`). Sub-category:
Persistence. T1505.003.

| Rule | SubPattern filter | Aggregate / group by | Window |
|---|---|---|---|
| `AIA-04a Medium: web worker writes script page into a web root [step=WRITE]` | `eventType = "Win-Sysmon-11-FileCreate" AND procName REGEXP "<WEBWORKER_PAGE>" AND fileName REGEXP "<SCRIPTPAGE>" AND fileName REGEXP "<WEBROOT>" AND NOT fileName REGEXP "(?i)Temporary ASP\.NET Files" AND NOT fileName REGEXP "(?i)[\\/]work[\\/]Catalina[\\/]" AND NOT fileName REGEXP "<APPWRITE>" AND NOT user REGEXP "<DEPLOYID>"` | `COUNT(*) >= 1` / `hostName, fileName` | 120 s |
| `AIA-04b Medium: decoder under a web worker writes script page into web root [step=DECODE]` | `( <PROC> AND procName REGEXP "(?i)\\(certutil|powershell|pwsh|cmd)\.exe$" AND command REGEXP "(?i)-decode(hex)?\s|FromBase64String" AND command REGEXP "<DESTPAGE>" AND <LINEAGE> AND NOT command REGEXP "<DEPLOYPATH>" AND NOT <ABOVE:DECODE> )`; FileCreate form `AIA-04b2 Medium` = SubPattern `Dec` = `eventType = "Win-Sysmon-1-Create-Process" AND procName REGEXP "(?i)\\certutil\.exe$" AND command REGEXP "(?i)[-/]decode(hex)?\s" AND <LINEAGE> AND NOT command REGEXP "<DEPLOYPATH>"` (review 4: **the joined process must itself decode**; a worker-launched certutil doing anything else that writes a page is not a decoder), SubPattern `Write` = `eventType = "Win-Sysmon-11-FileCreate" AND procName REGEXP "(?i)\\certutil\.exe$" AND fileName REGEXP "<SCRIPTPAGE>" AND fileName REGEXP "<WEBROOT>" AND NOT fileName REGEXP "<DEPLOYPATH>" AND NOT fileName REGEXP "<APPWRITE>"`, `Dec FOLLOWED_BY Write` with `Dec.hostName = Write.hostName AND Dec.procGuid = Write.procGuid` (Sysmon ProcessGuid, review 4: never the reusable PID) | `COUNT(*) >= 1` / `hostName` | 120 s |

| `AIA-04c Medium: shell under a web worker writes text into a script page [step=WRITE]` | `<PROC> AND <STEP:WRITE> AND <LINEAGE> AND NOT command REGEXP "<DEPLOYPATH>"` (2026-12-13: the non-decode `<DESTPAGE>` forms - `echo ... > page`, `Set-Content -Path page`, `WriteAllText(page, ...)` - the SPEC WRITE process form) | `COUNT(*) >= 1` / `hostName, command` | 120 s |

Incident attributes: `hostName`, `fileName`, `procName`, `command`, `aiaStep` (`WRITE` for 04a / 04c, `DECODE` for 04b /
04b2). 04a needs no precedence clause: its writer is the worker itself (`<WEBWORKER_PAGE>`), never a decoding or
downloading process; a page written by `certutil` is 04b2 (DECODE).

**Review 2 (04b):** a decode into a page is High only **under a web worker** (`<LINEAGE>`: parent is the
worker; review 3: never the app-pool identity, a grandchild only through `<LINEAGE-JOIN>`) and only into a
**web root**, never from an approved deployment path / tool (`<DEPLOYPATH>`). An administrator or a deployment job running `certutil -decode page.b64
…\wwwroot\page.aspx` or a `FromBase64String` publish step used to be a High (and an EDR containment trigger).
The FileCreate branch (04b2) joins the writing certutil to its worker-lineage process creation (review 3: it
used to accept the app-pool / `NETWORK SERVICE` identity on the Sysmon 11 event, so a scheduled task under `NETWORK
SERVICE` decoding an `app_offline.aspx` was High). **Review 4:** the join key is the Sysmon **ProcessGuid**
(unique per process; a PID is reused once its process exits), and the joined process must carry **decode evidence**
(`-decode` / `-decodehex` on its command line, deployment paths excluded, page writes under `<APPWRITE>` excluded):
a worker-launched `certutil` that downloads (`-urlcache`) or does anything else is not a decoder rule. Without
`procGuid` on Sysmon 1 and 11, 04b2 is not built and only the process branch applies.

**Review 6 (04b destination, 04a compile output):** the process branch needs the page to be the **parsed output
destination** (`<DESTPAGE>`: certutil `-decode`'s output argument, a `>` / `>>` target, `Set-Content` / `Out-File` /
`Add-Content -Path`, the first argument of `File.WriteAllBytes` / `WriteAllText` / `AppendAllText`), not a page merely
named on the command line (echoed, or decoded **from**). **Review 7: `<DESTPAGE>` is quote-aware** - the verb /
redirection must be outside quotes (the prefix before it has balanced `"..."` / `'...'` strings, `^`-escapes skipped,
or sits inside a `powershell -c` / `-Command "..."` / `cmd /c "..."` wrapper whose `'...'` strings are skipped; `"` is
written `\x22` so the pattern sits inside `command REGEXP "..."` unescaped, as MARKER). `cmd /c echo
">C:\inetpub\wwwroot\status.aspx"` only prints text (test lab bn29). A line whose quoting the regex cannot resolve is
not a 04b incident; the page write itself is 04a / 04b2. The FileCreate form 04b2 already proves the destination with
the Sysmon 11 write. 04a excludes Tomcat's `work\Catalina` compile output (the AIA-06 anchor is the 04a incident, so it
inherits the exclusion).

**Review 4 (04a writer identity):** the writer list for page writes is `<WEBWORKER_PAGE>` (no `java` /
`javaw`). A Sysmon 11 event carries no command line, so FortiSIEM can't tell a Tomcat JVM from a Java build or
packaging tool (Maven, Ant, Gradle, a CI agent) that writes `.jsp` files into `webapps` routinely. Java app-server
page writes are a hunting report (`AIA-04j Hunt` = the 04a filter with `procName REGEXP "(?i)\\(java|javaw)\.exe$"`,
grouped by `hostName, fileName`; no incident). Falcon (04a2) and Defender / Sentinel verify the JVM by its command
line and cover them as High.

**Review 1 (04a):** the write must land in a **web root** (`<WEBROOT>`; add your sites' physical paths if they
live elsewhere, e.g. `D:\\Sites\\`); a worker generating `.aspx`/`.php` files in its own data or temp folders no
longer counts. Two district placeholders, filled during Audit and kept in the rule (never empty: use `^$` until
filled):
- `<APPWRITE>` = the folders where an application legitimately writes pages itself (a CMS page cache, a report
  generator's output), e.g. `(?i)\\inetpub\\wwwroot\\cms\\cache\\`.
- `<DEPLOYID>` = the deployment identities that write through a worker-hosted endpoint (`(?i)\\deploy-svc$`).
  **[ASSUMPTION]** `user` is populated on `Win-Sysmon-11-FileCreate` (Sysmon ≥ 14 logs `User`); without it, rely on
  `<APPWRITE>`. Web Deploy (WMSvc / msdeploy) and installers are not web workers and never match.

### AIA-LIN Hunt: shared-identity process without worker ancestry (hunting report, review 3)

Scheduled report (daily digest, **no incident, no remediation, no containment trigger**): `<PROC> AND user REGEXP
"<SHAREDID>" AND NOT <LINEAGE> AND ( command REGEXP "<MARKER>" OR command REGEXP "<CREDKEY>" OR command REGEXP
"(?i)(-decode(hex)?\s|FromBase64String)" OR command REGEXP "<STG_CRED>" OR command REGEXP "<STG_DL>" OR command
REGEXP "<STG_PERS>" )`, grouped by `hostName, user, parentProcName`. These are the matches the app-pool identity used
to turn into AIA-01/02/03/04b Highs; a person decides whether the parent (a task, a service, an admin tool) is the web
application's.

### AIA-05 High: header- or parameter-command web shell

Derived from: ARTEX H2 (05c), observed intrusions (05a/b, new). Sub-category: Persistence / Command and Control. T1505.003.

**Review 1:** every AIA-05 alert needs **command content** in the request (a header command, a command
parameter, or page code with exec tokens; since review 2 a base64-looking parameter is no longer command
content). One such request is **Medium**
(`…1 Medium` rules: IP block + notify); **High** needs corroboration: ≥ 2 command-bearing requests from the same source
within 30 min. A script page in an upload folder answered 200 with no command content (the old 05c) is a **hunting
report**, not an alert: `/files/report.aspx` or `/media/gallery.aspx` visited once used to raise a High.

`<CMDREQ>` (any command-bearing request, used by the High rules and by 03c) =
`eventType REGEXP "^IIS-Web-" AND httpStatusCode IN (200, 500) AND ( ( ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP
"<CODE>" ) AND ( uriStem REGEXP "<EXECW>" OR uriQuery REGEXP "<EXECW>" ) ) OR (
uriStem REGEXP "<SCRIPTPAGE>" AND ( uriQuery REGEXP "<CMDPARAM>" OR httpCmdHeader REGEXP "<HDRCMD>" ) ) ) <NOT_ALLOW>`,
with `<HDRCMD>` = `(?i)(^|[\s+\x22'&|;(\\])(cmd(\.exe)?(\s|\+|%20)+/c|powershell(\.exe)?(\s|\+|%20)+-|pwsh(\.exe)?(\s|\+|%20)+-|certutil(\.exe)?(\s|\+|%20)|net1?(\s|\+|%20)+(user|localgroup|group)|(whoami|hostname|ipconfig|systeminfo|tasklist|findstr)(\.exe)?([\s+\x22'&|;)>]|%20|$))`
matched on **`httpCmdHeader` only** (review 6): the parsed value of the logged command-header fields, so the command
must be the header's own content. `<HDRCMD>` and `<CMDPARAM>`: **review 7: command evidence = a whole command token.** A command word counts only at the start of the value or after a space / shell metacharacter / quote / `(` / `\`, and only when followed by the end of the value, a space, `.exe` or a metacharacter; the argument forms (`net user`, `cmd /c`, `reg query`, `type` / `dir` + argument) keep their own shape. An application value that merely contains a command word (`cmd=netstat_report`, `c=whoamiReport`, `run=hostname-lookup`, `cmd=tasklist.csv`) is not command evidence (test lab bn30; atk35 = the positive control: `netstat -ano`, `ipconfig.exe /all`, `whoami`, `powershell.exe -nop -c whoami` still count). `<CMDPARAM>` no longer reads a `q=`
parameter (a search box: `q=whoami tutorial` is not a shell; no other platform treats `q` as a command parameter). The round-5 form searched the whole raw IIS line
(`rawEventMsg`), so a search query or a user agent containing ` whoami` on a script page fired 05a1, its block copy and,
twice, the corroborated High. **Without the `httpCmdHeader` parser attribute, delete the `httpCmdHeader` clause from
`<CMDREQ>`** and run the header check as the hunting report `AIA-05a-raw Hunt` below (never an incident or a block).
`<WEBREQ>` = `<SECRETREQ> OR <CMDREQ>` (the corroboration set shared by 03c and 05, review 2).
**Not command evidence (review 2):** a long base64-looking `p` / `cmd` value (FortiSIEM cannot decode it to see
whether it is a command; ordinary encoded app state and tokens look the same), and an encoded letter (`ENCALNUM`)
next to page-code shape. Both are hunting reports only, never an incident that blocks.

| Rule | SubPattern filter | Aggregate / group by | Window |
|---|---|---|---|
| `AIA-05a1 Medium: command in request header (IIS custom field)` | `eventType REGEXP "^IIS-Web-" AND uriStem REGEXP "<SCRIPTPAGE>" AND httpCmdHeader REGEXP "<HDRCMD>" <NOT_ALLOW>` **[ASSUMPTION: a custom IIS parser attribute `httpCmdHeader` = the value of `cs(X-C)` / `cs(X-Cmd)` / `cs(X-Command)` / `cs(X-Exec)`; IIS writes `+` for spaces; review 6: never `rawEventMsg`]** | `COUNT(*) >= 1` / `srcIpAddr, hostName, uriStem` | 300 s, sliding per source + host |
| `AIA-05a-ips Medium: FortiGate custom signature saw a header command` | `eventType REGEXP "^FortiGate-ips-signature-" AND attackName = "AIA.WebShell.HeaderCmd" <NOT_ALLOW>` (signature in `../fortigate/fortigate_t0.md`; it requires command content). **Exact signature name** (review 4: the old prefix `^AIA\.WebShell\.HeaderCmd` also matched `AIA.WebShell.HeaderCmd.Rate`, so one request logged by both signatures counted twice). High copy `AIA-05a-ips2 High` = the same filter with `COUNT(DISTINCT ipsSessionId) >= 2`: **distinct requests, never log rows** (two sessions are at least two requests; keep-alive requests in one session count once, which errs towards Medium) **[ASSUMPTION: the FortiGate IPS log `sessionid` parsed as `ipsSessionId`; without it the High copy is not built and 05a-ips stays Medium]** | `COUNT(*) >= 1` / `srcIpAddr, destIpAddr` | 1800 s, sliding per source + destination (the server) |
| `AIA-05e1 Medium: command-running page code answered 200/500 (IIS, NemesIIS-style)` | `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" ) AND ( uriStem REGEXP "<EXECW>" OR uriQuery REGEXP "<EXECW>" ) AND httpStatusCode IN (200, 500) <NOT_ALLOW>` | `COUNT(*) >= 1` / `srcIpAddr, hostName` | 300 s, sliding per source + host |
| `AIA-05f1 Medium: command parameter to a script page (IIS, ARTEX upload shell)` | `eventType REGEXP "^IIS-Web-" AND uriStem REGEXP "<SCRIPTPAGE>" AND uriQuery REGEXP "<CMDPARAM>" AND httpStatusCode IN (200, 500) <NOT_ALLOW>` | `COUNT(*) >= 1` / `srcIpAddr, hostName, uriStem` | 300 s, sliding per source + host |
| `AIA-05 High: web shell used - corroborated command requests (IIS)` | SubPattern `Any` = `<WEBREQ>`, `COUNT(*) >= 2`; SubPattern `Cmd` = `<CMDREQ>`, `COUNT(*) >= 1`; `Any AND Cmd`, same `srcIpAddr` (≥ 2 distinct secret/command requests, at least one command request; review 2) and same `hostName` (2026-12-13: `Any.hostName = Cmd.hostName`, the logging server; never two servers together) | — / `srcIpAddr, hostName` | **1800 s** (sliding per source + host) |

Incident attributes: **`srcIpAddr`**, `hostName`, `uriStem`, `httpUserAgent`, `httpStatusCode`.

Hunting reports (scheduled, emailed with the daily digest, **no incident, no remediation**):
- `AIA-05a-raw Hunt: command-like text anywhere in a script-page request line` = `eventType REGEXP "^IIS-Web-" AND uriStem
  REGEXP "<SCRIPTPAGE>" AND rawEventMsg REGEXP "(?i)(\s|\+)(cmd(\.exe)?(\+|%20)/c|powershell(\.exe)?\+-|whoami|certutil\+)" <NOT_ALLOW>`,
  grouped by `srcIpAddr, hostName, uriStem` (review 6: the raw line also holds the query, user agent, referer and
  cookies, so it cannot isolate a command header; this is the only form on a parser without `httpCmdHeader`).
- `AIA-05c Hunt: script served from an upload folder (ARTEX H2)` = `eventType REGEXP "^IIS-Web-" AND httpStatusCode =
  200 AND uriStem REGEXP "<UPLOADPAGE>" <NOT_ALLOW>`, grouped by `hostName, uriStem, srcIpAddr`. A new page in an
  upload folder is worth a look; it is not evidence of execution.
- `AIA-05b Hunt: base64 parameter to a script page at tempo` = `eventType REGEXP "^IIS-Web-" AND uriStem REGEXP
  "<SCRIPTPAGE>" AND uriQuery REGEXP "(?i)(^|&)(p|cmd|c|x|code|exec)=[A-Za-z0-9+/%]{16,}(%3D|=){0,2}(&|$)"
  <NOT_ALLOW>`, `COUNT(*) >= 3` / `srcIpAddr, hostName, uriStem` within **10 s**. Was `AIA-05b High` with the `[R]`
  block until review 2: three requests carrying a long base64-looking value prove nothing about a command
  (session state, signed tokens and encoded app parameters look identical), and FortiSIEM cannot decode them. The
  EDR (AIA-01/02 under the worker) or a decoding platform (analyzer, LogScale, Sigma) confirms the shell.
- `AIA-05x Hunt: page code with encoded letters` = `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<CODE>" OR
  uriQuery REGEXP "<CODE>" ) AND uriQuery REGEXP "<ENCALNUM>" AND NOT uriQuery REGEXP "<EXECW>" AND NOT uriStem
  REGEXP "<EXECW>" <NOT_ALLOW>` (encoded-but-unverified; the 08w shape alert still covers a 200/500 answer).
05e1 (added 2026-12-12 as 05e High, tuning; single request = Medium since review 1): the EXECW token list includes `AppDomainAppPath`,
`Directory.GetFiles/GetDirectories`, `Server.MapPath`, `File.ReadAllText/WriteAllBytes/Delete` and `Request.Headers(`
besides `WScript.Shell` / `Process.Start`, and a **500 counts as well as a 200**: in observed intrusions a 500 on a
`Process.Start` payload had still run the command, and the file/directory payloads were missed by the shorter list.
"Recently created page" (SPEC) can't be checked inside one IIS rule. The optional `AIA-05d High` uses relationship
`SP1 (AIA-04a FileCreate on hostName) FOLLOWED_BY SP2 (<CMDREQ>)`, window 86400 s, with `SP1.hostName =
SP2.hostName` and a page-name match. **[ASSUMPTION]** that the editor allows comparing a file name to a URI stem. If
it doesn't, skip 05d. **All AIA-05 rules are web-only:** they block the source IP (where remediation is enabled) and
notify; they never trigger host isolation or a process kill (SPEC "Cross-platform rules").

### AIA-06 Medium: defence impairment after a step signal on the host (step IMPAIR)

New (observed intrusions). Sub-category: Defense Evasion. T1562.001, T1068 (BYOVD).

**2026-12-13 (SPEC "High = sequence"):** AIA-06 is the host-scoped **IMPAIR step** (Medium, severity 6, rule set
`AIA-Step`). Its anchor is **any step incident of the same host** in the 30 min before the impairment - endpoint step
signals (AIA-01/01g, 02v/02r/02d/02x/02p/02i, 03a, 04a/04b/04b2/04c) and the web step rules `AIA-SEQ-w*` of that
host - with the anchor's rule name (provenance) carried. It is never High on its own and raises the host to High only
by completing AIA-SEQ. The round-2 split (endpoint High anchor = AIA-06 High, web-only anchor = the old Medium 06w copy) is
gone: both are this Medium rule, and the anchor's evidence class travels in `anchorRule`. The service branch still needs
**unsigned** evidence (`<UNSIGNED>`).

| Field | Value |
|---|---|
| SubPattern `Anchor` | incident events: `phEventCategory = 1 AND ruleName REGEXP "^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|SEQ-[we][A-Z]+) "`. Group by `hostName`. `COUNT(*) >= 1` **[ASSUMPTION: incident-event form, as the score rules]**. Review 9: the FortiEDR step rules `AIA-SEQ-e<STEP>` anchor too, at their **activity time** (First Seen, see AIA-SEQ below), in the same 1800-s anchor window - a FortiEDR VERIFY followed by a host-scoped driver impairment makes an IMPAIR step. The anchor is the **incident** of the full rule (all exclusions included), never a raw worker file write or shell child |
| SubPattern `Tamper` | `( <PROC> AND ( command REGEXP "<TAMPER>" OR procName REGEXP "<KILLER>" ) ) OR ( eventType = "Win-Sysmon-6-Driver-Load" AND fileName REGEXP "<BADDRV>" ) OR ( eventType = "Win-System-Service-Control-Manager-7045" AND fileName REGEXP "(?i)\\(ProgramData|Temp|Users\\Public)\\" AND <UNSIGNED> ) OR ( eventType REGEXP "^Win-Defender-50(01|10|12)" )` **[ASSUMPTION: last three event types and attribute]**, and (review 9, one event = one step) `AND NOT ( <PROC> AND ( <LINEAGE> OR <LINEAGE-JOIN> ) AND <ABOVE:IMPAIR> )`: a worker-lineage process event a step rule already counts as KEY / PRIVESC / PERSIST (`sc config WinDefend` = PERSIST) is never also this IMPAIR. Group by `hostName`. `COUNT(*) >= 1` |
| Relationship | `Anchor FOLLOWED_BY Tamper`, with `Anchor.hostName = Tamper.hostName` (each anchor is joined to every impairment within the window) |
| Anchor (2026-12-13) | the endpoint NETRECON incidents `AIA-14c` / `14s` / `14p` / `14l` anchor too (OR `ruleName REGEXP "^AIA-14[cspl] "` into the Anchor filter); the firewall / auth forms (`14f`, `14a`) and the FINGERPRINT incidents never anchor an impairment |
| Time window | 1800 s, sliding per host (`Anchor.hostName = Tamper.hostName`) |
| Incident title | `AIA-06 Medium: defences impaired after a step signal on $hostName [step=IMPAIR]` (attributes copy the anchor's `ruleName` = provenance) |
| Incident attributes | `hostName`, `command`, `fileName`, `procName`, anchor `ruleName` (`anchorRule`), `aiaStep` = `IMPAIR` |

Standalone (no anchor): `AIA-06s Medium: EDR-killer tool or unsigned driver dropped` (severity 6, review 3:
was High with no anchor; endpoint evidence, rule set AIA-Medium, notify, never a containment trigger, **not a step**:
an impairment with no other step of the host in the 30 min before it), with filter =
`( <PROC> AND procName REGEXP "<KILLER>" ) OR ( eventType = "Win-Sysmon-6-Driver-Load" AND fileName REGEXP "<BADDRV>"
AND <UNSIGNED> )`, window 300 s (review 2: a driver from a temp path is High only when it is also unsigned).

### AIA-SEQ High: at least 3 distinct steps on one host in a sliding 60 min

SPEC "High = sequence (2026-12-13)". Severity 9. Sub-category: Execution. Technique: T1505.003. The **only** High
besides AIA-03a that may feed an EDR containment decision (`aia_response_fortisiem.md` § 3).

**Web step rules** (feed AIA-SEQ only; severity 1, **no notification policy**, never `[R]`): one rule per step,
`AIA-SEQ-w<STEP> Step: <step> request on the logging server [step=<STEP>]`, `COUNT(*) >= 1` / `reptDevName`, 120 s;
incident attribute `hostName` = the **reporting device** (`reptDevName`, the IIS server that wrote the log line) -
**never** the request's `Host` header (`cs-host` is client-chosen: atk33) **[ASSUMPTION: `reptDevName` resolves to the
CMDB device name, as `hostName` of the Sysmon events]**; `aiaStep` = the step. Every rule's filter starts with
`<WEBSTEPREQ>` = a **code-ran** request: `eventType REGEXP "^IIS-Web-" AND
httpStatusCode IN (200, 500) AND ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" OR ( uriStem REGEXP
"<SCRIPTPAGE>" AND ( uriQuery REGEXP "<CMDPARAM>" OR httpCmdHeader REGEXP "<HDRCMD>" ) ) ) <NOT_ALLOW>`.

**Two kinds of web step content (SPEC refinement 2026-12-13: one action never lands on two step names):**
- **A command handed to a shell** - the logged command-header value (`httpCmdHeader`), the `<WS_PARAM>` value of a
  command parameter on a script page, or the string argument of `Process.Start(` / `ProcessStartInfo(` / `.Exec(` in
  inline code (`<WS_EXEC>`; a command read from a request header is the header value) - is classified with the
  **host step filters** `<STEP:X>` (the `STP_*` regexes and their precedence clauses, applied to that value instead of
  the Sysmon `command`): `cmd=type web.config` is RECON and `X-Cmd: type web.config | findstr connectionString` is KEY,
  exactly like the worker's `cmd.exe` event for the same action. **[ASSUMPTION: a decoded command attribute.]** IIS
  writes `+` for spaces and percent-encodes; FortiSIEM has no URL-decode function (review 1), so build these filters
  on a parser attribute that holds the decoded value (`httpCmdHeader` and a `uriQueryDecoded` / extracted
  `cmdParamValue` attribute); without one, `\s` in the host filters misses the `+`-spaced form and that request is no
  web step (the endpoint step of the same action still counts).
- **Inline code that runs inside the worker** (`<CODE>` on `uriStem` / `uriQuery`): in-process secret reads (`<SECRETW>`,
  the AIA-03w tokens) = KEY, file writes (`<WS_WRITE>`, `DownloadFile(` and `FromBase64String` written to a file
  included: the EDR sees the same action as the worker's page write) = WRITE, `<WS_DLCODE>` without a file write =
  DOWNLOAD, `<WS_RECON>` (`MapPath`, `AppDomainAppPath`, directory listing) = RECON, and the **AIA-08w shape** answered
  **200** (inline code with no `<EXECW>`, `<SECRETW>` or `<WS_FILEREAD>` token and no command) = VERIFY (the marker
  probe). A read-back of staged output (`Response.WriteFile` / `TransmitFile` of a temp file, `<WS_FILEREAD>`) is **no
  step**. The precedence is the same for 200 and 500 (`TransmitFile(MapPath("~/web.config"))` answered 500 = KEY).

One step per request, precedence KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY over
both kinds together (a rule per step with the `NOT` clauses of the steps above it, as the host rules):

| Rule | Step | Content (besides `<WEBSTEPREQ>`) |
|---|---|---|
| `AIA-SEQ-wKEY Step` | KEY | command `<STEP:KEY>`, or code `<SECRETW>` |
| `AIA-SEQ-wPRIVESC Step` / `wPERSIST` / `wIMPAIR` | PRIVESC / PERSIST / IMPAIR | command `<STEP:X>` only |
| `AIA-SEQ-wDOWNLOAD Step` | DOWNLOAD | command `<STEP:DOWNLOAD>`, or code `<WS_DLCODE>` AND NOT code `<WS_WRITE>` |
| `AIA-SEQ-wDECODE Step` | DECODE | command `<STEP:DECODE>` only (certutil -decode / base64 -d into a page) |
| `AIA-SEQ-wWRITE Step` | WRITE | command `<STEP:WRITE>`, or code `<WS_WRITE>` |
| `AIA-SEQ-wNETRECON Step` | NETRECON | command `<STEP:NETRECON>` only (2026-12-13: `cmd=nltest /dclist:`, `net group ... /domain` handed to the shell) |
| `AIA-SEQ-wRECON Step` | RECON | command `<STEP:RECON>`, or code `<WS_RECON>` |
| `AIA-SEQ-wVERIFY Step` | VERIFY | command `<STEP:VERIFY>`, or code answered 200 with `NOT <EXECW>`, `NOT <SECRETW>`, `NOT <WS_FILEREAD>` (the AIA-08w shape) |

A command-bearing request whose command matches no step filter, and code answered 500 with no step token, are no step
(conservative).

**FortiEDR step rules (2026-12-13; feed AIA-SEQ only, severity 1, no notification policy, never `[R]`).** FortiEDR has no
sequence construct (`../fortiedr/README.md`): its scheduled Threat Hunting queries raise one security event per step
(`../fortiedr/aia_fortiedr_queries.md`, names `AIA-<id> <Medium|High>: ... [step=<STEP>]`), and the sequence is joined
here. One rule per step, `AIA-SEQ-e<STEP> Step: FortiEDR <step> query fired on the endpoint [step=<STEP>]`, filter
`eventType REGEXP "^FortiEDR-" AND <FEDRQUERY> REGEXP "^AIA-(01|02[vrdxpin]|03s?|04[ab]) .*\[step=<STEP>\]"`,
`COUNT(*) >= 1` per `hostName`, 120 s. `<FEDRQUERY>` = the attribute that carries the scheduled query's name **[ASSUMPTION:
the FortiEDR parser puts it in the Rules List (`reason`) or Process Name (`fname`) field - FortiEDR shows the query name
instead of a process name on saved-query events; check one event in ANALYTICS before building the rules]**. `hostName` =
the FortiEDR **Device Name** (`shost`), resolved to the CMDB device; the asset class comes from that CMDB device (FortiEDR's
Collector Group is not a syslog field). **Review 12:** one FortiSIEM event per FortiEDR **raw data item**: event time = that item's own activity time
(each matched activity of the run), not the security event's First Seen alone and not the syslog arrival. A scheduled
query's security event aggregates every match of the device in its 15-min look-back; with First Seen only, a step
repeated inside one run counted at its **oldest** occurrence (VERIFY at min 0 and 12 = one event at min 0), so a valid
sliding chain whose in-window occurrence was the repeat (VERIFY 12, RECON 30, WRITE 65) was lost - the same oldest-event
flaw as the SentinelOne scheduled rule (test lab atk63 / atk64). **[ASSUMPTION: FortiEDR's syslog export sends one
message per raw data item (the `Raw Data ID` field) and the parser maps that item's activity time to the event time;
check one scheduled-query event with two matching activities in ANALYTICS (two events, two times). If your version sends
one message per security event, only First Seen reaches FortiSIEM: a step repeated inside one 15-min run then counts at
its first occurrence only, and such a chain can be missed (a false negative, never an over-match) - rely on the Sysmon /
web sequence or a person for it. If the parser stamps the syslog arrival time instead, a 15-min query schedule skews each
step by up to one schedule period - then keep the FortiEDR isolation remediation of `../fortiedr/README.md` § 5 off]**. A FortiEDR step counts as the EDR step of the window (it is endpoint evidence). Review 9: the FortiEDR step incidents also **anchor AIA-06** (`SEQ-[we]` in its Anchor pattern) at their activity time, in AIA-06's own 1800-s anchor window, so a host-scoped impairment after a FortiEDR step is an IMPAIR step.

**The sequence rule:**

| Field | Value |
|---|---|
| Name | `AIA-SEQ High: 3 distinct steps on one host in 60 min` |
| SubPattern `Steps` | incident events: `phEventCategory = 1 AND ( ruleName REGEXP "<STEPRULES>" OR ruleName REGEXP "<NETRULES>" )`, `<STEPRULES>` = `^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-[we][A-Z]+) ` (endpoint step signals, AIA-03a / AIA-03e (KEY PROVEN / KEY EXPRESSION, review 11), AIA-06, the web step rules and the FortiEDR step rules), `<NETRULES>` = `^AIA-14[cspfal] ` (2026-12-13: the NETRECON incidents of the host - command, endpoint burst, firewall east-west, auth spray). Group by `hostName`. **`COUNT(DISTINCT aiaStep) >= 3`** |
| SubPattern `Edr` | incident events: `phEventCategory = 1 AND ( ruleName REGEXP "<EDRSTEPRULES>" OR ruleName REGEXP "<EDRNETRULES>" )`, `<EDRSTEPRULES>` = `^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-e[A-Z]+) ` (at least one endpoint step - Sysmon / 4688 or FortiEDR: an all-web window never makes AIA-SEQ), `<EDRNETRULES>` = `^AIA-14[cspl] ` (the endpoint NETRECON forms; the firewall `14f` and auth `14a` forms and every FINGERPRINT incident are **never** the endpoint step). Group by `hostName`. `COUNT(*) >= 1` |
| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` |
| Time window | **3600 s, sliding** (design decision 2026-12-13: 60 min, was 1800 s) **[ASSUMPTION: FortiSIEM evaluates the window continuously]**. Review 9 - **never a window longer than 60 min:** if your version evaluates tumbling windows, add shifted copies (`AIA-SEQ-s20`, `AIA-SEQ-s40`: the same rule, 3600 s, offset 20 / 40 min - three 60-min windows starting every 20 min) - **2026-12-13 (design decision A: no fixed time buckets may split or merge a host's events): those shifted copies are fixed buckets, so they are ALERT-ONLY APPROXIMATION copies** (`AIA-SEQ-late Medium: possible sequence (tumbling approximation)`, severity 6, with the span check `MAX(firstSeenTime) - MIN(firstSeenTime) <= 3600` where it can be expressed **[ASSUMPTION: aggregate on incident time]**, no `AIA-High-Endpoint` routing, never an isolation trigger); only the continuously evaluated sliding rule is High. The former 7200-s late-catch copy is withdrawn: steps at 0 / 35 / 70 min fit 7200 s but no 60-min window. The IMPAIR input is the AIA-06 incident, whose own anchor window stays 1800 s (an IMPAIR step exists exactly when AIA-06 fires) |
| Incident title | `AIA-SEQ High: $COUNT(DISTINCT aiaStep) distinct steps on $hostName (AIA-SEQ)` |
| Per-host keying (2026-12-13) | every sub-pattern groups by `hostName` (the CMDB full name) and the relationship joins on it: steps of two servers never combine (test lab atk52); the window slides on each host's own incident timeline, so steps straddling a clock-hour boundary still form the chain (atk50) |
| Incident attributes | `hostName`, `hostIpAddr`, the list of `aiaStep` and `ruleName` values in the window (provenance), first / last incident time |

**Host identity (review 9):** `hostName` of every step incident is the CMDB device's **full name** - Sysmon's
`Computer`, the FortiEDR Device Name and the IIS reporting device (`reptDevName`) each resolved to ONE CMDB device; a
short name that matches more than one CMDB device (`web01.a.example`, `web01.b.example`) or none does **not** resolve,
and its web step incidents never count (fail closed) **[ASSUMPTION: CMDB name resolution; keep the CMDB full names
current]**. Never truncate to the short name.
**FINGERPRINT (2026-12-13, SPEC "Host kill chain + per-host windows"; narrowed the same day to TARGETED probing, SPEC
"FINGERPRINT = targeted probing").** Only **exploit-shaped** probing of a server feeds it here
(form (a)): `<FPRULES>` = `^AIA-(08|SEQ-fx) ` - the endpoint AIA-08 (the exploit reached the host's code) and the feeder
rule `AIA-SEQ-fx` below - plus `AIA-08w` answered **500** (`ruleName REGEXP "^AIA-08w " AND httpStatusCode =
500`; an 08w answered 200 is the VERIFY marker probe, never also FINGERPRINT), attributed to the server by the incident's
`hostName` (the IIS **reporting device**, never the `Host` header; AIA-08 = the endpoint itself), from **any** source IP.
The AIA-07a/c/d build-enumeration / shape-at-tempo, AIA-09 sweep and AIA-10 LLM-endpoint incidents **no longer** feed it:
internet-facing servers get that background probing every day. **Form (b), the narrow source
(a source that probed at most `FP_MAX_SERVERS` = 2 servers of the site), is not used on FortiSIEM:** the watch list
records the host when the probe arrives, before the source's later breadth is known, and FortiSIEM cannot take the entry
back when the source turns out to sweep three or more servers - so (b) here could only promote wrongly. FortiSIEM uses
(a) only (`FP_MAX_SERVERS` not applicable); Sentinel and LogScale compute (b) at the completing step. These incidents
add that server to the watch list **`AIA-Fingerprinted`** (Watch List, **expires 24 h after the last addition**
**[ASSUMPTION: watch-list expiry "if inactive for 24 hours" and the rule-action "add to watch list" on your version]**). A
watch-list entry is the host's **one** FINGERPRINT step however many probes fed it.

The feeder rule (single event, any source; severity 2, in **no** notification policy and with no remediation: it only
adds the server to the watch list):

| Field | Value |
|---|---|
| Name | `AIA-SEQ-fx Feed: exploit-shaped probe of a server (FINGERPRINT watch-list feeder)` |
| SubPattern `Probe` | `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<EXPLOITSHAPE>" OR uriQuery REGEXP "<EXPLOITSHAPE>" ) AND ( NOT httpStatusCode IN (200, 500) OR ( httpStatusCode = 500 AND NOT uriStem REGEXP "<EXECW>" AND NOT uriQuery REGEXP "<EXECW>" AND NOT uriStem REGEXP "<SECRETW>" AND NOT uriQuery REGEXP "<SECRETW>" ) ) <NOT_ALLOW>` (a request answered 200, or 500 with exec / secret code, ran code: a step or its read-back, never a fingerprint) |
| Aggregate / group by | `COUNT(*) >= 1` / `hostName` (the IIS reporting device) |
| Time window | 300 s, sliding per host |
| Action | add `hostName` to watch list `AIA-Fingerprinted` |

`<EXPLOITSHAPE>` (paste-in regexes) = the exploit-shaped part of `<EXPLOIT>`: the NemesIIS directive quote and the
inline-code / web-shell markers, **without** the .NET build paths (`WinSxS`, `aspnet_webadmin`, `aspnet_client`
build folders), traversal and `::$DATA` variants, which are enumeration, not the exploited flaw.

The second sequence rule:

| Field | Value |
|---|---|
| Name | `AIA-SEQ-fp High: fingerprinted host + 2 distinct steps in 60 min` |
| SubPattern `Steps` | as `AIA-SEQ` (`<STEPRULES>` / `<NETRULES>`, post-exploit steps only - no fingerprint incident is a step rule), group by `hostName`, **`COUNT(DISTINCT aiaStep) >= 2`** **AND `hostName IN Watchlist:AIA-Fingerprinted`** (FINGERPRINT = the third distinct step) |
| SubPattern `Edr` | as `AIA-SEQ` (a FINGERPRINT never satisfies it) |
| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` (same host) |
| Time window | 3600 s, sliding per host (the post-exploit steps); the FINGERPRINT lookback is the watch list's 24-h expiry |
| Incident title | `AIA-SEQ High: fingerprinted + $COUNT(DISTINCT aiaStep) distinct steps on $hostName (AIA-SEQ)` |

The watch list is checked when the rule fires (at the completing post-exploit step), so the fingerprint must lie within
the 24 h **before that step** - up to 60 min stricter than the SPEC's "24 h before the first post-exploit step"
(conservative: it can only miss, never promote). A window still ends only at a post-exploit step incident; the
fingerprint incidents themselves notify as before (AIA-08 / 08w Medium; `AIA-SEQ-fx` notifies nobody; AIA-07 / 09 / 10
keep their own routing and source-IP `[block]` logic, unchanged) and **never cause any action on their own**. FortiEDR's own queries see no web log (no FINGERPRINT); in a
FortiEDR + FortiSIEM deployment this rule supplies it.

**NETRECON (2026-12-13).** The host's own network / identity reconnaissance incidents (`AIA-14c` / `14s` / `14p` / `14l`
endpoint, `14f` firewall, `14a` auth; § AIA-14 below) carry `aiaStep = NETRECON` and count as one distinct step in both
sequence rules; only the endpoint forms can be the `Edr` step.

**Alert de-dup (review 9):** once per host per **rolling** 60 min across `AIA-SEQ` and its shifted copies: the
incident is keyed on `hostName` (incident attributes), so a repeat trigger of any copy for that host updates the open
incident instead of creating a new one; the notification policy and the optional remediation fire on incident
**creation** only, and the incident auto-clears no earlier than 3600 s after its last trigger **[ASSUMPTION: incident
de-duplication on the attribute set; clear interval]**.

Each action counts once: every step rule above carries one `aiaStep` (precedence clauses), repeats of one step are one
distinct value, and a web request and the EDR event of the same action (WriteAllBytes + the worker's page write) both
land on WRITE. **Clear condition:** none. **No `[R]`** (the IP block stays on the validated web `[block]` copies), no
FortiSIEM host action (FortiSIEM has none); routing in `aia_response_fortisiem.md` § 3 (`AIA-High-Endpoint`).
**Not expressible natively:** a true "one event = one step" ranking (expanded into `NOT <ABOVE:X>` clauses per rule);
distinct counting on a constant incident attribute **[ASSUMPTION]** (fallback: the `[step=...]` title token with
`COUNT(DISTINCT incidentTitle)` would over-count, so then build the rule as AND-ed step sub-patterns, one per
3-combination of the nine steps (84 relationships), only if your version allows grouped `OR` relationships).

## Medium confidence (severity 6)

### AIA-07 Medium: exploit-shaped requests at agent tempo

Derived from: NemesIIS FortiSIEM hunts 1 and 7. Sub-category: Initial Access. T1190.

| Rule | SubPattern filter | Aggregate / group by | Window |
|---|---|---|---|
| `AIA-07a Medium: exploit shapes at agent tempo (IIS)` | `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<EXPLOIT>" OR uriQuery REGEXP "<EXPLOIT>" ) <NOT_ALLOW>` | `COUNT(*) >= 5` / `srcIpAddr, hostName` | **15 s**, sliding per source + host |
| `AIA-07c Medium: .NET build-number enumeration (IIS, path)` | `eventType REGEXP "^IIS-Web-" AND uriStem REGEXP "<BUILD>" AND aspnetBuild IS NOT NULL <NOT_ALLOW>` | `COUNT(DISTINCT aspnetBuild) >= 3` / `srcIpAddr, hostName` | 300 s, sliding per source + host |
| `AIA-07d Medium: .NET build-number enumeration (IIS, query)` | `eventType REGEXP "^IIS-Web-" AND uriQuery REGEXP "<BUILD>" AND aspnetBuild IS NOT NULL <NOT_ALLOW>` | `COUNT(DISTINCT aspnetBuild) >= 3` / `srcIpAddr, hostName` | 300 s, sliding per source + host |
| `AIA-07b Medium: IPS exploit hits at agent tempo` | `eventType REGEXP "^FortiGate-ips-signature-" AND attackName = "AIA.Exploit.NemesIIS.Shape" <NOT_ALLOW>` (review 4: **one signature, one log per request**; the old `(?i)NemesIIS|^AIA\.Exploit` / CVE filter also matched `AIA.Exploit.Tempo` and vendor NemesIIS signatures, so one request logged by two signatures counted twice toward the block. Vendor CVE-2026-142748 / NemesIIS signature hits stay in the score and the digest. PAN: the one equivalent custom threat ID **[ASSUMPTION]**) | `COUNT(*) >= 5` / `srcIpAddr, destIpAddr` | 15 s, sliding per source + destination |

Incident attributes: **`srcIpAddr`**, `hostName` / `destIpAddr`, `uriStem`, `httpStatusCode`.

**2026-12-13 (per-host windows):** every AIA-07 rule groups by the source **and** the logging server (`hostName` =
the IIS reporting device; the IPS form: `destIpAddr`), so one source probing two servers is two incidents and never
reaches a threshold by adding them up. (2026-12-13, targeted probing only: an AIA-07 incident is no longer a
FINGERPRINT of that server by itself; the exploit-shaped requests among its events feed it through `AIA-SEQ-fx`, AIA-SEQ
below.)

**07c / 07d (review 1):** BUILD is now the full component-store shape (`WinSxS…aspnet_webadmin…_4.0.<build>_`):
any three stems with a build-like number no longer count. The build may sit in the stem (07c) or the query (07d).
**Review 5: count distinct BUILDS, not distinct strings.** The round-1 form counted `COUNT(DISTINCT uriStem)` /
`COUNT(DISTINCT uriQuery)`, so three requests for the **same** build with different ordinary parameters (or a fresh
random marker each time) looked like three builds and could reach the `[block]` copy without any enumeration. The
rules now count the custom parser attribute **`aspnetBuild`** = the capture of `_4\.0\.(\d{4,5}\.\d{1,4})_` from
`uriStem` (07c) or `uriQuery` (07d), set in the IIS parser (**ADMIN → Device Support → Parsers**, add the attribute and
a `<setEventAttribute>` from the regex capture) **[ASSUMPTION]**: custom parser attributes on your version. **Without the
parser attribute, 07c / 07d are notification only:** build the plain distinct-string forms (`AIA-07c-s` / `AIA-07d-s
Medium: build-like strings (no extraction)`, `COUNT(DISTINCT uriStem|uriQuery) >= 3`) into the AIA-Medium rule set with
**no** `[block]` copy, and do not build `AIA-07c [block]` / `AIA-07d [block]`. Test (Audit): three requests for one
build with different query parameters fire nothing; three different builds fire 07c / 07d.

**Thresholds:** AIA-07 = **≥ 5** exploit-shaped requests at agent tempo
(was ≥ 10), **or ≥ 3 distinct .NET build paths** (`_4.0.<build>_`) from one source in 5 min (07c, build iteration is
agent/kit behaviour at any pace). Single-target agents in observed intrusions sent only 5-12 shaped requests.
**Tempo approximation:** "median gap ≤ 3 s" isn't expressible in a FortiSIEM rule (no gap arithmetic). "≥ 5 in 15 s"
(mean gap ≤ 3 s, the Sigma stand-in) replaces it; it also catches a bursty sender with a slow median. Accept that, or
raise the count. Response: block (7-day expiry) + notify; never page on AIA-07 alone. 07a counts five shaped
requests, never a single request (review 1: a lone `WinSxS` / `HttpContext.Current` in a URI is a logged signal,
not a block).

### AIA-08 Medium: reached the code without execution

Derived from: NemesIIS FortiSIEM hunts 5 and 6, observed intrusions (AV compile block). Sub-category: Initial Access.

| Field | Value |
|---|---|
| SubPattern `Reached` | `( eventType = "Win-Sysmon-11-FileCreate" AND procName REGEXP "(?i)\\w3wp\.exe$" AND fileName REGEXP "(?i)Temporary ASP\.NET Files\\.*\\App_Web_[^\\]+\.(vb|cs)$" ) OR ( eventType REGEXP "^Win-Defender-111[67]" AND virusName REGEXP "(?i)SuspVbBreakOut|Exploit:.*(IIS|ASPNET|NemesIIS)" )` **[ASSUMPTION: Defender event type and `virusName`]**. Group by `hostName` |
| SubPattern `Child` | `<PROC> AND parentProcName REGEXP "(?i)w3wp\.exe$" AND NOT procName REGEXP "(?i)\\(conhost|WerFault)\.exe$"`. Group by `hostName` |
| Relationship | `Reached AND NOT Child`, with `Reached.hostName = Child.hostName` **[ASSUMPTION]** |
| Time window | 300 s, sliding per host |
| Incident attributes | `hostName`, `fileName`, `virusName` |

Revised 2026-12-12 (test lab bn02/bn03): `Reached` is the page **source** (`App_Web_*.vb/.cs`) written by w3wp, or the
AV detection, and `Child` is **any** w3wp child, the compiler included. The earlier form (any App_Web_* file or a
vbc/csc run, with no non-compiler child) matched every ordinary compile after a deploy or app-pool recycle: a normal
compile runs vbc/csc and never a shell. Source that AV removed, or that the compiler never got, has no child at all.
A successful exploit compile is not visible here (AIA-01..04 and 08w cover it).

`AIA-08w Medium: injected page code reached, no execution (IIS web view)` (added 2026-12-12, tuning). Single sub-pattern, so it carries `srcIpAddr` and can block:

| Field | Value |
|---|---|
| Filter | `eventType REGEXP "^IIS-Web-" AND ( uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" ) AND httpStatusCode IN (200, 500) AND NOT uriStem REGEXP "<EXECW>" AND NOT uriQuery REGEXP "<EXECW>" AND NOT uriStem REGEXP "<SECRETW>" AND NOT uriQuery REGEXP "<SECRETW>" <NOT_ALLOW>` |
| Aggregate / group by | `COUNT(*) >= 1` / `srcIpAddr, hostName, httpStatusCode` (2026-12-13: the status in the group-by, so a 500 answer is its own incident - a FINGERPRINT - and a 200 answer the VERIFY marker probe) |
| Time window | 300 s, sliding per source + host |
| Incident title | `AIA-08w Medium: injected page code answered $httpStatusCode on $hostName` |
| Incident attributes | **`srcIpAddr`**, `hostName`, `uriStem`, `httpStatusCode`, `httpUserAgent` |

A 200/500 to that shape means the host is **still vulnerable** (the marker probe compiled). Route the incident to the
server's **patch owner** as well as the SOC (add the patch owner to the 08w policy email, `aia_response_fortisiem.md`).
Requests that do carry exec or secret code are 05e1 / 03c1 (Medium), or 05 / 03c (High) once corroborated, instead. Authorized patch-verification tools that send
a benign marker belong in `AIA-Allowlist`.

### AIA-09 Medium: systematic probing, then a 200 on an exploit-like path

Derived from: ARTEX H3 / `artex_iis_hunt.py` cadence, with SPEC thresholds. Sub-category: Reconnaissance. T1595.

| Field | Value |
|---|---|
| SubPattern `Probe` | `eventType REGEXP "^IIS-Web-" AND httpStatusCode >= 400 AND httpStatusCode < 500 AND NOT uriStem REGEXP "<STATIC>" <NOT_ALLOW>`. Group by `srcIpAddr, hostName`. `COUNT(DISTINCT uriStem) >= 50` |
| SubPattern `Ok` | `eventType REGEXP "^IIS-Web-" AND httpStatusCode < 400 AND NOT uriStem REGEXP "<STATIC>" <NOT_ALLOW>`. Group by `srcIpAddr, hostName`. `COUNT(*) >= 13` |
| SubPattern `Hit` | `eventType REGEXP "^IIS-Web-" AND httpStatusCode = 200 AND NOT uriStem REGEXP "(?i)^/(default\.(aspx|asp|htm|html)|index\.(html?|php|aspx))?$" AND ( uriStem REGEXP "<EXPLOIT>" OR uriQuery REGEXP "<EXPLOIT>" OR uriStem REGEXP "(?i)\.(bak|old|orig|config|sql|zip|7z|rar|inc|mdb|pfx|key|env)$" OR uriQuery REGEXP "<EXECW>" OR uriQuery REGEXP "<CMDPARAM>" OR uriStem REGEXP "<CODE>" OR uriQuery REGEXP "<CODE>" )`. Group by `srcIpAddr, hostName` |
| Relationship | `( Probe AND NOT Ok ) FOLLOWED_BY Hit`, same `srcIpAddr` and same `hostName` (2026-12-13: the logging server) **[ASSUMPTION: AND NOT before FOLLOWED_BY]** |
| Time window | **300 s** (the whole probe and its follow-up inside five minutes), sliding per source + host **[ASSUMPTION: continuous evaluation; a sweep straddling a clock boundary is still one window - test lab atk51]** |
| Incident attributes | **`srcIpAddr`**, `hostName`, `uriStem` |

The follow-up 200 stays **required and must come after the sweep has completed** (reviews 2 and 3:
`FOLLOWED_BY` = `Probe` reaches its 50th distinct 4xx path **before** the Hit event, so a 200 that falls between
the first 4xx and the 50th never qualifies - test lab bn19: one 404, a 200, then 49 more 404s, no AIA-09; a 200 the client got before it started probing, e.g. an
ordinary page visit, never counts), and a 200 on the site root `/` or the default page never counts (tuning: the root page answers 200 to any query string, which lifted two commodity scanners to "likely").
Good follow-ups (review 1, exploit-like only): a backup/config/archive file, an exec- or command-shaped
request, an exploit shape or inline page code on a path other than `/`. **No longer** a follow-up: any ordinary
script page or upload-folder page answered 200 (a crawler that collected 50 404s and then visited `/news.aspx` used
to fire it).

**Approximation (documented, SPEC "Agent score"):**
- **80 % 4xx ratio:** `NOT Ok` (fewer than 13 non-4xx answers next to ≥ 50 distinct 4xx paths) is a fixed-count
  stand-in: exact at 50 probes, stricter above. A shared proxy or busy crawler that gets many 200s never qualifies.
- **Burst cadence (low gap variance within bursts):** not expressible (no gap arithmetic). 50 paths in 300 s implies a
  mean gap ≤ 6 s, nothing more.
- Because of that, **AIA-09 on FortiSIEM is notify-only: it never carries the `[R]` block** (`aia_response_fortisiem.md`),
  and the score report marks it "approximate". The exact AIA-09 (ratio, burst variance, follow-up) runs in the
  analyzer / LogScale.

### AIA-12 Medium: internal server talks to LLM APIs / resellers

Derived from: ARTEX H5. Sub-category: Command and Control. T1071.

| Field | Value |
|---|---|
| Filter | `( ( eventType REGEXP "^FortiGate-(traffic|webfilter|dns)" AND ( destName REGEXP "<LLMDOMAIN>" OR infoURL REGEXP "<LLMDOMAIN>" ) ) OR ( eventType = "Win-Sysmon-22-DNS-Query" AND destName REGEXP "<LLMDOMAIN>" ) ) AND srcIpAddr IN Group:AIA-Servers` **[ASSUMPTION: attributes, event types, group syntax]** |
| Aggregate / group by | `COUNT(*) >= 1` / `srcIpAddr` |
| Time window | 3600 s, sliding per host (the source is the internal server itself) |
| Incident attributes | `srcIpAddr` (the internal server: **never send this to the block remediation**), `destName` |

`AIA-Servers` = the union of the class A–D groups. Exclude sanctioned AI-using servers.

### AIA-14 Medium: the server conducts internal network / identity reconnaissance (step NETRECON)

New 2026-12-13 (design addition; SPEC "Host kill chain + per-host windows", steps table). Sub-category: Discovery.
T1046, T1018, T1087.002, T1110.003. Severity 6, rule set `AIA-Step`, **notification only**: the source is our own server,
so **never `[R]` / `[D]`** and never a remediation; host action only through AIA-SEQ. Every rule carries `aiaStep` =
`NETRECON`. Exclusions on every rule: `<NETEXEMPT>` = `NOT hostName IN Group:AIA-NetRecon-Exempt AND NOT srcIpAddr IN
Group:AIA-Allowlist`, where `AIA-NetRecon-Exempt` (CMDB) holds the district's scanners, monitoring / backup / management
servers, SCCM / Intune servers and the domain controllers (their own replication). `<INTERNAL>` = `destIpAddr IN
Group:AIA-Internal-Nets`.

| Rule | Filter | Aggregate / group by | Window |
|---|---|---|---|
| `AIA-14c Medium: web worker ran network / AD reconnaissance [step=NETRECON]` | `<PROC> AND <STEP:NETRECON> AND <LINEAGE>` (the command form; endpoint) | `COUNT(*) >= 1` / `hostName, command` | 120 s, sliding per host |
| `AIA-14s Medium: server connects to many internal hosts (endpoint) [step=NETRECON]` | `eventType = "Win-Sysmon-3-Network-Connect" AND <INTERNAL> AND <NETEXEMPT>` (outbound, `Initiated = true`) | **`COUNT(DISTINCT destIpAddr) >= 20`** / `hostName` | 300 s, sliding per host |
| `AIA-14p Medium: server probes many ports on one internal host (endpoint) [step=NETRECON]` | the 14s filter | **`COUNT(DISTINCT destIpPort) >= 15`** / `hostName, destIpAddr` | 300 s, sliding per host |
| `AIA-14l Medium: LDAP burst from a child of the web worker [step=NETRECON]` | SubPattern `Shell` = `<PROC> AND <LINEAGE>`; SubPattern `Ldap` = the 14s filter `AND destIpPort IN (389, 636, 3268, 3269)`; `Shell FOLLOWED_BY Ldap`, `Shell.hostName = Ldap.hostName AND Shell.procGuid = Ldap.procGuid` (Sysmon ProcessGuid **[ASSUMPTION: on event 3]**); the worker's **own** LDAP binds are application behaviour and never count | **`COUNT(*) >= 30`** (Ldap) / `hostName` | 300 s, sliding per host |
| `AIA-14f Medium: server scans internal hosts (FortiGate east-west) [step=NETRECON]` | `eventType REGEXP "^(FortiGate-traffic|PAN-OS-TRAFFIC)" AND srcIpAddr IN Group:AIA-Servers AND <INTERNAL> AND <NETEXEMPT>` (the server is the **source**; `hostName` = the CMDB device of `srcIpAddr`, exactly one, else no incident) | **`COUNT(DISTINCT destIpAddr) >= 20`** / `srcIpAddr` (or **`COUNT(DISTINCT destIpPort) >= 15`** / `srcIpAddr, destIpAddr`, copy `AIA-14fp`) | 300 s, sliding per host |
| `AIA-14a Medium: authentication spray from a server [step=NETRECON]` | `eventType IN ("Win-Security-4625", "Win-Security-4771") AND <NETEXEMPT>` on the DC's Security log; the **source** = `srcIpAddr` (4625 `IpAddress` / `WorkstationName`, 4771 client address with `::ffff:` unwrapped) resolved to exactly one CMDB device (`hostName` of the incident) | **`COUNT(DISTINCT user) >= 10`** / `srcIpAddr` | **600 s**, sliding per host |

Evidence class: 14c / 14s / 14p / 14l endpoint (Sysmon), 14f network (firewall), 14a auth log: only the endpoint forms
are an EDR step for AIA-SEQ. Web servers should rarely trip it: a web application talking to its database and DC
reaches two destinations and a few ports (test lab bn34), and the backup / management servers sit in
`AIA-NetRecon-Exempt` (bn33). Tune by adding the district's own scanners there, never by raising the thresholds per host.

## Low confidence (severity 3)

| Rule | Filter | Aggregate / group by | Window | Derived from |
|---|---|---|---|---|
| `AIA-10 Low: LLM endpoint probing` | `eventType REGEXP "^IIS-Web-" AND uriStem REGEXP "<LLMPATH>" <NOT_ALLOW>` | `COUNT(*) >= 1` / `srcIpAddr, hostName` | 300 s | ARTEX H1 |
| `AIA-11 Low: known agentic infrastructure at the edge (inbound)` | `srcIpAddr IN Group:AIA-Agentic-Infrastructure <NOT_ALLOW>` (any firewall / IIS event type) | `COUNT(*) >= 1` / `srcIpAddr, destIpAddr` | 300 s | ARTEX H6, NemesIIS FortiSIEM hunt 8 |
| `AIA-11n Low: non-server host contacts known agentic infrastructure` | `eventType REGEXP "^(FortiGate-traffic|FortiGate-webfilter|PAN-OS-TRAFFIC)" AND destIpAddr IN Group:AIA-Agentic-Infrastructure AND NOT srcIpAddr IN Group:AIA-Servers` | `COUNT(*) >= 1` / `srcIpAddr, destIpAddr` | 300 s | SPEC AIA-11 "non-server"; review 1 |

`AIA-11o Medium: server connects out to known agentic infrastructure` (severity 6, added 2026-12-12, tuning): filter `eventType REGEXP "^(FortiGate-traffic|FortiGate-webfilter|PAN-OS-TRAFFIC)" AND srcIpAddr IN
Group:AIA-Servers AND destIpAddr IN Group:AIA-Agentic-Infrastructure`, `COUNT(*) >= 1` / `srcIpAddr, destIpAddr`,
300 s sliding per server (`srcIpAddr` is the server: the host key), attributes `srcIpAddr` (your server), **`destIpAddr`** (the listed host), `destName`, `action`. A server opening a
connection to listed infrastructure is a download cradle or a callback, not edge noise: in observed intrusions it was the
web shell's download from a listed host. Response: block the **destination** at the FortiGate + notify (see
`aia_response_fortisiem.md` § 2, "Block destination"); never block `srcIpAddr` (your own server). **Review 3:**
only the copy `AIA-11o [block]` carries `[D]`; it adds `<PUBLIC>` on `destIpAddr` (the same `AIA-Non-Public`
check) `AND NOT destIpAddr IN Group:AIA-Internal-Nets AND NOT destIpAddr IN Group:AIA-Proxies AND NOT destIpAddr IN
Group:AIA-Allowlist` **AND `<ONECLASS>` on `srcIpAddr`** (review 7: the server address is exactly one class A-D,
see Conventions) and groups by `srcIpAddr, destIpAddr` (exactly one destination and one server per incident);
the server's class (and conflict) is resolved by the notification policy, and a class A server gets the
human-release block only. Class E sources
stay at AIA-11 Low (`AIA-Servers` = A-D only). **`AIA-Servers` holds only devices with a positive class A–D
membership** (review 1): untagged = B is a *response* default (the B notification policies), never a reason to
treat an unknown host as a server here. An unlisted workstation reaching listed infrastructure is `AIA-11n` (Low):
its `srcIpAddr` is your own host, so it never gets the `[R]` block. Every list hit should carry the list's age and attribution: keep the
feed name in the group description and quote it in the incident.

`AIA-Agentic-Infrastructure` is a **Resources → Malware IPs** group fed from published feeds (FortiSIEM can update a
malware-IP group from a URL on a schedule: point it at the ARTEX threat-feed text file and the NemesIIS
`blocklist_ip.txt`). **[ASSUMPTION]** about URL-import support on your version.

**Inbound AIA-11 (Low) is never blockable** (review 3): it has no `[block]` copy and is in no action rule set.

`AIA-11+ High (optional)`: `SP1 = AIA-11 filter` AND `SP2 = AIA-01/03/04 process or file filters`, with `SP1.destIpAddr
= SP2.hostIpAddr`, window 1800 s, severity 9. **[ASSUMPTION]** about the `hostIpAddr` attribute on Sysmon events. The
score covers the same pairing if this can't be built.

## Boosters (severity 1, no notification policy: they feed the score only)

| Rule | Filter | Aggregate / group by | Window |
|---|---|---|---|
| `AIA-13 Booster: agent user agent on exploit-like path` | `eventType REGEXP "^IIS-Web-" AND httpUserAgent REGEXP "<AGENTUA>" AND ( uriStem REGEXP "<EXPLOIT>" OR uriStem REGEXP "<SCRIPTPAGE>" OR uriStem REGEXP "<LLMPATH>" ) <NOT_ALLOW>` | `COUNT(*) >= 1` / `srcIpAddr` | 300 s |
| `AIA-T Booster: agent tempo` | `eventType REGEXP "^IIS-Web-" AND NOT uriStem REGEXP "<STATIC>" <NOT_ALLOW>` | `COUNT(*) >= 5` / `srcIpAddr` | 15 s |

`AIA-T` excludes static assets, because a browser fetches 30 of those in a second. It is still noisy on busy sites,
which is why it never notifies. Minimum **5 events** (was 10, tuning): safe because the score no
longer adds it when AIA-07 is the only core behaviour (below).

---

## Agent score (SPEC weights; per source IP and per host; 30 min)

FortiSIEM can't sum per-rule weights natively: a rule aggregates events, not weights. The score is therefore built two
ways.

### 1. Score rules over incident events (the bands as rule combinations)

With H = distinct AIA High rules (40: since 2026-12-13 AIA-SEQ, AIA-03a/03c and AIA-05 High), M = Medium (20: incl. the
step signals AIA-01/02x/04/06), L = Low (5), T = `AIA-T` (15), U = `AIA-13` (5).
**Rule: T counts only when a core behaviour other than AIA-07 is present.**
AIA-07 already requires tempo; adding T on top put every commodity exploit scanner at 35. So T appears below only
next to H, or next to an M sub-pattern that excludes AIA-07 (`M7` = M without 07). AIA-11o is Medium, AIA-11 inbound
is Low.

| Rule (severity) | Relationship of sub-patterns on incident events, grouped by `srcIpAddr, hostName` (copy B: by `hostName`; 2026-12-13: a source's incidents on two servers never add up), window 1800 s sliding per source + host | Score it guarantees |
|---|---|---|
| `AIA-SCORE-60a Likely` (9) | `H` with `COUNT(DISTINCT ruleName) >= 2` | ≥ 80 |
| `AIA-SCORE-60b Likely` (9) | `H AND M` | ≥ 60 |
| `AIA-SCORE-60c Likely` (9) | `M` with `COUNT(DISTINCT ruleName) >= 3` | ≥ 60 |
| `AIA-SCORE-60d Likely` (9) | `H AND T AND (U OR L)` | ≥ 60 (H is never AIA-07, so T is allowed) |
| `AIA-SCORE-30a Activity` (6) | `M` with `COUNT(DISTINCT ruleName) >= 2` | ≥ 40 |
| `AIA-SCORE-30b Activity` (6) | `M7 AND T` (**not** `M AND T`: AIA-07 + tempo alone stays at 20) | ≥ 35 |
| `AIA-SCORE-30c Activity` (6) | `M AND L` with L `COUNT(DISTINCT ruleName) >= 2` | ≥ 30 |

Sub-pattern filters (**[ASSUMPTION]** incident-event form):

```
H: phEventCategory = 1 AND ruleName REGEXP "^AIA-(0[35]\w*|SEQ) High"
M: phEventCategory = 1 AND ruleName REGEXP "^AIA-(01g?|02[kvrdxpi]|03c1|04\w*|05\w*1|05a-ips|06s?|07|08|09|11o|12)\w* Medium"
M7: phEventCategory = 1 AND ruleName REGEXP "^AIA-(01g?|02[kvrdxpi]|03c1|04\w*|05\w*1|05a-ips|06s?|08|09|11o|12)\w* Medium"
L: phEventCategory = 1 AND ruleName REGEXP "^AIA-1[01]n? Low"
T: phEventCategory = 1 AND ruleName = "AIA-T Booster: agent tempo"
U: phEventCategory = 1 AND ruleName REGEXP "^AIA-13 Booster"
```

`AIA-07a`, `07b` and `07c` are one behaviour (AIA-07): a source that fires two of them is over-counted by 20 in 30a/60c;
the score report counts AIA-07 once. These cover every combination the SPEC weights can produce except rare tails (for example H + 4 × L = 60, or
M + M + T + U = 60, which is reported as "activity" by 30a). Incidents from process rules carry `hostName` only, and
IIS / firewall rules carry `srcIpAddr` and `hostName`, so the **by-host** copy sees both kinds and the **by-IP** copy
sees web and firewall only. **The score rules never get a remediation action** (SPEC: the score never contains).

### 2. Score report (exact arithmetic, for T3)

**Analytics → Search** on incidents, last 30 minutes (save it as a report and schedule it every 30 min, emailed to the
SOC):

```
Filter:   phEventCategory = 1 AND ruleName REGEXP "^AIA-"
Group by: srcIpAddr          (second report: hostName)
Display:  srcIpAddr, COUNT(DISTINCT ruleName), and one COUNT(DISTINCT ruleName) column per confidence using
          Evaluated fields [ASSUMPTION: available in your version], or export CSV
```

The analyst computes 40·H + 20·M + 5·L + 15·T + 5·U from the distinct-rule counts, **leaving out T when AIA-07 is the
only H/M rule** for that source, and counting **each behaviour once at its highest confidence** (review 1: a
corroborated `AIA-05 High` arrives with its single-request `AIA-05e1 Medium` twin, and the AIA-02 step rules are
one behaviour). The score rules above count rule names and can over-count those pairs (60b on a corroborated web
shell alone): acceptable for a band that never contains. **AIA-09 is an approximation here** (see AIA-09): mark it
in the report; it never drives a block. The same arithmetic is automated in
`../../crowdstrike/aia_logscale.md` and, where it is built, in the open-source analyzer (`../../analyzer/`), for comparison.
