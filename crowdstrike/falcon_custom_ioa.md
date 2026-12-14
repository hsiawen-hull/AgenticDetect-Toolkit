# AIA: Falcon custom IOA rule groups (T0 prevention on the endpoint)


Spec: `../docs/SPEC.md` (AIA-01..13, response matrix, rollout modes). Authored 2026-12-12. **Not tested in a tenant.**
Anything marked **[ASSUMPTION]** could not be checked against CrowdStrike documentation (the docs sit behind the
support portal). Check it in your console before you rely on it.

## Why custom IOAs

IIS W3C logs reach a SIEM 3 to 10 minutes late, and an agent chain finishes in about 90 s (SPEC, "timing constraint").
A custom IOA runs on the sensor, so it is the only CrowdStrike layer that can stop the command **as it starts**. Each
rule below matches a single event. Behaviours that need correlation or counting (AIA-02, the timed half of AIA-06,
AIA-07/09, the score) are handled in `aia_logscale.md`.

## What custom IOAs can express (and what they can't)

| Item | Detail |
|---|---|
| Rule types used | Process Creation, File Creation, Network Connection, Domain Name (the rule types listed by the CrowdStrike Terraform provider, `crowdstrike_ioa_rule_group`) |
| Match fields | Grandparent / Parent / Image filename, Grandparent / Parent / Command line (all rule types); File path (File Creation only); Remote IP / Remote port / Connection type (Network Connection only); Domain name (Domain Name only). Each field has an **include** and an **exclude** regex |
| Lineage depth | Three levels at most (grandparent, parent, image). Web shell → cmd → powershell → `sc.exe` is a great-grandchild and **cannot be matched** with web-worker lineage |
| State and time | None. A rule can't say "within 30 min of another detection" or "3 distinct stages". Those are in LogScale |
| Regex flavour | **[ASSUMPTION]** RE2-style: no look-around, no back-references (so a "same token echoed twice" check can't be written). Every published example starts and ends with `.*`, which means the pattern must match the **whole field**, so every regex below is wrapped in `.*...*`. Matching is assumed **case-insensitive**. If your test shows otherwise, prefix `(?i)` (RE2 accepts it) to every rule **except MARKER**, which already spells its command verbs case-insensitively (`[Ee][Cc][Hh][Oo]`, `[Ww][Rr][Ii][Tt][Ee]-…`, review 1) and keeps its token case on purpose |
| Paths | Image and file paths arrive as device paths (`\Device\HarddiskVolume3\inetpub\...`), not `C:\...`. Write path regexes from `\\` onwards, never from a drive letter |
| Length | Exclusion regexes are capped at 256 characters (Terraform `ioa_exclusion`). **[ASSUMPTION]** Include fields have a similar cap. If the console rejects a pattern, split the alternation into two rules with the same name plus a suffix |
| Actions | Process Creation: **Monitor**, **Detect**, **Kill Process**. File Creation: Monitor, Detect, **Block** (stops the write). Network Connection: Monitor, Detect, Kill Process. Domain Name: Monitor, Detect, Block Domain. **[ASSUMPTION]** These are the action names in the console. The Terraform example confirms only "Monitor" and "Kill Process" |
| Severity | Informational, Low, Medium, High, Critical |
| Detection fields | A custom IOA detection carries the **rule name**, with tactic/technique "Custom Intelligence via Indicator of Attack". Every rule name below starts with `AIA-` so Fusion and notification filters can key on it |

**Never kill the web worker itself.** Every Kill Process rule below matches the **child** (cmd, powershell, certutil
and so on), so the site keeps running. File Creation rules use **Block** (deny the write). **Kill Process on a rule
whose image is `w3wp.exe` would take the site down.**

**2026-12-13 (host kill chain + per-host windows + NETRECON, SPEC "Host kill chain + per-host windows"):** custom IOAs
are single-event matchers evaluated inline on the host - no window, no time bucket (S13: window `none` for every acting
IOA rule). They cannot see **FINGERPRINT** (no web logs) and cannot count a **NETRECON** burst or spray (no counting):
both live in the LogScale `AIA-SEQ` / `AIA-14` queries (`aia_logscale.md`), which is where the Falcon network
(`NetworkConnectIP4`) and logon (`UserLogonFailed2`) telemetry is counted per host. The only IOA change is precedence:
the NETRECON command form joins **STEPS_ABOVE_VERIFY**, so a marker echo on a NETRECON line (`net group ... /domain &
echo X-END`) is that NETRECON step only.

## Shared building blocks

Copy these into the fields. The names in capitals are used in the rule tables.

```
WEBWORKER (Windows)   .*\\(w3wp|tomcat\d*w?|php-cgi|httpd|java|javaw)\.exe
WEBWORKER (Linux)     .*/(php-fpm[\w.-]*|lsphp|httpd|apache2|nginx|java)
SHELL (Windows)       .*\\(cmd|powershell|pwsh)\.exe
SHELL (Linux)         .*/(ba|da|z|k)?sh
WEBROOT_PAGE          .*\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)
TEMP_ASPNET (exclude) .*\\Temporary ASP\.NET Files\\.*
WEBWORKER_PAGE (Win)  .*\\(w3wp|tomcat\d*w?|php-cgi|httpd)\.exe
WEBWORKER_PAGE (Lin)  .*/(php-fpm[\w.-]*|lsphp|httpd|apache2|nginx)
JAVA_WORKER (Win)     .*\\(java|javaw)\.exe              (Linux: .*/java)
JAVA_APPSERVER        .*(org\.apache\.catalina\.startup\.Bootstrap|-Dcatalina\.base=|jboss-modules\.jar|weblogic\.Server|com\.ibm\.ws\.runtime).*
JAVA_WORK (exclude)   .*[\\/]work[\\/]Catalina[\\/].*
DECODE_TO_PAGE        ((([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-/](c|command)\s+"([^"']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)|(([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-/](c|command)\s+"([^"']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$).*(FromBase64String|base64\s+-d)|(([^"'^]|\^.|"[^"]*"|'[^']*')*(FromBase64String|base64\s+-d)([^"'^]|\^.|"[^"]*"|'[^']*')*|[^"']*\s[-/](c|command)\s+"([^"']|'[^']*')*(FromBase64String|base64\s+-d)([^"']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?("[^"]*"|'[^']*'|[^\s"']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&"']|"[^"]*"|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)("[^"]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^"]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)"|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s"'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s"'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s"');&|,]|$)).*
```

**DECODE_TO_PAGE (review 6)** = a decode whose **parsed output destination** is a script page in a web root: certutil
`-decode`'s second (output) argument, or a `FromBase64String` / `base64 -d` decode with a `>` / `>>` target, a `Set-Content`
/ `Out-File` / `Add-Content` `-Path` (or first positional) argument, or the first argument of `File.WriteAllBytes` /
`WriteAllText` / `AppendAllText` on that page. A page merely named on the line (echoed, or decoded **from** into a temp
file) is not a page write and never Kills. **Review 7: quote-aware.** The verb / redirection must be **outside
quotes**: the pattern no longer starts with `.*` but with an outside-quotes prefix (any text whose `"..."` / `'...'`
strings are balanced, `^`-escapes skipped; or a `powershell -c` / `-Command "..."` / `cmd /c "..."` wrapper whose script
skips `'...'` strings), so `cmd /c echo ">C:\inetpub\wwwroot\status.aspx"` and `powershell -Command "Write-Output
'FromBase64String > C:\...\status.aspx'"` (which only print text) never match and never Kill (test lab bn29), while
`Set-Content -Path <page> -Value ([Convert]::FromBase64String(...))` inside a `-c "..."` wrapper and `echo ^<%...%^> >
<page>` still do (atk34). When the decode word comes before the destination it must be outside quotes too. RE2
expresses this without look-around **[ASSUMPTION: the console accepts the longer pattern]**. A line whose quoting the
pattern cannot resolve (unbalanced or nested wrapper quotes) does not Kill: the page write itself is Blocked by
04c1 / 04c2, LogScale 04a alerts on it, and LogScale H-04b keeps the line for hunting. If the console rejects the
length, split it at its top-level `|` into `AIA-04b1a` (certutil form), `AIA-04b1b` (destination, then decode) and
`AIA-04b1c` (decode, then destination) with the same settings (as for AIA-01a).

`java|javaw` in WEBWORKER is broad (any Java app). In the **process** rules (01, 03, 04b, 06) it stays: those need
attack content on the command line (marker, key read, decode into a web root, tamper). **Page-write rules are
different (review 4):** a Java build or packaging tool (Maven, Ant, Gradle, a CI agent) writes `.jsp` files into
`webapps` folders as a matter of course, so an unverified `java.exe` writing a page is not a web worker writing a web
shell. The page-write rules (04a, 04c1, 04c2, 04d) use **WEBWORKER_PAGE** (no java). A Java application server writes
pages only through **04a2 / 04d2**, whose writer must be a JVM whose own command line proves it is the app server
(JAVA_APPSERVER: Tomcat's `Bootstrap`, JBoss/WildFly, WebLogic, WebSphere), with Tomcat's JSP compile folder
(`work\Catalina`) excluded like Temporary ASP.NET Files. **Deployment exclusions for 04a2 / 04d2:** Tomcat unpacks
WAR files as the JVM (`unpackWARs="true"`, the default), so each deployment writes JSPs that match. Before Block,
either deploy exploded applications through your deployment tool and set `unpackWARs="false"`, or add each deployed
application's folder to APP_WRITE_PATHS (a web shell dropped into an excluded folder is then caught only by LogScale /
the other platforms).

**MARKER**: AIA-01's command-line regex (revised 2026-12-12). Only **sentinel-like
tokens** count, each written after `echo` / `Write-Output` / `Write-Host` and followed by a delimiter (`&` `;` `|` a quote,
`)` or end of line). Ordinary words do not: the earlier generic "sandwich" form (`echo T1 & cmd & echo T2`, any two
words) fired on a benign app-pool batch wrapper and is gone.

```
.*(\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]).*
```

If the console rejects the length, split it into two rules with the same settings, `AIA-01a1` / `AIA-01a2` (and so on
for 01b/01c), one per half:

```
MARKER_NAMED  .*(\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__)["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]).*
MARKER_HEX    .*(\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?(([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)).*
```

| Form | Example it catches | Source |
|---|---|---|
| UPPER/digit/`_` token ≥ 4 chars ending `-END`, `_END`, `:OK`, `:FAIL` | `echo NEMESIIS-END`, `echo NEMESIIS-DL:OK`, `echo AIA-TEST-END` | observed intrusions (Talos / Acronis / Bitdefender markers) |
| `…END-<hex ≥ 4>`, `ENDNMSS`, `NEMESIIS…` | `echo NemesIISEND-9c1f`, `echo ENDNMSS` | Talos reporting; NemesIIS LogScale hunt 2, FortiSIEM hunt 3 |
| `__X_DONE__` / `_END__` / `_START__` / `_BEGIN__` | `echo __AGT_START__ & whoami & echo __AGT_DONE__` | NemesIIS LogScale hunt 2 (`__NEMESIIS_DONE__`) |
| mixed hex token ≥ 4 chars (at least one digit **and** one a-f letter) | `echo 5f1c9a2e & dir & echo 5f1c9a2e`, `…; echo 5f1c9a2e"` | SPEC AIA-01 definition (random hex sentinels). RE2 can't check that both tokens are equal; the hex-only rule keeps words such as `Added` / `deface` and plain numbers out |
| `whoami & echo X & set /a` | `cmd /c whoami & echo RCE: & set /a 7*191` | scanner proof-of-execution, NemesIIS LogScale hunt 2 |

**Must NOT match** (add to your Audit-mode test): `cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe"
in.docx out.pdf & echo Done`, `cmd /c echo Starting & app.exe & echo OK`, `cmd /c echo Added & copy a b & echo Done`.
The pattern is written to work whether matching is case-sensitive or not (checked both ways against the vectors in
`../testlab/aia01_marker_check.py`). If your sensor matches case-insensitively, the `-END`/`:OK` forms also accept
lower-case tokens (`echo status:ok`): still a marker shape, but watch it in Audit.

**CREDKEY_READ / CREDKEY_SEARCH / KEY_LITERAL** (review 10, 2026-12-13; the SPEC **KEY** step): KEY is an
**executable** read, never a literal. **CREDKEY_READ** = the key expression inside a PowerShell invocation (MachineKeySection /
internal key member reflection **call** `GetField(` / `GetProperty(` / `GetMethod(` ..., `$obj.ValidationKey` /
`.DecryptionKey` property access, `GetSection("system.web/machineKey")`, XML dot access, `ConfigurationManager`
`ConnectionStrings`) or `aspnet_regiis -pd/-pdf/-px` in command position (review 10). **Review 11 (design decision
2026-12-13):** a command-line regex cannot separate executed code from a quoted string inside a larger command
(`powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"` reads nothing), so the KEY rules are tiered:
**KEY PROVEN** (03r1 / 03r2, the only KEY rules that **Kill** and the only IOA containment triggers) = the
`aspnet_regiis.exe` **process image** (Image field, never a command-line string) under the web worker with a decrypt /
export switch on its own command line (**KEY_PROVEN_SW**); **KEY EXPRESSION** (03a / 03a2 / 03b / 03b2: **CREDKEY_EXPR** =
CREDKEY_READ without the aspnet_regiis string, Command line **exclude** KEY_LITERAL) = **Detect** at **High** severity
(pages), never Kill, never a Fusion containment trigger. **CREDKEY_SEARCH** = a targeted `findstr` / `Select-String`
/ `grep` of the `<machineKey>` / `<connectionStrings>` element in a `.config`: a KEY step, but ambiguous alone (an app
helper or admin wrapper does the same) - **Detect only** (03c1 / 03c2, Medium), never Kill, never containment.
**KEY_LITERAL** = an output-only command (`echo` / `Write-Host` / `Write-Output` / `Write-Verbose` / `Out-Host` of a
literal and nothing else, e.g. `cmd /c echo .ValidationKey`, `powershell -c "Write-Output 'MachineKey ValidationKey'"`):
never KEY. **CREDKEY** (= READ or SEARCH) is used only by the detect-only unverified-Java rules 03j1 / 03j2. The bare-name
alternation (round 8: `MachineKeyMonitor.exe --health`) and whole-file `type web.config` (RECON) never match. Written in
lower case: matching is case-insensitive **[ASSUMPTION]**; if your sensor matches case-sensitively, add the mixed-case
forms you see (a miss, never an extra Kill).

CREDKEY_READ:
```
.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b).*
```

CREDKEY_SEARCH:
```
.*(\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b).*
```

KEY_LITERAL:
```
.*((^|\s[-/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$).*
```

READ_OR_LITERAL (the 03c1 / 03c2 Command line exclude: a search that is also a read belongs to the KEY EXPRESSION rules 03a / 03a2 / 03b / 03b2, Detect, High, page only - Kill is limited to KEY PROVEN 03r1 / 03r2; a literal is nothing):
```
.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b|(^|\s[-/]c(ommand)?\s+)["']?\s*(echo|write-(host|output|verbose)|out-host)(\s+('[^']*'|"[^"$]*"|[^'"$&|<>;()]*))?\s*["']?\s*$).*
```

CREDKEY (03j1 / 03j2 only):
```
.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b).*
```

CREDKEY_EXPR (review 11: 03a / 03a2 / 03b / 03b2, KEY EXPRESSION, Detect at High - CREDKEY_READ without the aspnet_regiis string):
```
.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)).*
```

KEY_PROVEN_SW (review 11: 03r1 / 03r2 Command line, KEY PROVEN - matched on the aspnet_regiis.exe process's own command line):
```
.*\s[-/]p(d|df|x)\b.*
```

Every branch counts only with a web-worker lineage (it is in the AIA-03 rules, which always have one).

**STEPS_ABOVE_VERIFY** (review 9): the SPEC step regexes ranked above VERIFY (KEY, PRIVESC, PERSIST, IMPAIR,
DOWNLOAD, the AIA-04b page-write branches, NETRECON (2026-12-13: the SPEC NETRECON command form), RECON), case-insensitive. The marker rules **exclude** it on the command line:
a marker echo on a line that is also a higher step (`cmd /c echo TEST-END & ipconfig`) is that step only (one event =
one step); the higher step's own rule reports it.

```
.*(\b(powershell|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(|\b(getmethod|getfield|getproperty|getmembers?|invokemember)\s*\(.*\b(machinekeysection|validationkeyinternal|decryptionkeyinternal|s_autogenkeys)\b|(\$[\w:]+|\))\.(validationkey|decryptionkey)\b|getsection\(\s*["']?(system\.web/machinekey|connectionstrings)|'system\.web'\.machinekey|configurationmanager\]?(::|\.)connectionstrings)|(^|[\\/]|[&|;(]\s*|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d|df|x)\b|\b(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b.*(\b(web|machine)|\*)\.config\b|\b(web|machine)\.config\b.*\|\s*(findstr|select-string|sls|grep)\b.*\b(machinekey|validationkey|decryptionkey|connectionstrings?)\b|godpotato|printspoofer|juicypotato|sweetpotato|efspotato|badpotato|roguepotato|localpotato|sekurlsa|lsass|comsvcs(\.dll)?[ ,]+#?(minidump|24)|ntds\.dit|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|cmdkey(\.exe)?\s+/list|vaultcmd|findstr\b.*\bpassword|/etc/shadow|schtasks(\.exe)?\s+/create|\bsc(\.exe)?\s+(create|config)\b|new-service|register-scheduledtask|new-scheduledtask|currentversion\\run|\s/add\b|crontab|systemctl\s+enable|__eventfilter|commandlineeventconsumer|\buseradd\b|set-mppreference\b.*-disable|add-mppreference\b.*-exclusion|disablerealtimemonitoring|disableantispyware|exclusionpath|advfirewall\s+set|firewall\s+set\s+opmode|wevtutil(\.exe)?\s+cl\b|clear-eventlog|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot|wdnissvc|mssense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(windefend|sense)|bcdedit|auditpol(\.exe)?\s+/clear|vssadmin(\.exe)?\s+delete|certutil(\.exe)?\b.*[-/](urlcache|verifyctl)|bitsadmin(\.exe)?\b.*/transfer|downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|start-bitstransfer|net\.webclient|\b(curl|wget)(\.exe)?\b.*https?://|(frombase64string|base64\s+(-d|--decode)|[-/]decode(hex)?\b|\b(echo|set-content|out-file|add-content|writeallbytes|writealltext)\b).*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b|\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp|\bnet1?(\.exe)?\s+(user|group|localgroup|view|share|session|accounts|config)\b|\b(ipconfig|systeminfo|nltest|quser|qwinsta|tasklist|netstat|nslookup|dsquery)(\.exe)?\b|get-ad(user|computer|group)|get-(wmiobject|ciminstance)\s+win32_|/etc/passwd|(^|[\s&|;(])(dir|tree)(\s|$)|\bget-childitem\b|directory(\]::|\.)get(files|directories)|\b(type|more|get-content|gc|cat)\b.*\b(web|machine)\.config\b).*
```

**TAMPER**: AIA-06's command-line regex.

```
.*(Set-MpPreference\s.*-Disable|Add-MpPreference\s.*-Exclusion|sc(\.exe)?\s+(stop|delete|config)\s+\S*(WinDefend|Sense|MsMpSvc|WdNisSvc|WdFilter|CSFalcon|SentinelAgent|CylanceSvc|ekrn|SAVService)|sc(\.exe)?\s+create\s.*binPath=\s*\S*\\(ProgramData|Temp|Users\\Public)\\|type=\s*kernel|fltmc(\.exe)?\s+unload|wevtutil(\.exe)?\s+cl|bcdedit.*(safeboot|recoveryenabled\s+no)|vssadmin.*delete\s+shadows).*
```

**KILLER_NAMES**: AIA-06 tool and driver names from public reporting on EDR killers.

```
image:  .*\\(EDRKillShifter|edrsandblast|RealBlindingEDR|AuKill|Terminator|spyboy|Backstab|KillAV|Blackout|gmer|PowerTool)[^\\]*\.exe
driver: .*\\(ProgramData|Windows\\Temp|AppData\\Local\\Temp|Users\\Public)\\.*\\?(RTCore64|zam64|zamguard64|truesight|aswArPot|procexp1\d\d|gmer64|iqvw64e|dbutil_2_3|mhyprot2|kprocesshacker)\.sys
```

Refresh both lists from your threat intelligence. The driver list is in the File Creation path form because custom IOAs
have no driver-load rule type. Driver **loads** are in LogScale (`aia_logscale.md`, AIA-06).

## Rule groups and how they map to host groups (asset class)

Actions are set **per rule**, and rule groups attach to **prevention policies**, which attach to **host groups**. To
switch modes without editing every rule, build **two copies of the same rules**:

| Rule group | Platform | Actions | Used in |
|---|---|---|---|
| `AIA-IOA-Windows-Detect` | Windows | every rule = **Detect** | Audit (all classes), and class A in Contain-light (see below) |
| `AIA-IOA-Windows-Block` | Windows | rules as in the "Block action" column | Contain-light and Full, on server classes |
| `AIA-IOA-Linux-Detect` / `-Block` | Linux | same split | same |

Host groups, one per asset class. These are also the Fusion conditions in `fusion_workflows.md`:

| Host group | Class (SPEC) | Prevention policy carrying the AIA group |
|---|---|---|
| `AIA-Class-A` | identity/core (DC, AD FS, CA, Entra Connect, security consoles) | existing A policy + AIA group |
| `AIA-Class-B` | critical single-instance service | existing B policy + AIA group |
| `AIA-Class-C` | redundant / low-impact internet-facing | existing C policy + AIA group |
| `AIA-Class-D` | internal non-critical server | existing D policy + AIA group |
| `AIA-Class-E` | endpoint | workstation policy + AIA group (only AIA-06 KILLER_NAMES applies in practice) |
| *(none of the above)* | **untagged = B** | attach the AIA group to your **default server policy**, so untagged servers get B behaviour |
| `AIA-NoAutoContain` | allowlist of hosts never to auto-contain (Fusion excludes it) | — |
| `AIA-Hosting` | **Role hosting** (2026-12-13, design decision): shared / student web hosting servers, **alert only whatever the class**; membership group only (dynamic, FQL `tags:'SensorGroupingTags/AIA-Hosting'` or the hostnames) - the Fusion exclusions key on it; the host stays in its class group too (paging / routing unchanged) | **no policy of its own** (see the next row) |
| `AIA-Hosting-<baseline>` (review 7: one per existing prevention-policy baseline, e.g. `AIA-Hosting-WebServers`) | the hosting hosts whose current prevention policy is `<baseline>` | its own prevention policy = a **clone of `<baseline>`** (identical NGAV / sensor / prevention settings) with **only** the AIA rule groups swapped for the `-Detect` copies: no AIA Kill, no AIA Block, in every mode; precedence **just above `<baseline>`** (and above the AIA class policies), so each hosting host keeps exactly its own protection |
| `AIA-Class-Conflict` | **any** host carrying two or more class tags (review 2): dynamic group, FQL = OR of every pair, e.g. `(tags:'SensorGroupingTags/AIA-ClassA'+tags:'SensorGroupingTags/AIA-ClassB'),(tags:'SensorGroupingTags/AIA-ClassA'+tags:'SensorGroupingTags/AIA-ClassC'),…` (all 10 pairs) **[ASSUMPTION: FQL syntax]** | membership group (Fusion WF-CONFLICT, the exclusions); protection from **`AIA-Conflict-<baseline>`** (review 8): one group + policy per existing baseline, a **clone of `<baseline>`** with only the AIA rule groups swapped for `-Detect` - no kill, no block, NGAV / sensor settings unchanged |

**Prevention-policy precedence (review 8; a host gets exactly one policy, the highest it matches), per baseline:**
`AIA-Conflict-<baseline>` > `AIA-Hosting-<baseline>` > the AIA class policies (`AIA-Class-*` with the AIA group) >
`<baseline>`. Both AIA-specific policies are **clones of that same `<baseline>`** with only the AIA rule groups set to
`-Detect`, so whichever wins for a hosting or conflicted host, its NGAV / sensor / prevention settings are exactly its
baseline's - never another baseline's, never a weaker default. A conflicted hosting host gets the conflict clone (Detect),
which is identical in protection to its hosting clone. Never build one shared conflict or hosting policy across baselines.

Use dynamic host groups (by hostname pattern or sensor tag such as `SensorGroupingTags/AIA-ClassC`) where you can.
**Class conflicts fail closed (review 2).** A host gets exactly one prevention policy (the highest precedence
among its groups), so a host tagged A and C would silently get one class's actions. The `AIA-Conflict-<baseline>`
policies (clones of each baseline, review 8) sit above every class policy and carry only `-Detect`: a conflicted host (any pair of classes, not only A/B with C/D/E) is
never killed, blocked or contained automatically, and Fusion WF-CONFLICT notifies until the tags are fixed. Test it
before promotion: tag a lab host C and D, run the AIA-01 test below, confirm a Detect (not Kill) and no containment.
**[ASSUMPTION]** Your prevention policies are already split by server role. If one policy covers every server, clone it
per class first.

**Role hosting (design decision 2026-12-13): no automated host or network action of any kind.** On a shared / student web
hosting server, users legitimately upload and run code: coursework calling `shell_exec` looks exactly like a web shell,
and a compromised student account is a ready-made one. A Kill / Block there would break coursework, and containment
would take the service down, so `AIA-Hosting` (above) gets the `-Detect` copy in **every** mode (the detections and
their severity are unchanged; Fusion still pages and notifies by class) and every Fusion workflow with an automated action
excludes it (`fusion_workflows.md`). Inline prevention the district already ran stays as it was: each `AIA-Hosting-<baseline>` policy is a
clone of that host's own baseline (hosts with different baselines get different hosting policies - one shared policy could
weaken someone's NGAV / sensor settings, review 7); only the AIA rule groups are Detect. Test before promotion: a lab host in
`AIA-Class-C` + `AIA-Hosting`, `aspnet_regiis -pdf` under the lab worker: a Detect (High), no Kill, no containment.

**Class A and Kill Process:** the SPEC matrix gives class A "kill process" automatically for High. An earlier draft listed B to E for Block. This pack follows the **SPEC**: class A gets the Block group in Contain-light and Full, because
killing a web shell's child process is reversible and identity servers shouldn't run web-worker children at all. A
district that disagrees keeps class A on the Detect group. Either way, class A **isolation** stays human-approved
(Fusion, `fusion_workflows.md`).

## Rollout modes

| Mode | Rule group on server classes A to D (and untagged) | Class E | Notes |
|---|---|---|---|
| (optional week 0) silent | **Monitor** copy | Monitor | No detections and no notifications. Measure the hit volume in LogScale. **[ASSUMPTION]** Monitor hits show up as telemetry you can search. If they don't in your tenant, skip this and start in Audit |
| **Audit** (about 2 weeks) | `-Detect` | `-Detect` | Detections and Fusion notifications only. Record every false positive and add **exclude** regexes |
| **Contain-light** | `-Block` | `-Detect` | Kill the child process or block the file write automatically. Isolation still needs a human (Fusion) |

**2026-12-13:** in `-Block` only AIA-03r1 / 03r2 (KEY PROVEN, High) Kill (review 11: the aspnet_regiis.exe image; the KEY EXPRESSION rules 03a / 03a2 / 03b / 03b2 are Detect at High; 03j1 / 03j2 Detect); the Medium page-write rules (04a / 04a2 / 04c1 / 04c2 /
04d / 04d2) Block the write and AIA-06a-d Kill / Block as approved T0 prevention; AIA-01a-c, 04b1 / 04b2,
02s and 12a are Detect in every group.
| **Full** | `-Block` | `-Block` (KILLER_NAMES rules only) | Fusion auto-containment for C/D/E switches on (see `fusion_workflows.md`) |

Before each step up, check: zero unexplained Audit hits for 7 days on the class you are promoting, the exclusions are
documented, and the undo is rehearsed (below).

## The rules

Severity (**2026-12-13, SPEC "High = sequence"**): only the **AIA-03** KEY rules are **High**: **03r1 / 03r2 (KEY PROVEN)**
Kill Process and are the only IOA Fusion containment triggers; **03a / 03a2 / 03b / 03b2 (KEY EXPRESSION, review 11)**
are High **Detect** (page; never Kill, never containment). Every other rule is a **Medium step signal**: AIA-01a-c (VERIFY) and AIA-04b1 / 04b2 (DECODE) are
**Detect only** (a marker kill or a decoder kill is not an approved T0 item; the decoded page's write is still
denied by 04c1 / 04c2); the page-write rules AIA-04a / 04a2 / 04c1 / 04c2 / 04d / 04d2 (WRITE) keep their **Block** as
approved **T0 prevention** (denies the write, kills nothing); **AIA-06a–06d** keep Kill / Block as T0
prevention (unchanged). AIA-02s (DOWNLOAD) and AIA-12 stay Medium, Detect only. No Medium rule is ever a containment
trigger: High = the LogScale **AIA-SEQ** sequence (≥ 3 distinct steps on one host in 60 min) or AIA-03 (KEY).
All names follow `AIA-<id><letter> <confidence>: <what>` so a filter on `AIA-` plus severity routes them.

### AIA-01: marker/sentinel-echo command from a web worker (Medium, VERIFY step signal, Detect only)

Derived from: NemesIIS LogScale hunts 1 and 2, NemesIIS FortiSIEM hunts 2 and 3, ARTEX H4.

| Rule | Type | Grandparent image | Parent image | Image | Command line (include) | Block action | Classes |
|---|---|---|---|---|---|---|---|
| `AIA-01a Medium: web worker shell echoes marker` | Process Creation (Win) | — | WEBWORKER (Win) | SHELL (Win) | MARKER, **exclude** STEPS_ABOVE_VERIFY | Detect (step signal, no Kill since 2026-12-13) | A–D |
| `AIA-01b Medium: shell under web worker echoes marker` | Process Creation (Win) | WEBWORKER (Win) | SHELL (Win) | `.*` | MARKER, **exclude** STEPS_ABOVE_VERIFY | Detect (step signal, no Kill since 2026-12-13) | A–D |
| `AIA-01c Medium: Linux web worker shell echoes marker` | Process Creation (Linux) | — | WEBWORKER (Linux) | SHELL (Linux) | MARKER, **exclude** STEPS_ABOVE_VERIFY | Detect (step signal, no Kill since 2026-12-13) | A–D |

01b catches `w3wp → cmd → powershell "echo X; ...; echo X"`, where the marker sits on the grandchild. **2026-12-13:** the
marker is the VERIFY step: Medium, Detect only (it used to Kill at High). It counts towards the LogScale AIA-SEQ.

### AIA-03: machineKey / secret extraction under a web worker (High: KEY; Kill only on KEY PROVEN 03r1 / 03r2)

Derived from: NemesIIS LogScale hunt 8, NemesIIS FortiSIEM hunt 4. The reflection names come from observed intrusions.

| Rule | Type | Grandparent | Parent | Image | Command line | Block action | Classes |
|---|---|---|---|---|---|---|---|
| `AIA-03r1 High: web worker child aspnet_regiis decrypts config (KEY PROVEN)` | Process Creation (Win) | — | WEBWORKER_PAGE (Win) | `.*\\aspnet_regiis\.exe` | KEY_PROVEN_SW | Kill Process | A–D |
| `AIA-03r2 High: aspnet_regiis under a shell under the web worker decrypts config (KEY PROVEN)` | Process Creation (Win) | WEBWORKER_PAGE (Win) | SHELL (Win) | `.*\\aspnet_regiis\.exe` | KEY_PROVEN_SW | Kill Process | A–D |
| `AIA-03a High: web worker child runs a machine key expression (KEY EXPRESSION, detect only)` | Process Creation (Win) | — | WEBWORKER_PAGE (Win) | `.*\\(cmd|powershell|pwsh|findstr|reg|csc)\.exe` | CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never containment - review 11) | A–D |
| `AIA-03a2 High: Java app server child runs a machine key expression (KEY EXPRESSION, detect only)` | Process Creation (Win) | — | JAVA_WORKER (Win), parent command line JAVA_APPSERVER | `.*\\(cmd|powershell|pwsh|findstr|reg|csc)\.exe` | CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never containment - review 11) | A–D |
| `AIA-03j1 Medium: unverified Java process child reads machine key (detect only)` | Process Creation (Win) | — | JAVA_WORKER (Win), parent command line **exclude** JAVA_APPSERVER | `.*\\(cmd|powershell|pwsh|findstr|reg|csc|aspnet_regiis)\.exe` | CREDKEY, **exclude** KEY_LITERAL | Detect (unverified Java lineage: never Kill, never containment) | A–D |
| `AIA-03b High: shell under web worker runs a machine key expression (KEY EXPRESSION, detect only)` | Process Creation (Win) | WEBWORKER_PAGE (Win) | SHELL (Win) | `.*\\(powershell|pwsh|findstr|reg|cmd|type|more)\.exe` *(type is a cmd built-in, so `cmd /c type web.config` shows as image cmd)* | CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never containment - review 11) | A–D |
| `AIA-03b2 High: shell under Java app server runs a machine key expression (KEY EXPRESSION, detect only)` | Process Creation (Win) | JAVA_WORKER (Win), grandparent command line JAVA_APPSERVER | SHELL (Win) | `.*\\(powershell|pwsh|findstr|reg|cmd|type|more)\.exe` *(type is a cmd built-in, so `cmd /c type web.config` shows as image cmd)* | CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never containment - review 11) | A–D |
| `AIA-03j2 Medium: shell under unverified Java process reads machine key (detect only)` | Process Creation (Win) | JAVA_WORKER (Win), grandparent command line **exclude** JAVA_APPSERVER | SHELL (Win) | `.*\\(powershell|pwsh|findstr|reg|cmd|type|more)\.exe` *(type is a cmd built-in, so `cmd /c type web.config` shows as image cmd)* | CREDKEY, **exclude** KEY_LITERAL | Detect (unverified Java lineage: never Kill, never containment) | A–D |
| `AIA-03c1 Medium: web worker child searches a config for key elements (detect only)` | Process Creation (Win) | — | WEBWORKER (Win) | `.*\\(cmd|powershell|pwsh|findstr)\.exe` | CREDKEY_SEARCH, **exclude** READ_OR_LITERAL | Detect (KEY search: ambiguous alone - never Kill, never containment) | A–D |
| `AIA-03c2 Medium: shell under web worker searches a config for key elements (detect only)` | Process Creation (Win) | WEBWORKER (Win) | SHELL (Win) | `.*\\(powershell|pwsh|findstr|cmd)\.exe` | CREDKEY_SEARCH, **exclude** READ_OR_LITERAL | Detect (KEY search: ambiguous alone - never Kill, never containment) | A–D |

**Review 11 (KEY PROVEN vs KEY EXPRESSION, design decision 2026-12-13):** the round-10 Kill rules still matched a key
expression anywhere in a PowerShell command line; the literal exclusion only covers a command that is *entirely* an output
literal, so `powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"` (reads nothing) was a High Kill and
a Fusion containment trigger. Now **Kill + containment only on 03r1 / 03r2** (the `aspnet_regiis.exe` image under the
worker, directly or under a shell, with `-pd` / `-pdf` / `-px`); 03a / 03a2 / 03b / 03b2 are **Detect** at **High**
severity (they page; Falcon custom IOA severity is set per rule independently of the action - **[ASSUMPTION]** that your
console offers High with Detect, else set Critical/High as available and document it) on **CREDKEY_EXPR**, and they are
**never** named in WF-CDE-H-C. They still count as the KEY step of the LogScale AIA-SEQ (STEPCASE), which contains only
when three distinct steps complete. Residual risk: a printed key string inside a larger script still counts as one KEY step
in AIA-SEQ (a sequence High also needs two other distinct steps on the host within 60 min, at least one EDR-seen).

**Review 10 (KEY = an executable read, never a literal):** *(History, superseded by review 11: 03a / 03a2 / 03b / 03b2 are now **Detect**, High, page only; Kill and Fusion containment on key theft alone only via 03r1 / 03r2, the aspnet_regiis.exe image.)* the KEY Kill rules matched the key expression anywhere in
the command line, so a worker child `cmd /c echo .ValidationKey` met the property-access branch and was Killed (and
could drive Fusion containment). Now 03a / 03a2 / 03b / 03b2 Kill only on CREDKEY_READ (the expression inside a
PowerShell invocation, or `aspnet_regiis -pd/-pdf/-px` in command position) with Command line **exclude** KEY_LITERAL;
the targeted `.config` element search is 03c1 / 03c2 (**Detect**, Medium; never a Fusion containment trigger: WF-CDE-H-C
still names 03a / 03a2 / 03b / 03b2 only).

**Review 9 (verified app-server lineage before Kill / containment):** *(History, superseded by review 11: 03a / 03a2 / 03b / 03b2 are now **Detect**, High, page only; Kill and Fusion containment on key theft alone only via 03r1 / 03r2, the aspnet_regiis.exe image.)* WEBWORKER includes every `java` / `javaw`, so a
non-web Java service (`java -jar report-svc.jar`) launching a targeted config inspection met 03a / 03b and was Killed and
(Fusion) contained. An IOA field cannot OR across the parent image and the parent command line, so the KEY rules are split:
03a / 03b Kill only under a **native** web worker (WEBWORKER_PAGE: w3wp, tomcat service, php-cgi, httpd); 03a2 / 03b2 Kill
only when the Java parent's / grandparent's **own command line** proves an application server (JAVA_APPSERVER, as 04a2);
03j1 / 03j2 (the same KEY command line under an **unverified** Java process) are **Detect only** - never Kill, never a
Fusion containment trigger (WF-CDE-H-C names 03a / 03a2 / 03b / 03b2 only); they are **Medium** (SPEC: KEY High needs
verified web-worker lineage) and notify a person, who judges the JVM and rotates the keys if it is an app server.

**Blind spot:** payloads that read the key **inside w3wp.exe** (reflection in the compiled page) start no process. No
custom IOA can see them. Coverage for those: LogScale AIA-03 (script-control telemetry, if licensed) and AIA-08, plus
IIS URI hunts (NemesIIS FortiSIEM hunt 9).

### AIA-04: web worker writes a script page, or base64-decodes one into a web root (Medium: WRITE / DECODE step signals)

**2026-12-13 (SPEC "High = sequence"):** every AIA-04 rule is **Medium**. The page-write rules keep **Block** (deny the
write) as approved T0 prevention; 04b1 / 04b2 (the decoder) are **Detect** only: the page the decoder writes is
still denied by 04c1 / 04c2.

Derived from: NemesIIS LogScale hunts 5 and 10, NemesIIS FortiSIEM hunt 11, and observed intrusions (certutil → `.aspx`).

| Rule | Type | Grandparent | Parent | Image | Command line | File path | Block action | Classes |
|---|---|---|---|---|---|---|---|---|
| `AIA-04a Medium: web worker writes script page in web root` | File Creation (Win) | — | — | WEBWORKER_PAGE (Win) | — | include WEBROOT_PAGE, **exclude** TEMP_ASPNET + APP_WRITE_PATHS + JAVA_WORK (review 6: the Tomcat service image writes its JSP compile output there) | **Block** (deny the write; never Kill, because the image is w3wp) | A–D |
| `AIA-04a2 Medium: Java app server writes script page in web root` | File Creation (Win) | — | — | JAVA_WORKER (Win) | JAVA_APPSERVER | include WEBROOT_PAGE, **exclude** TEMP_ASPNET + APP_WRITE_PATHS + JAVA_WORK | **Block** (deny the write; never Kill, because the image is the app server) | A–D |
| `AIA-04b1 Medium: web-worker child decodes into web root` | Process Creation (Win) | — | WEBWORKER (Win) | `.*\\(certutil|powershell|pwsh|cmd)\.exe` | DECODE_TO_PAGE (review 6: the page is the parsed output destination), **exclude** APP_WRITE_PATHS | — | Detect (step signal, no Kill since 2026-12-13) | A–D |
| `AIA-04b2 Medium: shell under web worker decodes into web root` | Process Creation (Win) | WEBWORKER (Win) | SHELL (Win) | `.*\\(certutil|powershell|pwsh|cmd)\.exe` | same as 04b1, **exclude** APP_WRITE_PATHS | — | Detect (step signal, no Kill since 2026-12-13) | A–D |
| `AIA-04c1 Medium: web-worker child writes script page in web root` | File Creation (Win) | **exclude** DEPLOY_PARENTS | WEBWORKER_PAGE (Win) | `.*\\(certutil|cmd|powershell|pwsh)\.exe` | — | WEBROOT_PAGE, **exclude** TEMP_ASPNET + APP_WRITE_PATHS | Block | A–D |
| `AIA-04c2 Medium: shell under web worker writes script page in web root` | File Creation (Win) | WEBWORKER_PAGE (Win) | SHELL (Win) | `.*\\(certutil|cmd|powershell|pwsh)\.exe` | — | WEBROOT_PAGE, **exclude** TEMP_ASPNET + APP_WRITE_PATHS | Block | A–D |
| `AIA-04d Medium: Linux web worker writes script page` | File Creation (Linux) | — | — | WEBWORKER_PAGE (Lin) | — | `.*/(var/www|srv/www|usr/share/nginx|opt/tomcat[^/]*/webapps)/.*\.(php|phtml|jsp|jspx)` | Block | A–D |
| `AIA-04d2 Medium: Linux Java app server writes script page` | File Creation (Linux) | — | — | JAVA_WORKER (Linux) | JAVA_APPSERVER | `.*/(var/www|srv/www|usr/share/nginx|opt/tomcat[^/]*/webapps)/.*\.(php|phtml|jsp|jspx)`, **exclude** JAVA_WORK + APP_WRITE_PATHS | Block | A–D |

**04b / 04c need web-worker lineage (review 1, tightened in round 2).** The earlier single 04c blocked *any* cmd /
PowerShell process writing a page under a web root: a routine deployment script, and its High detection could reach
Full-mode containment. Round 1 split it into 04c1 (worker → shell), 04c2 (worker → shell → shell/certutil) and 04c3
(any decode command line). **Round 2:** a decode signal is not enough on its own either: an administrator or a
deployment running `certutil -decode page.b64 C:\inetpub\wwwroot\app\page.aspx` matched 04b and 04c3 and could be
killed and contained. 04b is now 04b1 / 04b2 (decoder with the web worker as parent or grandparent), 04c3 is
**removed** (04c1 / 04c2 cover the worker-descended decoder's write), and decode-without-lineage is a LogScale hunting
query (H-04b in `aia_logscale.md`), never a High or a Block. Exclusions:

```
DEPLOY_PARENTS (exclude)  .*\\(msdeploy|WMSvc|Agent\.Worker|Agent\.Listener|Tentacle|TeamCity[^\\]*|BuildAgent[^\\]*|octo|devenv|MSBuild|robocopy|ccmexec|IntuneManagementExtension)\.exe
APP_WRITE_PATHS (exclude) .*\\(App_Data|aspnet_client)\\.*          + your approved application write folders
```

Custom IOAs have no user-name field, so a deployment **identity** (service account) can't be excluded here: exclude
the deployment tool by parent/grandparent image, and run deployments from a tool, not from an interactive shell on
the server. Add your own deploy tooling to DEPLOY_PARENTS during Audit.

**04a carries APP_WRITE_PATHS too (review 3).** It is the same predicate as the LogScale AIA-04a alert and the
AIA-06 endpoint anchor: a page written by the worker under `App_Data` / `aspnet_client` (or your other approved write
folders) is neither a High detection, a Block nor an anchor on any copy. Keep the three exclusion lists identical.

**Expect Audit hits from CMS and upload features.** A content-management app that saves pages through the worker
(NemesIIS hunt 10 note) and deploy tools that run as the app-pool identity both match 04a. Add an **exclude** on File
path for each legitimate app folder before you promote 04a/04c to Block. NemesIIS saw attackers drop pages
**outside** `inetpub`, in the application's own folder. If your apps live elsewhere (`D:\Apps\...`), add that root to
WEBROOT_PAGE.

### AIA-06: defence impairment soon after web exploitation (IOA forms are Medium: T0 prevention, never containment)

Derived from: observed intrusions (EDR-killer side-load, RAT under ProgramData). There is no existing hunt: this is new.

The SPEC's "within 30 min of AIA-01..05 on the same host" **can't be expressed** in a custom IOA. Two partial forms can:

1. **Lineage-gated:** tamper commands whose parent or grandparent is a web worker (the 30-minute window shrinks to
   "same process tree"; no detection anchor, so Medium).
2. **Standalone:** known EDR-killer names and known-vulnerable drivers dropped into temp or ProgramData, with no web
   gating (Medium).

The full timed correlation is in LogScale (AIA-06 query) and FortiSIEM (`AIA-06 FOLLOWED_BY`).

| Rule | Type | Grandparent | Parent | Image | Command line / File path | Block action | Classes |
|---|---|---|---|---|---|---|---|
| `AIA-06a Medium: web worker child impairs defences (lineage only, no detection anchor)` | Process Creation (Win) | — | WEBWORKER (Win) | `.*\\(cmd|powershell|pwsh|sc|reg|fltmc|wevtutil|bcdedit|vssadmin|net1?)\.exe` | TAMPER | Kill Process | A–D |
| `AIA-06b Medium: shell under web worker impairs defences (lineage only, no detection anchor)` | Process Creation (Win) | WEBWORKER (Win) | SHELL (Win) | `.*` | TAMPER | Kill Process | A–D |
| `AIA-06c Medium: known EDR-killer tool runs (no web anchor)` | Process Creation (Win) | — | — | KILLER_NAMES image | — | Kill Process | **A–E** |
| `AIA-06d Medium: vulnerable driver dropped to temp or ProgramData (no web anchor)` | File Creation (Win) | — | — | `.*` | KILLER_NAMES driver | Block | **A–E** |

**Every IOA form of AIA-06 is Medium (06c / 06d since review 2, 06a / 06b since review 4).** The SPEC's
AIA-06 is impairment **anchored on an actual High endpoint detection** (AIA-01..05) on the same host. A custom IOA
can't see another detection, and web-worker ancestry is **not** such an anchor: a worker child running a tamper
command, with no AIA-01..05 detection before it, is a lineage signal, not an anchored AIA-06 (review 4: 06a / 06b
were High and could trigger WF-CDE-H-C containment on lineage alone). All four forms therefore:
- keep their **T0 prevention** action (Kill Process / Block, reversible: the child or the tool is stopped, the driver
  write is denied, nothing is deleted or isolated), as the current design (pending review; classes
  as in the table, 06c / 06d also on class E in Full);
- raise severity **Medium**, so Fusion notifies (class A pages) and **never contains** on them: WF-CDE-H-C needs High.

**2026-12-13 (SPEC "High = sequence"):** there is no AIA-06 High any more. The timed LogScale AIA-06 is the IMPAIR step
signal (Medium, anchored on any step of the host); impairment raises a host to High only by completing a LogScale
**AIA-SEQ** sequence (≥ 3 distinct steps in 60 min), which is what Fusion contains on.

Not expressible here: driver **load** events, service creation by API (not `sc.exe`), and the unsigned-binary check
(custom IOAs don't see signature state). All three are in LogScale.

### Supporting rules (Detect only, never Block)

| Rule | Type | Fields | Why | Classes |
|---|---|---|---|---|
| `AIA-02s Medium: web-shell child connects to internet` | Network Connection (Win) | Grandparent WEBWORKER (Win). Parent SHELL (Win). Image `.*\\(powershell|pwsh|certutil|curl|bitsadmin|cmd)\.exe`. Remote IP **exclude** `(10\..*|192\.168\..*|172\.(1[6-9]|2\d|3[01])\..*|127\..*|169\.254\..*)` | The "download" stage of AIA-02. It also scores in LogScale. Derived from NemesIIS LogScale hunt 6 | A–D |
| `AIA-12a Medium: server resolves LLM API or reseller` | Domain Name (Win) | Domain `.*(api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|open\.bigmodel\.cn|api\.x\.ai|openrouter\.ai|api\.moonshot\.cn|dashscope\.aliyuncs\.com|xcai\.pro).*`. Image **exclude**: your approved AI-using apps | Derived from ARTEX H5. Medium, Detect only. Blocking would break sanctioned AI use | A–D only (not E) |

Process-only behaviours that no custom IOA covers: AIA-02 (≥ 3 stages in 120 s), AIA-05 (HTTP headers and parameters:
Falcon doesn't log HTTP), AIA-07, AIA-09, AIA-10, AIA-11, AIA-13 (all web or network tempo), and AIA-08 (needs "no
child process", which is a negative).

## Deploying (console)

1. **Endpoint security > Custom IOA rule groups > Create rule group**. Create `AIA-IOA-Windows-Detect`.
2. Add each rule above with action **Detect**. Fill only the fields shown, and leave the others as `.*`.
3. Duplicate the group as `AIA-IOA-Windows-Block` and change the actions to the "Block action" column.
4. Repeat steps 1 to 3 for Linux (01c, 04d).
5. **Endpoint security > Prevention policies**: on each class's policy, **Assign rule groups** → the group for the
   current mode (table above). Only one of `-Detect` / `-Block` is ever assigned to a policy.
6. Make sure the prevention policy has **Custom Blocking** (or the equivalent setting) enabled. **[ASSUMPTION]** The
   name of this toggle varies by console version. Without it, Kill/Block actions don't take effect.
7. Trigger a benign test on a lab IIS host under the app-pool identity, for example a test page that runs
   `cmd /c echo AIA-TEST-START & hostname & echo AIA-TEST-END`, and the upper-case form
   `CMD /C ECHO AIA-TEST-START & HOSTNAME & ECHO AIA-TEST-END`. Confirm `AIA-01a` fires on both. Then run the benign wrapper
   `cmd /c echo Converting & hostname & echo Done` the same way and confirm nothing fires. Never run tests on production.

## Undo

| What | Undo |
|---|---|
| A rule misfires | Set that rule to **Monitor** or disable it in the group, then add an **exclude** regex. Rule-group changes reach sensors in minutes |
| The whole mode | Swap the prevention policy's assignment from `-Block` back to `-Detect` |
| A blocked file write broke a deploy | Add the deploy path as a File path exclude on 04a/04c and redeploy. Nothing was deleted: Block denies the write and quarantines nothing |
| A process kill | Nothing persistent to undo. The child process was stopped and w3wp keeps running |

Every IOA detection is its own audit record (who/what/when, the matching rule). Fusion adds the "why/undo" comment,
see `fusion_workflows.md`.
