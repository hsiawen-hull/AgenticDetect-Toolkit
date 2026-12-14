# AI-agent attack detection and response (AIA): specification

Current-state specification for the v0.1.0-test release. It defines what every platform folder implements; where a
platform deviates, its README says so. All content is generic: synthetic examples, documentation IP ranges and
placeholders, no site data.

## Design principles

- **Platforms**, in this order throughout: Microsoft Defender XDR and Sentinel; CrowdStrike Falcon custom IOA, Fusion
  and LogScale; Fortinet FortiSIEM, FortiEDR (its sequence runs in FortiSIEM) and FortiGate as the block point;
  SentinelOne Singularity; Sigma rules; and a Python raw-log analyzer for sites without a SIEM.
- **Scope:** the Microsoft web stack (Windows Server, IIS, ASP.NET / .NET Framework). Other web stacks are in
  progress.
- **Model:** the content is published as parameterised templates; each site deploys it in its own tenant and fills in
  its own web roots, asset classes, allowlists and groups.
- **Response is the point, not after-action.** Response is tiered by asset class and detection confidence (Response
  matrix below).
- **Native features first.** Notifications use each platform's built-in notification features only (no custom
  webhooks, Logic App cards or scripts). Response actions also prefer native features; custom automation (such as the
  Sentinel firewall-block playbook) is an optional extra.

## The timing constraint

- Agent chains finish in about 87 s (Bitdefender: exploit → web shell → recon → key theft → persistence).
- IIS W3C logs reach a SIEM 3–10 min late. **Prevention and auto-containment must anchor on endpoint telemetry**
  (Defender, Falcon, SentinelOne, FortiEDR) **and on edge controls.** SIEM rules handle network-wide blocking,
  notification and districts without EDR.

## Behaviour catalogue (detection IDs)

| ID | Behaviour | Confidence | Best signal source |
|---|---|---|---|
| AIA-01 | Web worker (w3wp/tomcat/php-fpm/httpd) runs a command whose line echoes a **marker/sentinel token** around output (`echo 5f1c9a2e & cmd & echo 5f1c9a2e`; `*-END`, `*:OK`, random hex sentinels). **Only sentinel-like tokens count:** after echo/Write-Output/Write-Host and next to a delimiter, an UPPER/digit/_ token ≥ 4 chars ending `-END`/`_END`/`:OK`/`:FAIL`, `…END-<hex>`, `ENDNMSS`, `NEMESIIS*`, `__X_DONE__`-style, or a mixed hex token ≥ 4 chars; plus `whoami & echo X & set /a`. Ordinary words (`echo Converting … echo Done`) never count | Medium (VERIFY step signal; High only via AIA-SEQ) | EDR process events |
| AIA-02 | **Step-signal rule "risky step under a web worker"** (the High multi-step detection is AIA-SEQ): one Medium alert per VERIFY (`whoami`) / RECON / DOWNLOAD / PRIVESC / PERSIST / lineage IMPAIR step event | Medium (step signal) | EDR |
| AIA-03 | **machineKey / secret extraction = KEY**, three tiers: **KEY PROVEN** = the `aspnet_regiis.exe` **process image** (never a command-line string) under web-worker lineage with a decrypt / export switch (`-pd` / `-pdf` / `-px`) - High, the **only KEY form that may drive an automated action on its own**; **KEY EXPRESSION** = every PowerShell / reflection / GetSection / `$obj.ValidationKey` / ConnectionStrings form below - **High, pages, a KEY step, never an automated action alone** (`AIA-03e` on Defender / Sentinel / LogScale / FortiSIEM / S1, Falcon IOA 03a/03a2/03b/03b2 Detect, FortiEDR `AIA-03s` Suspicious, Sigma `aia03_key_expression`); **KEY SEARCH** as below. Definition of the expression (an **executable read**, never a literal - the key expression inside a PowerShell invocation (MachineKeySection / internal key member reflection **call**, `$obj.ValidationKey` / `.DecryptionKey`, `GetSection("system.web/machineKey")`, XML dot access, `ConfigurationManager` `ConnectionStrings`) or `aspnet_regiis -pd/-pdf/-px` in command position, never an output-only command (`echo` / `Write-Host` / `Write-Output` of the words); a targeted `<machineKey>` / `<connectionStrings>` element search of a `.config` (`findstr` / `Select-String`) is a KEY step but **ambiguous alone = alert-only Medium**; never a key-name substring such as `MachineKeyMonitor.exe`; whole-file `type web.config` is RECON) under web-worker lineage | High (alone; acts alone only as KEY PROVEN - KEY EXPRESSION pages) | EDR process image + command line / script block |
| AIA-03w | **Web view of AIA-03**: inline-code request (`End+Sub`, `__ctrl`, `#If+P=`, `<%`+`@=#$:`/space …) carrying `MachineKey`/`ValidationKey`/`DecryptionKey`/`ConnectionStrings`/`web.config`, answered **200**. Response adds: rotate machineKey and the connection-string credential. **High only when corroborated** (≥ 2 **distinct** such or AIA-05 command requests from the same source in a **sliding** 30 min, each request counted once, code shape on every one); a single request = Medium | High / Medium | web logs (Sentinel W3CIISLog, LogScale, FortiSIEM, Sigma, analyzer) |
| AIA-04 | Web worker **writes a script page** (`.aspx/.ashx/.asmx/.php/.jsp`) in a web root, or certutil/base64 decodes into one (the page is the parsed output destination or a written file; Tomcat `work\Catalina` compile output excluded) | Medium (WRITE / DECODE step signal; High only via AIA-SEQ) | EDR file events |
| AIA-05 | **Header- or parameter-command web shell**: requests carrying command-like `X-C`/`X-Cmd`/custom headers or a base64 `p`/`cmd` parameter to a recently created page, at machine tempo; or inline request code with exec/file tokens (`WScript.Shell`, `Process.Start`, `AppDomainAppPath`, `Directory.GetFiles/GetDirectories`, `Server.MapPath`, `File.ReadAllText/WriteAllBytes/Delete` …, `Request.Headers(`) answered **200 or 500** (a 500 still ran the command). **Command content is required:** a script page in an upload folder, or a new page requested at tempo, with no command content is a hunting signal, not an alert. **High only when corroborated** (≥ 2 **distinct** command- or secret-bearing (03w) requests from one source in a **sliding** 30 min, each request counted once even if it matches several branches, or EDR execution on the host); a single command-bearing request = Medium. A long base64 `p`/`cmd` value is command content only once decoded to a command; undecodable = hunting only | High / Medium | IIS W3C (custom-field logging) / WAF / EDR |
| AIA-06 | **Defence impairment soon after web exploitation**: AV/EDR tamper, driver load from a temp or ProgramData path, a known EDR-killer name, or an **unsigned** service from ProgramData within 30 min of another step signal of the same host (the anchor's step, confidence and evidence source are carried) | Medium (IMPAIR step signal; High only via AIA-SEQ) | EDR |
| AIA-SEQ | **Sequence:** ≥ 3 distinct steps (FINGERPRINT, VERIFY, RECON, NETRECON, WRITE, DECODE, DOWNLOAD, PRIVESC, KEY, PERSIST, IMPAIR) on one host: the post-exploit steps in a sliding 60 min, FINGERPRINT (one step, **targeted probing only**: exploit-shaped or from a narrow source) up to 24 h before the first of them, at least one post-exploit step with EDR evidence ("High = sequence" and "Host kill chain + per-host windows" below) | High | EDR (+ web / firewall / auth-log steps tied to the host on Sentinel / LogScale / FortiSIEM) |
| AIA-07 | **Exploit-shaped requests at agent tempo**: NemesIIS shapes, traversal/encoding variants from one source, **≥ 5** requests with at least half the gaps ≤ 3 s, **or ≥ 3 distinct .NET build paths** (`WinSxS…aspnet_webadmin…_4.0.<build>_`) in 5 min at any pace. Block with expiry, never page alone | Medium | IIS / WAF / firewall |
| AIA-08 | **Reached-the-code without execution**: ASP.NET `App_Web_*` compile or AV exploit detection (SuspVbBreakOut etc.) with no child process | Medium | EDR / AV |
| AIA-08w | **Web view of AIA-08**: inline-code-shaped request answered **200 or 500** with no exec or secret tokens: the host is still vulnerable. Route to the patch owner as well as the SOC | Medium | web logs (Sentinel W3CIISLog, LogScale, FortiSIEM, Sigma, analyzer) |
| AIA-09 | **Systematic probing**: one source hits many distinct paths (≥ 50 in 5 min) with ≥ 80% 4xx and low-variance gaps (variation measured **within bursts**: gaps > 20 s split them), then a 200 on an exploit-like path **after** the qualifying sweep has completed (a 200 before the sweep, or before it reaches its thresholds, never counts). A 200 on the site root `/` / default page never counts as the follow-up | Medium | IIS / firewall |
| AIA-10 | **LLM / agent-endpoint probing** against servers that host no LLM | Low | IIS / WAF |
| AIA-11 | **Known agentic infrastructure** touching the edge (inbound / non-server): ARTEX feed, NemesIIS attacker list, your own threat intelligence. List hits carry list age and attribution | Low (High if paired with 01–06) | firewall / proxy |
| AIA-11o | **A server (class A–D) connects OUT to listed infrastructure** (download cradle / callback) | Medium (block + notify) | firewall / proxy / EDR network |
| AIA-12 | **Internal server talks to LLM APIs / resellers:** shadow agent use or an attacker's foothold | Medium | proxy / DNS / firewall |
| AIA-14 | **Server conducts internal network / identity reconnaissance (NETRECON step signal):** the host as the SOURCE of ≥ 20 distinct internal IPs or ≥ 15 distinct ports on one internal host in a sliding 5 min, an LDAP burst (≥ 30 LDAP connections in 5 min from a child of the web worker), AD-enumeration commands under the worker, or ≥ 10 distinct accounts failing authentication in a sliding 10 min with the host as the source; allowlisted / scanner / management / DC sources excluded | Medium (NETRECON step signal; notify only, never an IP block: the source is the site's own server) | EDR network events, east-west firewall logs, Windows / identity auth logs |
| AIA-13 | **Agent user-agents** (tool UAs, `(NemesIIS)`, bare `Mozilla/5.0`, python-httpx/aiohttp/Go-http-client) on exploit-like paths. **Never alone**: they score only as a booster | Booster | IIS / WAF |

**AIA-04a blind spot (2026-12-13, field input):** A page uploaded by a file-transfer service (FTP / SFTP / WebDAV) is
written by that service, not the web worker, so AIA-04a cannot see a web shell dropped that way at write time; its
later activity may be caught if it matches a rule (AIA-01 / 02 / 03e / SEQ) and that rule's data is collected, but
nothing guarantees it - pre-flight 4 (`microsoft/sentinel/preflight/aia_preflight_4_coverage.kql`) lists the web
servers where this applies. Backlog: candidate rule "page-type file written into a web root by a file-transfer
service" (Low / Medium, for hosting servers).

**Agent score** (per source IP, and per host, over 30 min):
- Weights: high = 40, medium = 20, low = 5; tempo booster (median gap ≤ 3 s across **≥ 5** signal events) = 15; AIA-13
  booster = 5.
- The tempo booster is **not added when AIA-07 is the only core behaviour** (AIA-07 already requires tempo;
  double-counting put every commodity exploit scanner at 35). Web views score like their parent (03w = 40, 08w = 20);
  AIA-11o = 20, inbound AIA-11 = 5.
- Bands: ≥ 60 = "agent intrusion likely", 30–59 = "agent activity", < 30 = noise.
- AIA-09 scores only as the authoritative AIA-09 detection (≥ 50 paths in 5 min, ≥ 80% 4xx, burst cadence,
  exploit-like follow-up 200); a platform that can only approximate it says so and keeps the approximation out of
  auto-block.
- The score drives T2/T3 triage and never auto-contains on its own. The weights are starting values; check them
  against your own Audit-mode results.

## Cross-platform rules

These rules apply on **every** platform. Where a platform cannot implement one, its README says so, and the affected
detection is notify-only or hunting-only there, never an automated action.

### Evidence and matching

1. **High needs execution or secret evidence.** Path-only and single-request web signals are not High: a script page
   in an upload folder, or a new page requested at tempo, without command content is a hunting signal; a single
   command- or secret-bearing request is Medium (IP block + notify). Single IPS signature hits are logged, not
   quarantined; only the rate signatures quarantine. Sigma's AIA-07 base event is informational.
2. **Lineage = verified process ancestry:** a web-worker image as the parent or grandparent, or a join on a
   lifetime-unique process identifier to such a process. A shared service identity alone (an app-pool identity,
   `NETWORK SERVICE`) is never lineage; it is hunting only. Every host step needs lineage except the host-scoped
   IMPAIR form; approved deployment paths and tools are excluded.
3. **Process joins use lifetime-unique identifiers:** FortiSIEM joins on the Sysmon ProcessGuid (never the reusable
   PID; 4688-only and 4104 script-block joins are hunting only), LogScale on Falcon's unique process IDs, Defender and
   Sentinel on MDE's own ancestry fields. Sigma does not join.
4. **Worker identity is verified.** `java` / `javaw` is a page-writing web worker only when its own command line (on
   Sigma: the site's verified JVM image list) proves an application server, with Tomcat's `work\Catalina` compile
   output and WAR-deployment paths excluded. Where the command line is not available (FortiSIEM file events), the
   branch is hunting only.
5. **Anchors are full predicates.** A rule that anchors on another rule (AIA-06's anchor, the sequence steps) uses
   that rule's full production predicate, every exclusion included. Native vendor alerts count as anchors only when
   they are High-severity execution or persistence evidence (Defender: `AlertInfo` Severity High, Category Execution /
   Persistence, not a "Possible ..." / "Potential ..." title), with the anchor's confidence and provenance carried.
   Sentinel, LogScale, FortiSIEM and Falcon anchor on AIA alerts only.
6. **Evasion-resistant matching.** Command verbs and code-shape tokens match case-insensitively (AIA-01 keeps its
   sentinel-token case constraint). Web fields are URL-decoded (percent-encoding, and `+` as a space) before token
   matching wherever the platform can; the platform README says where it cannot.
7. **Evidence comes from the parsed field, never the raw event.** Header-command evidence is the parsed value of the
   logged command-header field with command content in that value. Exploit shapes match on the request (stem + query),
   never on a whole row that also holds the user agent, referer or cookies.
8. **Command evidence = a whole command token.** In web parameters, logged headers and decoded base64, a command word
   counts only at the start of the value or after a space / shell metacharacter / quote / `(` / `\`, and only when
   followed by the end, a space, `.exe` or a metacharacter. Argument forms (`net user`, `reg query`, `cmd /c`, `type`
   / `dir` / `echo` + argument) keep their shape. `cmd=netstat_report` and `c=whoamiReport` are application values. A
   filesystem path alone is not command evidence.
9. **A long base64 parameter is not command evidence by itself.** Where the platform can decode (Sentinel, LogScale
   [ASSUMPTION], the analyzer), it requires decoded command content; where it cannot (FortiSIEM, FortiGate, Sigma),
   the match is hunting only and never blocks. Sigma binds base64 command-word matching to the selected parameter's
   value, or the branch is hunting only.
10. **A page write needs the page to be the actual destination:** a parsed output destination (certutil `-decode`'s
    output argument, a `>` / `>>` target, `Set-Content` / `Out-File` / `Add-Content -Path` or first positional, the
    first argument of `File.WriteAllBytes` / `WriteAllText` / `AppendAllText`) or the file-create event of that path.
    Decoder rules also need decode evidence on the joined process.
11. **Text inside quotes is not a write.** A page-write destination counts only when the verb or redirection is
    outside quotes: the command-line prefix before it has balanced `"..."` / `'...'` strings (`^`-escapes skipped), or
    it sits inside a `powershell -c` / `-Command "..."` or `cmd /c "..."` wrapper whose script skips its `'...'`
    strings. `cmd /c echo ">C:\...\status.aspx"` and `Write-Output 'FromBase64String > <page>'` only print text. A
    line whose quoting the regex cannot resolve is not a DECODE / WRITE step from its command line (the page write
    itself still fires AIA-04a from its file event).
12. **Build enumeration counts distinct extracted build identifiers**; without extraction, the build rules are
    notify-only.

### Corroboration

13. **Corroboration = at least 2 distinct qualifying requests from one source in a sliding 30-min window**, evaluated
    per emitted request: a command-bearing (AIA-05) or secret-bearing (AIA-03w) request is High only when another
    qualifying request from the same source lies within 30 min of it. Distinct REQUESTS count, never log rows or
    signature hits; each request counts once however many branches it matches; secret- and command-bearing requests
    count together; a flag never moves from one request to another through grouping. Host scoring corroborates per
    source and per behaviour window.
14. **AIA-09 is judged at sweep completion:** count, 4xx ratio and cadence over the requests up to the sweep's
    completion only. The follow-up 200 counts only after it, and never on the site root / default page (every branch).
    Platforms that can only approximate this (FortiSIEM, Sigma) keep AIA-09 notify-only.

### Classes and conflicts

15. **Class membership is exclusive.** Inventories keep every membership and resolve a host's name and every target IP
    together. Any class conflict (any combination), an unresolved target or a truncated alias set fails closed: no
    automated block, kill or isolation, notification only. The only exceptions are the ranked-group variants for
    C/D/E-only conflicts on Defender and SentinelOne (Rollout modes, Response matrix). Untagged = B.
16. **Every automated action verifies a conflict-free, exclusive classification at action time.** A quarantining IPS
    sensor fronts only destinations with one verified class other than A; conflicted or ambiguous destinations sit
    behind a log-only sensor. Alias limits: on LogScale more than 50 targets means no block; on Sentinel a target-IP
    set over 20 becomes class `X` with `BlockOK` false. FortiSIEM's web `[block]` copies group by source, host name
    and destination address and require exactly one class A-D across the aliases (both untagged = B).
17. **AIA-11o needs a positive A-D classification** of the internal host (inventory, group or tag). An unlisted host
    connecting to listed infrastructure is AIA-11 (Low). Untagged = B applies to response, not to "is a server".
18. **Host identity = the full name.** Steps never join on a truncated short name. A short name resolves only through
    a verified identity map (inventory full names plus the EDR's own device names) when exactly one full name carries
    it; an ambiguous or unknown short name fails closed (its web steps do not count). `web01.a.example` and
    `web01.b.example` never combine.

### IP blocks

19. **One validated attacker IP.** Every automated block targets the attacker's source address only, named explicitly
    in the alert (the remote client of a web or edge request, or the listed remote address of AIA-11o). Block
    eligibility defaults to false. It is set only for **exactly one** candidate that is a **public unicast** address
    (loopback, link-local, multicast, reserved, documentation, benchmarking, CGNAT, private and missing addresses are
    rejected), parsed strictly rather than by a loose regex (IPv6 only inside `2000::/3` where the platform can parse
    it, otherwise never blockable), and not a proxy, load balancer, own server or allowlisted address.
    `X-Forwarded-For` is trusted only when the immediate peer is a configured trusted proxy; an ambiguous chain blocks
    nothing. Inbound AIA-11 (Low) is never in an automated block set; AIA-11o destination blocks get the same
    validation.
20. **Class A** never goes through FortiGate IPS quarantine or the banned-user API, on any platform. Class A blocks
    use a separate human-release mechanism (a dedicated address object or group referenced by a deny policy, emptied
    only by a person) or notification only.
21. **Expiry is enforced by a mechanism, not a review**, and counts from the newest event of the alert's own behaviour
    that independently supports the block; re-reading old logs never renews a block. Analyzer: the block list is
    regenerated from a state file on every run with only unexpired entries. FortiGate: native IPS quarantine expiry.
    FortiSIEM: address-group remediation has no verified expiry, so its automatic block ships disabled until a site
    verifies one. Sentinel's optional playbook receives the supporting event time, computes the remaining duration and
    refuses expired evidence. Defender threat-intelligence indicators stay in Audit; only individually validated
    candidates are blocked.
22. **Block lifecycle.** Every automated block keeps its target (host name and every target IP) and its
    supporting-event time. Entering Audit, and any inventory or class change, revalidates existing blocks and revokes
    them on a conflict, an unresolved or class-E-only target, an expiring block whose target is now class A, or a
    block without stored targets. A class A hold whose target is no longer class A is converted to the current run's
    own expiring decision (audited, never extended) or revoked. The active block state is what the enforcement point
    currently holds (for example the FortiGate quarantine list read back), not the log of past actions. A scheduled
    refresh and firewall reload are mandatory and are tested without new logs.
23. **Release watermark.** A block that a person released is never re-created from evidence at or before the release:
    the analyzer's tombstone, Sentinel's `AIA_Released` watchlist and LogScale's `aia_released.csv` (both fail closed
    when missing), and FortiSIEM's `AIA-Released` group (it cannot compare times, so a released address stays
    notify-only until a person removes it).

### Notification

24. **Notification routing = severity AND class / group** on every platform; a class A Medium pages.

### Test lab invariants

25. The test lab (`testlab/`) checks every platform on every run:
    - Response checks use each platform's **actual configured actions**, from a per-platform action model
      (`testlab/action_model/<platform>.yaml`) built from the rule, workflow and response files. Each entry is bound
      to its own rule row or section (with the action, scope and mode words) and drift-checked.
    - An inventory of every production rule (`testlab/emulations/INVENTORY.yaml`) fails the run when an emulation is
      missing. Every emulation alert carries its exact production rule ID; an alert that no action-model entry names
      (and that is not declared `notify_only`) fails the run.
    - Drift checks are scoped to the emulated rule's body, and every predicate an emulation implements is bound to a
      drift-checked literal (or declared emulation-only with a reason). A mutation self-test (removing or broadening
      every literal in the rule body, dropping every binding, plus named safety-predicate edits) must be detected on
      every run.
    - The scenario inventory must match `testlab/scenarios/_MANIFEST.yaml`; an empty suite or zero evaluated scenarios
      fails.
    - Fixed safety invariants include S8 / S9 (only the approved Medium T0 prevention and High quarantine), S10
      (release watermark), S11 (High host actions only from `AIA-SEQ` or `AIA-03`), S12 (SentinelOne and FortiEDR
      configuration) and S13 (per-host sliding windows). A platform's own action-time class resolution is what the
      safety checks judge.

## High = sequence

**Basis:** in observed ARTEX / NemesIIS intrusions several risky actions always preceded key theft (public reporting,
Talos: marker → recon → download → decode page → key exfil). This section is the **single definition** of High for
host actions; every platform mirrors it (platform READMEs say where they deviate).

1. **High (auto-containment per the matrix) = `AIA-SEQ`:** ≥ 3 **distinct steps** (below) on **one host** inside a
   **sliding 60-min window** (the window ends at each step event; the alert fires at the event that brings the
   distinct count to 3, once per host per 60 min). Distinct steps, not repeated actions of one step: ten RECON
   commands are one step. **Each action is counted once**: one event = one step (precedence below), and a page written
   by a process whose own command line is a DECODE or DOWNLOAD step is that DECODE / DOWNLOAD action, not also a
   WRITE. **Windows that are NOT the sequence window (30 min):** the host-scoped IMPAIR anchor (= AIA-06's own anchor:
   another step of the host in the 30 min before the impairment, so an IMPAIR step exists exactly when AIA-06 fires),
   the web corroboration window (≥ 2 distinct command / secret requests from one source), the agent score window and
   the per-rule alert throttles. Platforms with a periodic schedule size their lookback to the 60-min window plus
   schedule and ingestion lag (Defender hourly / 4 h lookback, Sentinel 15 min / 105-min step lookback, LogScale
   window 95 min, FortiSIEM 3600 s).
2. **1-2 distinct steps = Medium step signals** (AIA-01, AIA-02, AIA-04a/b, AIA-06 and the web step views): notify /
   page, IP block **only** through the existing validated single-attacker-IP path of the Medium web rules, and the T0
   inline prevention that stays immediate (Falcon IOA block-write of the page write and kill / block of dropped tools
   (AIA-06a-d), AV, ASR - the approved T0 items). **Never host isolation, never automated kill / quarantine beyond
   those T0 items.**
3. **AIA-03 = KEY stays High on its own** (response note, tiered in KEY PROVEN = a key compromise, rotate machineKey
   **and** connection strings on this server and every server sharing them; KEY EXPRESSION / KEY SEARCH = a potential
   exposure, verify the read and rotate when confirmed or unresolved). It requires an **actual key / config-secret
   read operation** under web-worker lineage, never a file-name or token substring (`MachineKeyMonitor.exe --health`
   under the worker is not a key read). Bare key-name matches are a hunting view only (`AIA-03n`, no alert).
   **"Executable read, not a literal"** - the read must be evidenced as executed: the key expression inside a
   PowerShell / .NET invocation (reflection **call**, `$obj.` property access, `GetSection(`, `ConfigurationManager`
   access) or the `aspnet_regiis` decrypt switch in command position; an **output-only** command (`echo` /
   `Write-Host` / `Write-Output` of the words and nothing else) is never KEY, whatever it prints. **"Ambiguous =
   alert-only"**: a KEY form that cannot establish a read on a platform - the targeted `.config` element search
   everywhere, and every wildcard approximation on a platform without regex (FortiEDR) - is a Medium, alert-only
   signal (still the KEY step of AIA-SEQ) and drives no automated action (no kill, quarantine, isolation, Malicious
   classification or IP block). **KEY PROVEN vs KEY EXPRESSION.** A command-line regex cannot separate executed code
   from a quoted string inside a larger command: `powershell -c "Write-Output 'GetSection(system.web/machineKey)';
   Get-Date"` reads nothing, yet the key expression is inside a PowerShell invocation and the literal exclusion only
   covers a command that is *entirely* an output literal. So AIA-03 is split: **KEY PROVEN** (the `aspnet_regiis.exe`
   process image under the worker with `-pd` / `-pdf` / `-px` on its own command line - a structural proof) stays High
   and is the **only** KEY form that may drive an automated action on its own (same classes / modes as the AIA-03 High
   action before); **KEY EXPRESSION** (every PowerShell / reflection / GetSection / `$obj.ValidationKey` /
   ConnectionStrings form) is still **High severity, pages** and still the **KEY step** of AIA-SEQ, but **never**
   drives an automated action on its own on any platform (no isolation, kill, quarantine, Fusion containment, FortiEDR
   Malicious / Terminate, S1 Network Quarantine). The literal exclusions stay as noise reduction.
4. **Every High host action** (kill, block-write at High, quarantine, isolate) therefore comes from `AIA-SEQ` (≥ 3
   distinct steps) or `AIA-03` **KEY PROVEN**. This is a **fixed safety invariant** in the test lab (S11): it is
   checked against the alert's own step list **and** the scenario's ground-truth step annotations (a stand-alone KEY
   action needs a ground-truth `key: proven` event on the host), so a benign scenario can never reach it; **S14**
   fails any automated action keyed on a KEY EXPRESSION rule, on every alert, on the action models and on the
   production text (mutation-tested).
5. **Residual risk (documented, accepted):** a printed key string inside a larger script still counts as **one KEY
   step** in AIA-SEQ. A sequence High also needs two **other** distinct steps on the same host within 60 min, at least
   one EDR-seen; the KEY step alone never acts.
6. **Window exactness and de-duplication.** No evaluation may exceed the 60-min span (shifted 60-min copies with an
   exact span check, otherwise alert-only). The host-scoped IMPAIR is anchored **before** it is counted. Scheduled
   sequence rules evaluate event-time windows ending at each step, with a lookback that covers the schedule and the
   ingestion lag (Defender 4 h, Sentinel 105 min, LogScale 95 min, SentinelOne 75 min with the newest 10 min ignored
   and an exact span check). No silent caps. Alerts are de-duplicated **once per host per rolling 60 min across all
   sequence rules**, never in fixed buckets, and each run reports only newly eligible window ends (Sigma: a
   documented, lab-tested backend throttle requirement).

### Steps (one definition; reference predicates are case-insensitive RE2, matched on the process command line / image)

Lineage = verified process ancestry (cross-platform rule 2: a web-worker image as the parent or grandparent, or a
lifetime-unique process join to one); every host step needs it except the host-scoped IMPAIR form. Approved deployment
tools, allowlisted hosts and the existing exclusions of each parent rule (Temporary ASP.NET Files, `work\Catalina`,
CMS / deploy folders) apply.

| Step | Host evidence (EDR, worker lineage) | Folds | Reference predicate |
|---|---|---|---|
| FINGERPRINT | **web-log activity against THIS host that fingerprints / probes it**, attributed by the server-logged identity (never the client `Host` header), from **any** source IP: exploit-shaped requests (AIA-07), .NET build enumeration (AIA-07 build branch), a systematic sweep (AIA-09), reached-the-code without execution (AIA-08w that is not the VERIFY marker probe, i.e. answered 500; and the EDR AIA-08 form - App_Web compile / AV exploit detection with no child - where the SIEM sequence holds it: LogScale, FortiSIEM; Sentinel's FINGERPRINT is web-log only), AI / LLM-endpoint probing (AIA-10). **One step however many events; may precede the window's first post-exploit step by up to 24 h; never the EDR step; never completes a window.** **Targeted probing only ("FINGERPRINT = targeted probing" below): such activity counts only when it is (a) exploit-shaped (`EXPLOIT_SHAPE` / the AIA-08w code shape, or the EDR AIA-08 form) or (b) from a narrow source (the source probed at most `FP_MAX_SERVERS` = 2 distinct servers of the site in the lookback window); build enumeration, traversal, sweeps and LLM-endpoint probing count only through (b).** EDR-only platforms (no web logs) cannot see it | AIA-07, AIA-08 / 08w, AIA-09, AIA-10 | the parent rules' own predicates (qualifying requests of a detection of that rule on that host); (a) `EXPLOIT_SHAPE` = `”\|“\|＂\|%E2%80%9[CD]\|%EF%BC%82\|Shared.Sub\|#If.P\|#Const.P\|End.Sub\|X-Marker\|WScript\.Shell\|HttpContext\.Current` on the request stem + query (raw or URL-decoded) or the AIA-08w code shape, on a request not answered 200 and not 500 with exec / secret code |
| VERIFY | marker / sentinel echo (the AIA-01 MARKER), or `whoami` / `hostname` (Linux `id`) as the image or a whole command token | AIA-01, AIA-02 discovery (part) | image `^(whoami\|hostname\|id)(\.exe)?$`; cmd `(^\|[\s"'&\|;(\\/])(whoami\|hostname)(\.exe)?([\s"'&\|;)]\|$)` |
| RECON | `net user/group/localgroup/view/share/session/accounts/config`, systeminfo, ipconfig, nltest, quser, tasklist, netstat, arp, nslookup, dsquery, `Get-CimInstance` / `Get-WmiObject Win32_`, `Get-AD*`, directory listing (`dir`, `tree`, `Get-ChildItem`, `Directory.GetFiles`), a **whole-file** read of `web.config` / `machine.config` (`type`, `more`, `gc`, `cat`) | AIA-02 discovery | image `^(ipconfig\|systeminfo\|nltest\|quser\|qwinsta\|tasklist\|netstat\|arp\|route\|nslookup\|dsquery\|query\|uname\|ifconfig)(\.exe)?$`; cmd `\bnet1?(\.exe)?\s+(user\|group\|localgroup\|view\|share\|session\|accounts\|config)\b\|\b(ipconfig\|systeminfo\|nltest\|quser\|qwinsta\|tasklist\|netstat\|nslookup\|dsquery)(\.exe)?\b\|get-ad(user\|computer\|group)\|get-(wmiobject\|ciminstance)\s+win32_\|/etc/passwd\|(^\|[\s&\|;(])(dir\|tree)(\s\|$)\|\bget-childitem\b\|directory\]?::?\.?get(files\|directories)\|\b(type\|more\|get-content\|gc\|cat)\b.*\b(web\|machine)\.config\b` (net `/add` is PERSIST) |
| NETRECON | **the host itself conducting network / identity reconnaissance**, the server as the SOURCE, keyed per host on its own sliding timeline: (a) command form under the worker lineage (AD / domain enumeration: `net user/group/accounts ... /domain`, `net view /domain`, `nltest`, `dsquery`, `Get-AD*`, PowerView-style `Get-Net*` / `Get-Domain*` / `Invoke-ShareFinder` / `Find-LocalAdminAccess`, `nmap` / `masscan` / `portqry` / `adfind` / `sharphound`, ping / `Test-Connection` / `Test-NetConnection` loops, SRV lookups of `_ldap._tcp`); (b) network burst (≥ 20 distinct internal destination IPs, or ≥ 15 distinct ports on one internal destination, in a sliding 5 min - connections or attempts, ICMP included; or ≥ 30 LDAP 389 / 636 / 3268 / 3269 connections in 5 min from a **child** of the web worker - the worker's own LDAP binds are application behaviour); (c) authentication spray (≥ 10 distinct accounts failing authentication in a sliding 10 min with this host as the source: 4625 workstation / source address, 4771 client address, Defender for Identity / EDR logon failures). Excluded: allowlisted sources (district scanners, monitoring / backup / management servers, SCCM / Intune) and inventory role `scanner` / `management` / `dc` (DC replication). EDR network events = EDR-seen step; east-west firewall logs = network-log step; auth logs = auth-log step (neither is EDR) | AIA-02 discovery (domain part), new AIA-14 | command: `\bnet1?(\.exe)?\s+(user\|group\|accounts\|view)\b.*\s/do(main)?\b\|\bnltest(\.exe)?\b\|\bdsquery(\.exe)?\b\|\bget-ad(user\|computer\|group\|groupmember\|domain\|domaincontroller\|trust)\b\|\bget-(net\|domain)(user\|group\|groupmember\|computer\|controller\|trust\|share\|session\|loggedon)\b\|\binvoke-(sharefinder\|userhunter)\b\|\bfind-localadminaccess\b\|\b(nmap\|masscan\|portqry\|adfind\|sharphound)(\.exe)?\b\|\bfor\s+/l\b.*\bping\b\|\b1\.\.\d+\s*\\|\s*(%\|foreach-object)\s*.*\b(test-connection\|test-netconnection\|ping)\b\|_ldap\._tcp`; image `^(nltest\|dsquery\|nmap\|masscan\|portqry\|adfind\|sharphound)(\.exe)?$`; burst thresholds above |
| WRITE | a script page written into a web root: the full AIA-04a predicate (file event), or a non-decode AIA-04b destination (`echo` / `Set-Content` / `Out-File` / `WriteAllBytes` / `WriteAllText` into the parsed page destination, quote-aware), **unless** the writing process is itself a DECODE / DOWNLOAD step | AIA-04a, AIA-04b (echo / write branches) | AIA-04a file predicate; AIA-04b destination regex without the decode verbs |
| DECODE | certutil `-decode` / `-decodehex`, `FromBase64String`, `base64 -d` **into a page** (the AIA-04b parsed output destination) | AIA-04b (decode branch) | AIA-04b destination regex with `(certutil\|[-/]decode(hex)?\|frombase64string\|base64\s+(-d\|--decode))` on the line |
| DOWNLOAD | download cradle from the worker tree: certutil `-urlcache` / `-verifyctl`, `bitsadmin /transfer`, `DownloadString/File/Data`, `Invoke-WebRequest` / `iwr` / `irm`, `Start-BitsTransfer`, `Net.WebClient`, `curl` / `wget` with a URL | AIA-02 download, Falcon AIA-02s | the AIA-02 download regex |
| PRIVESC | potato / PrintSpoofer tools, and credential access other than KEY: LSASS / SAM / NTDS dumping, `cmdkey /list`, `vaultcmd`, `findstr` for passwords | AIA-02 credential (part) | `godpotato\|printspoofer\|juicypotato\|sweetpotato\|efspotato\|badpotato\|roguepotato\|localpotato\|sekurlsa\|lsass\|comsvcs(\.dll)?[ ,]+#?(minidump\|24)\|ntds\.dit\|reg(\.exe)?\s+save\s+hklm\\(sam\|security\|system)\|cmdkey(\.exe)?\s+/list\|vaultcmd\|findstr\b.*\bpassword\|/etc/shadow`; image `procdump(64)?.exe`, `mimikatz.exe`, `ntdsutil.exe`, `*potato*.exe` |
| KEY | an **actual** machineKey / config-secret access under worker lineage, in **three tiers**: **KEY PROVEN** = the `aspnet_regiis.exe` **process image** (FileName / image field, never a command-line string) with worker lineage (parent or grandparent) and `-pd` / `-pdf` / `-px` on its own command line (AIA-03, High alone, **the only KEY form that may act alone**); **KEY EXPRESSION** = the KEY READ expression below **minus** the aspnet_regiis command-position string, i.e. the key expression inside a PowerShell invocation (High, pages, KEY step, **never an automated action alone**); **KEY SEARCH** (below). The KEY **step** covers (READ or SEARCH, NOT `KEY_LITERAL`): the aspnet_regiis process matches the command-position branch. Tiers: **KEY READ** = an **executable** read (High alone, AIA-03; only its PROVEN form acts): the key expression inside a PowerShell invocation (MachineKeySection / `ValidationKeyInternal` / `DecryptionKeyInternal` / `s_autogenKeys` reflection **call** `GetField(` / `GetProperty(` / `GetMethod(` / `GetMember(s)(` / `InvokeMember(`, `$obj.ValidationKey` / `.DecryptionKey`, `GetSection("system.web/machineKey")`, XML dot-access `.'system.web'.machineKey`, `ConfigurationManager]::ConnectionStrings`) or `aspnet_regiis -pd/-pdf/-px` in command position; **KEY SEARCH** = a targeted `findstr` / `Select-String` / `grep` of the `<machineKey>` / `<connectionStrings>` element of `web.config` / `machine.config` / `*.config` (a KEY step; **alone = alert-only Medium step signal**, never an action). **Neither** when the command is output-only (`KEY_LITERAL`: `echo` / `Write-Host` / `Write-Output` / `Write-Verbose` / `Out-Host` of a literal and nothing else) | AIA-03 (PROVEN: image `^aspnet_regiis\.exe$` + switch `\s[-/]p(d\|df\|x)\b`), AIA-03e / Falcon 03a-03b2 / FortiEDR 03s / Sigma `aia03_key_expression` (EXPRESSION), AIA-02 KEY signal (SEARCH) | EXPRESSION = READ without its last alternative (the `aspnet_regiis` command-position string); READ `\b(powershell\|pwsh)(_ise)?(\.exe)?\b.*(\bmachinekeysection\b.*\b(getmethod\|getfield\|getproperty\|getmembers?\|invokemember)\s*\(\|\b(getmethod\|getfield\|getproperty\|getmembers?\|invokemember)\s*\(.*\b(machinekeysection\|validationkeyinternal\|decryptionkeyinternal\|s_autogenkeys)\b\|(\$[\w:]+\|\))\.(validationkey\|decryptionkey)\b\|getsection\(\s*["']?(system\.web/machinekey\|connectionstrings)\|'system\.web'\.machinekey\|configurationmanager\]?(::\|\.)connectionstrings)\|(^\|[\\/]\|[&\|;(]\s*\|\s/[ck]\s+"?)aspnet_regiis(\.exe)?"?\s+(.*\s)?[-/]p(d\|df\|x)\b`; SEARCH `\b(findstr\|select-string\|sls\|grep)\b.*\b(machinekey\|validationkey\|decryptionkey\|connectionstrings?)\b.*(\b(web\|machine)\|\*)\.config\b\|\b(web\|machine)\.config\b.*\\|\s*(findstr\|select-string\|sls\|grep)\b.*\b(machinekey\|validationkey\|decryptionkey\|connectionstrings?)\b`; KEY = READ or SEARCH, and NOT `KEY_LITERAL` `(^\|\s[-/]c(ommand)?\s+)["']?\s*(echo\|write-(host\|output\|verbose)\|out-host)(\s+('[^']*'\|"[^"$]*"\|[^'"$&\|<>;()]*))?\s*["']?\s*$` |
| PERSIST | scheduled task / service / run key / WMI subscription / new account from the worker tree | AIA-02 persistence | the AIA-02 persistence regex (includes `net user ... /add`) |
| IMPAIR | (a) lineage form: AV / EDR / log / firewall tamper by the worker tree (`Set-MpPreference ... -Disable`, `Add-MpPreference -Exclusion*`, `sc stop/delete/config` of Defender services, `fltmc unload`, `wevtutil cl`, `Clear-EventLog`, `auditpol /clear`, `bcdedit`, `vssadmin delete`, `advfirewall set`); (b) host-scoped form: the AIA-06 impairment predicate (tamper command, EDR-killer binary, driver from temp / ProgramData or a known-vulnerable driver name, **unsigned** service from temp / ProgramData, tampering attempt) on the same host, counted only when another step of that host lies in the 30 min before it (AIA-06's anchor window, not the 60-min sequence window) | AIA-06, AIA-02 defence evasion (tamper part) | AIA-06 TAMPER / KILLER / TEMPDIR / VULNDRV predicates; AIA-02 evasion regex minus its decode / `-enc` parts |

- **Precedence** (one event = one step): KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON >
  RECON > VERIFY > FINGERPRINT. `cmd /c net user & echo ENDNMSS` is RECON; `powershell ... DownloadFile(...); echo
  NEMESIIS-DL:OK` is DOWNLOAD; `net group "Domain Admins" /domain` and `nltest /dclist:` are NETRECON (never also
  RECON); a marker probe answered 200 is VERIFY, never also FINGERPRINT.
- **One underlying activity = at most one step, on every step emitter** (the marker / VERIFY rules included): `echo
  TEST-END & ipconfig` is RECON only. Branches are de-duplicated by event identity before counting: the host-scoped
  IMPAIR branch never re-counts a process event the lineage branch classified (`sc config WinDefend` is PERSIST only);
  a file event is classified by its writer's command line with the full precedence (DECODE is suppressed when the same
  writer is DOWNLOAD); a web DECODE needs the same parsed page destination as the host predicate (`certutil -decode`
  into a `.txt` is no step).
- **Not a step** (hunting only): other decodes (`certutil -decode` into a non-page file), `-EncodedCommand`, App_Web
  compile without execution (AIA-08), AV detections (AIA-08b), outbound to listed infrastructure (AIA-11o), LLM API
  use (AIA-12), bare key-name tokens (`AIA-03n`).
- **AIA-02 is the step-signal rule** "Risky step under a web worker" (Medium, one alert per step event for
  VERIFY-by-`whoami`, RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR; no host action). Its stage regexes are cut
  into the steps above; three distinct steps inside 120 s are simply a sequence (AIA-SEQ).
- **AIA-06 is the IMPAIR step.** Its anchor is **any step signal of the same host** in the 30 min before the
  impairment (the anchor's step, confidence and provenance are carried). AIA-06 itself is Medium (Falcon 06a-06d keep
  their approved T0 Kill / Block); it raises the host to High only by completing a sequence.

### Web steps and the web-only rule

- **Web-only never isolates or kills.** Web-log corroboration (≥ 2 distinct command- / secret-bearing requests from
  one source in a sliding 30 min, cross-platform rule 13) **stays "High" for IP block and page only**. That is
  consistent with the sequence model: its actions (validated single-attacker-IP block + page) are exactly the Medium
  cell's plus the page, and it never reaches a host action. The label is kept so routing (page vs notify) does not
  change.
- **Conservative rule: a web step counts on a HOST sequence only when it is tied to that host** - the request was
  logged **by that server** (Sentinel `W3CIISLog.Computer`, the LogScale IIS source host, the FortiSIEM IIS reporting
  device), never through the client-chosen `Host` header - **and the window also holds at least one EDR-evidenced step
  of that host.** An all-web sequence never makes `AIA-SEQ`. The web step is classified from a code-ran request
  (status 200 or 500) with the parsed command / code content of that step (whole command tokens, cross-platform rule
  8; URL-decoded), one step per request, precedence KEY (AIA-03w secret tokens) > DOWNLOAD (download cradle command
  content, or in-code `DownloadString` / `DownloadData` / `HttpWebRequest` / `WebRequest.Create` that writes no file) >
  DECODE (`certutil -decode` / `base64 -d` command content) > WRITE (in-code file writes: `File.WriteAllBytes /
  WriteAllText / AppendAllText`, `StreamWriter`, `SaveAs(`, `DownloadFile(` - **including `FromBase64String` into a
  file**: the EDR sees that same action as the worker's page write, so it is WRITE on both sides and counted once) >
  RECON (`MapPath`, `AppDomainAppPath`, `Directory.GetFiles/GetDirectories`, recon command words) > VERIFY (`whoami` /
  `hostname` command, or an AIA-08w inline code request answered 200 that carries none of the above: the marker
  probe). **A command handed to a shell** (a logged command header, a command parameter to a shell page, or a command
  string inside an in-code `Exec(` / `Process.Start(`) is classified with the **host** step predicates of the table
  above (the EDR sees the same command as a process): `cmd=type web.config` is RECON on both sides, `findstr
  connectionString web.config` is KEY on both sides. The in-code tokens (AIA-03w secret tokens read in-process, file
  writes, MapPath ...) apply only to code that runs inside the worker. A web step and the EDR event of the same action
  therefore land on the same step name and never inflate the distinct count. **The precedence is the same for 200 and
  500** (a 500 still ran the code): `TransmitFile(MapPath("~/web.config"))` answered 500 is KEY, not RECON. **Web
  VERIFY is only the marker probe** (the AIA-08w shape: answered 200, no exec / file / secret token) or a `whoami` /
  `hostname` command: reading back staged output (`Response.WriteFile` / `TransmitFile` of a temp file) is the tail of
  an earlier counted action, not a step.
- **Where web steps join:** Sentinel, LogScale and FortiSIEM (they hold both the web log and the EDR rows). Defender
  XDR and Falcon IOA have no web log: their `AIA-SEQ` counts EDR steps only, so an in-process chain (marker and
  MapPath run inside w3wp and leave no process) reaches High there only with three EDR steps - deploy the Sentinel /
  LogScale / FortiSIEM sequence beside them. Sigma counts EDR steps (process_creation + file_event, one cross-category
  correlation). The analyzer reads web and firewall logs only: it scores and blocks on its own rules and never raises
  `AIA-SEQ` (documented in `analyzer/README.md`).

### Response per confidence

| Situation | Result |
|---|---|
| One marker command / page write / decode under the worker | Medium step signal: notify / page, Medium IP-block path, T0 prevention (Falcon block-write of the page, ASR); no isolation, no kill beyond T0 |
| At least 3 distinct steps in 60 min on one host (three stages inside 120 s included) | `AIA-SEQ` High: the matrix High cell (isolation C/D/E Full, A/B per matrix) |
| Actual machineKey / config-secret read | High (AIA-03 = KEY) + rotate machineKey and connection strings |
| Key-name substring (`MachineKeyMonitor.exe`) | hunting only (`AIA-03n`) |
| Impairment after another step of the host | Medium IMPAIR step; High only by completing a sequence |
| Web corroboration (at least 2 requests) | High label for IP block + page only (never a host action) |

## Host kill chain + per-host windows

Applied on **every** platform; this section is part of the single definition above ("High = sequence", steps table).

**A. Windows keyed per host, sliding.** Every window, throttle, anchor and corroboration is evaluated on **each host's
own sliding event-time timeline**: the AIA-SEQ window, the IMPAIR anchor, the FINGERPRINT lookback, the NETRECON
bursts, the AIA-07 / AIA-09 probe windows, the AIA-03w / AIA-05 corroboration, the score window and the alert
throttles. A window may additionally key on the source (corroboration and probing are per source **and** per host) but
**never merges hosts**, and no shared fixed time bucket may split or merge a host's events (no KQL `bin()` /
`bin_at()`, LogScale `bucket()` / `timeChart()`, S1 `timebucket()`, FortiSIEM tumbling windows used as a window
approximation). Where a platform genuinely cannot evaluate a sliding per-host window, the approximation is
**ALERT-ONLY** (marked `ALERT-ONLY APPROXIMATION` in its code, never in a block / kill / isolate path) and documented
in the platform README. Fixed invariant **S13** (test lab): every actionable rule (any automated action in its
platform's action model) and every AIA-SEQ / AIA-14 rule has a reviewed window entry
(`testlab/window_keys/<platform>.py`) whose per-host-key and sliding literals are present in the rule, and no fixed
bucket appears in rule code outside an alert-only block; mutation-tested every run. Behavioural scenarios: steps
straddling a clock-hour boundary still form the chain (atk50), a sweep straddling a 5-min boundary is still AIA-09
(atk51), two hosts' steps never combine (atk52).

**B. Host kill chain = the entry-point host.** The chain is everything that happened **to and on that host**:
1. **FINGERPRINT** (steps table) is the lowest step: activity against that host that fingerprints / probes it (AIA-07
   exploit shapes and build enumeration, AIA-08w without VERIFY and the EDR AIA-08 form on LogScale / FortiSIEM,
   AIA-09, AIA-10), attributed by the **server-logged identity** (Sentinel `W3CIISLog.Computer`, the LogScale IIS
   source host, the FortiSIEM reporting device; never the client `Host` header) from **any** source IP - different
   sources may fingerprint and later exploit the same host. **It counts only when the probing is TARGETED at this host -
   exploit-shaped (a) or from a narrow source (b)** ("FINGERPRINT = targeted probing" below, the single definition of
   (a), (b) and the tunable `FP_MAX_SERVERS`).
2. FINGERPRINT counts as **one** step toward the ≥ 3 distinct steps (ten probes = one step).
3. FINGERPRINT may precede the host's **first post-exploit step** by up to **24 hours**; the post-exploit steps
   (VERIFY, RECON, NETRECON, WRITE, DECODE, DOWNLOAD, PRIVESC, KEY, PERSIST, IMPAIR) still lie inside the sliding
   60-min window, and a window ends only at a post-exploit step. Precedence: FINGERPRINT is below VERIFY and is never
   the same activity as a post-exploit step (a marker probe answered 200 is VERIFY).
4. **Isolation / host containment requires ≥ 1 EDR-seen post-exploit step** in the chain. A FINGERPRINT never
   satisfies it, whatever its source. A chain of web-log-only (or network-log / auth-log-only) steps - FINGERPRINT,
   web KEY / RECON / VERIFY tied to the host - = IP block + page only (the web rules' validated single-attacker-IP
   path and the corroborated web High); it never makes AIA-SEQ.
5. **FINGERPRINT never causes any action on its own:** the source-IP logic of AIA-07 / 09 / 10 applies as usual
   (Medium / Low). Web KEY (AIA-03w) and web RECON count when tied to the host, as part of the host chain.
6. **EDR-only platforms** (Defender XDR, Falcon IOA, SentinelOne, FortiEDR's own queries) have no web logs and cannot
   see FINGERPRINT: their AIA-SEQ counts the post-exploit steps they see. Another reason to ingest IIS logs into the
   SIEM sequence (Sentinel / LogScale / FortiSIEM; FortiEDR's sequence runs in FortiSIEM and gets FINGERPRINT there).
   Defender's hourly custom detections cannot look back 24 h (4-h lookback): no FINGERPRINT there by design.
7. **Platform forms:** Sentinel `FpSteps` (W3CIISLog by `Computer`, `queryPeriod` 26 h, `StepCount = PostCount +
   iff(FpN > 0, 1, 0)`, `EdrSteps` over post-exploit steps only); LogScale `FPROWS` joined on `seq_host` (`start=26h`;
   `steps_60m >= 3 or (steps_60m >= 2 and fp_ok = 1)`; never a stream row); FortiSIEM watch list `AIA-Fingerprinted`
   (24-h expiry after the last addition, [ASSUMPTION]) + rule `AIA-SEQ-fp High` - the watch list is read at the
   completing step, so it is up to 60 min stricter than item 3 (it can only miss, never promote); FortiEDR's sequence
   gets it through that FortiSIEM rule. (Targeted probing: Sentinel `Exploit` / `FpBreadth` / `FpMaxServers`, LogScale
   `fp_x` / `AIA-FP breadth`, FortiSIEM form (a) only through the feeder `AIA-SEQ-fx` - below.)

**NETRECON.** The host itself conducting network reconnaissance is part of its kill chain: a distinct step **between
WRITE and RECON** in the precedence (steps table: command form, network-burst form, spray form, exclusions). One
activity = one step: `net group "Domain Admins" /domain` is NETRECON, not also RECON. Sources: EDR network events
(DeviceNetworkEvents, Falcon NetworkConnectIP4, S1 `dst.ip.*`, Sysmon 3; FortiEDR network fields unverified) =
**EDR-seen** step; east-west firewall logs with the server as the source (FortiGate / PAN through Sentinel
`CommonSecurityLog`, LogScale, FortiSIEM, the analyzer's firewall input) = **network-log** step (not EDR); Windows /
identity authentication logs (4625 / 4771 through the SIEM, Defender for Identity `IdentityLogonEvents`, Falcon
`UserLogonFailed2`) = **auth-log** step (not EDR). The step signal is **AIA-14** (Medium, notify / page only - the
source is the site's own server, so never an IP block; host action only through AIA-SEQ). Web servers should rarely
trip it: the thresholds are conservative, the worker's own LDAP binds are excluded, and districts allowlist their
scanners and management servers. What each platform cannot see is documented in its README (Sigma: network_connection +
a value_count correlation, no auth spray; analyzer: firewall exports only, AIA-14 alert-only; FortiEDR: network event
fields unverified, command form only; S1: scheduled PowerQuery, alert-only).

**Response notes (host kill chain):**

| Chain on one host | Result |
|---|---|
| FINGERPRINT (targeted: exploit-shaped, or a narrow source) at T-20 h + VERIFY + RECON within 60 min, ≥ 1 EDR step | **High** (`AIA-SEQ`): the matrix High cell (isolation C / D / E Full) on the SIEM sequences; EDR-only platforms see 2 steps = Medium |
| Exploit-shaped probe (any source, any breadth) at T-18 h + VERIFY + RECON (EDR) within 60 min | **High** (`AIA-SEQ`) on Sentinel / LogScale / FortiSIEM (+ FortiEDR through it) (targeted probing, form (a); test lab atk59) |
| Background sweep of 3+ servers of the site (build enumeration, LLM paths, traversal; no exploit shape) + VERIFY + RECON | **Medium** (not targeted: no FINGERPRINT; test lab atk58) |
| Narrow-source enumeration (≤ 2 servers, no exploit shape) + VERIFY + RECON (EDR) | **High** on Sentinel / LogScale (form (b)); Medium on FortiSIEM / FortiEDR (form (a) only) (test lab atk60) |
| FINGERPRINT + one post-exploit step | Medium (step signals; source-IP block of the prober as before) |
| FINGERPRINT 30 h before VERIFY + RECON | Medium (outside the 24-h lookback) |
| VERIFY + RECON + NETRECON (scan / spray from the host) within 60 min, ≥ 1 EDR step | **High** (`AIA-SEQ`) |
| NETRECON alone, or with one other step | Medium (`AIA-14` notify / page; no IP block, no host action) |
| Any chain with web / network / auth-log steps only | IP block of the validated attacker IP + page (web rules); never AIA-SEQ, never isolation |

Test lab: ground-truth steps `FINGERPRINT` / `NETRECON`, S11 accepts FINGERPRINT as one step (≤ 24 h before the first
post-exploit step, never the EDR step), new S13, `seq_high.at_by` (per-detector completion when a platform cannot see
a step), generator `auth_failure` events (4625 / 4771 on the DC, `IdentityLogonEvents`, `SecurityEvent`,
`UserLogonFailed2`), internal `network_conn` destinations (`RemoteIPType` Private), inventory `Role` column; scenarios
atk50-57 and bn33-34; named mutations for the 24-h lookback, FINGERPRINT counted once, per-host keying and the
NETRECON thresholds on every platform that implements them.

### FINGERPRINT = targeted probing

**FINGERPRINT counts only for TARGETED probing.** This section is the single definition of the narrowing; everything
else in "Host kill chain + per-host windows" (per-host sliding windows, the 24-h lookback, one step, never the EDR
step, never a window end, attribution by the server-logged host name, any source IP, NETRECON / AIA-14, S13) applies
as written.

**Rationale.** Internet-facing IIS servers receive large numbers of qualifying probe requests every day from
background scanners, almost none linked to the exploiting source. Without the narrowing, FINGERPRINT would be
practically always present, and High would effectively need only two post-exploit steps on any internet-facing server.
Probing should only count when it says something about an attack on THIS host.

**Definition.** A FINGERPRINT-class request (steps table) counts only when it is

- **(a) exploit-shaped:** the request carries the payload-free shape of the exploited flaw / web-shell code -
  `EXPLOIT_SHAPE` (the NemesIIS directive quote `”` / `“` / `＂` and its encodings, the inline-code / web-shell markers
  `Shared Sub`, `#If P`, `#Const P`, `End Sub`, `X-Marker`, `WScript.Shell`, `HttpContext.Current`; reference regex in
  the steps table) or the AIA-08w inline-code shape (answered 404 / 4xx, or 500 without exec / secret code: a request
  answered 200, or 500 with exec / secret code, ran code and is a step or its read-back, never a fingerprint) - or the
  EDR AIA-08 form (the exploit reached this host's code). **Not** exploit-shaped on their own: plain .NET version /
  build enumeration (`WinSxS` / `aspnet_webadmin` / `aspnet_client` build paths), traversal and encoding variants
  (generic scanner shapes), AIA-09 sweeps and AIA-10 LLM-endpoint probing;
- **(b) from a narrow source:** the request's source probed **at most `FP_MAX_SERVERS` = 2** distinct servers of the
  site (by the server-logged host name; a probe = a FINGERPRINT-class request or any request answered 4xx) in the
  lookback window `[first post-exploit step - 24 h, completing step]`. A background sweeper that hit 3+ of the site's
  servers does not qualify. **`FP_MAX_SERVERS` (N) is a named tunable** on every platform that computes (b) (Sentinel
  `let FpMaxServers = 2;`, LogScale `test(fp_breadth <= 2)` / `FP_MAX_SERVERS`, the lab `_seq.FP_MAX_SERVERS`); **N =
  0 disables (b)** (exploit-shaped only). Breadth is only as good as the platform's coverage: a site that ingests the
  web logs of fewer than three internet-facing servers sees every source as narrow, so DEPLOY recommends N = 0 there.

A platform may count the breadth over a **superset** of the lookback window (Sentinel: the whole `FpLookback` read;
LogScale: the 26-h search) - it can only make a source broader (miss), never promote. **Platforms that cannot compute
(b) use (a) only and say so:** FortiSIEM (its `AIA-Fingerprinted` watch list records the host when the probe arrives
and cannot take it back when the source later turns broad, so (b) there could only promote wrongly; the feeder is the
single-event rule `AIA-SEQ-fx` on `<EXPLOITSHAPE>` plus AIA-08 and AIA-08w answered 500; AIA-07 / 09 / 10 incidents do
not feed it) and FortiEDR through it. Defender XDR, Falcon IOA, SentinelOne and FortiEDR's own queries have no
FINGERPRINT at all (no web log); Sigma cannot express it; the analyzer never raises AIA-SEQ.

| Platform | (a) exploit-shaped | (b) narrow source (N) |
|---|---|---|
| Sentinel (`AIA-SEQ_HostSequence.yaml`) | `Exploit = Directive07 or CodeMark07 or Code08` (the AIA-07 markers split into `CodeMark07` and `Enum07`) | `FpBreadth` per `cIP` over `FpAll` (resolved or logged server name; probe-shaped or 4xx), `let FpMaxServers = 2;` |
| LogScale (`aia_logscale.md`, FPROWS) | `fp_x` (FPX on the decoded `u`, CODESHAPE, Falcon AIA-08); an exploit-shaped row counts with or without a detection | saved search `AIA-FP breadth` (26 h, per `source.ip`, distinct `host.name`), `test(fp_breadth <= 2)` |
| FortiSIEM / FortiEDR | `<FPRULES>` = `^AIA-(08\|SEQ-fx) ` + 08w answered 500; feeder `AIA-SEQ-fx` | **not used** (watch list cannot be retracted); N not applicable |
| Defender XDR, Falcon IOA, SentinelOne | no FINGERPRINT (no web log) | - |
| Sigma | not expressible (no 24-h cross-correlation) | - |
| Analyzer | never raises AIA-SEQ; its AIA-07 / 09 / 10 output is not affected | - |

**Test lab.** Ground truth: a `FINGERPRINT` event may carry `fp: exploit`; **S11** counts a ground-truth FINGERPRINT
only when it is annotated exploit-shaped or its source's ground-truth probes reached at most 2 hosts in the exact
lookback window (fixed in `run_tests.py`, independent of the platforms' N). Scenarios atk58 (sweeper of 3 servers + 2
EDR steps = Medium everywhere), atk59 (exploit-shaped probe of 4 servers from X, 2 EDR steps from Y 18 h later = High
at the RECON step on Sentinel / LogScale / FortiSIEM / FortiEDR), atk60 (plain build enumeration of exactly 2 servers,
the N boundary, + 2 EDR steps = High on Sentinel / LogScale; FortiSIEM / FortiEDR accepted Medium, form (a) only);
atk53-55 annotated `fp: exploit` (their probes carry the NemesIIS directive). Named mutations for (a) (shape sets
broadened to enumeration, the code-ran exclusion dropped), (b) (gate dropped, breadth keyed per host, 4xx probes
dropped from the breadth, FortiSIEM claiming (b)) and N (raised to 3) on Sentinel, LogScale, FortiSIEM and FortiEDR.

## Response matrix (asset class × confidence)

**High** = `AIA-SEQ` (≥ 3 distinct steps on one host: post-exploit steps in a sliding 60 min, FINGERPRINT up to 24 h
before them as one step - **targeted probing only**: exploit-shaped or from a source that probed ≤ `FP_MAX_SERVERS` =
2 servers of the site - at least one post-exploit step with EDR evidence) or `AIA-03` (actual key / config-secret
read; **review 11:** its host actions only for **KEY PROVEN** - the `aspnet_regiis.exe` image under the worker - while
KEY EXPRESSION is High for paging only, the Medium cell's actions plus the page); for web-only evidence, the
corroborated web High (IP block + page only). **Medium** = 1-2 step signals and the other Medium rules: notify / page,
the validated single-attacker-IP block, T0 prevention only.

Asset classes:
- **A:** identity/core (DC, AD FS, CA, Entra Connect, security consoles).
- **B:** critical single-instance service (SIS / self-service, ERP, payment, single-box main site).
- **C:** redundant or low-impact internet-facing (pool node, departmental, test).
- **D:** internal non-critical server.
- **E:** endpoint.
- **Untagged = B.**
- **Role vocabulary (fixed):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`,
  `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is
  ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).
- **Role `hosting`:** shared / student web hosting servers. **Alerts and paging only - no automated host or network
  action of any kind**, whatever the class or Mode (below).

| | High | Medium | Low |
|---|---|---|---|
| A | auto: block IP (no expiry, human release), kill process, quarantine file; **page now**; isolation human-approved (target < 15 min) | auto-block IP, page; T0 prevention only | notify, watch |
| B | auto: block IP, kill process tree, quarantine file, recycle app pool; isolation is **one-click** | auto-block IP, notify; T0 prevention only | digest |
| C | **auto-isolate** + block IP + collect investigation package | auto-block IP, notify; T0 prevention only | digest |
| D | auto-isolate + block IP | block IP, notify; T0 prevention only | digest |
| E | auto-isolate | notify; T0 prevention only | digest |
| Role `hosting` (any class, 2026-12-13) | **alert + page only**: no automated action of any kind | notify / page as the class; **no** IP block, no T0 action from the pack | as the class |

- **Class A High, precisely:** automatic **process kill** (where the platform has one) and automatic **file
  quarantine** of the dropped file, plus an immediate page. The class A **human-release** rule covers **IP blocks
  only** (no expiry; a person releases them), and **isolation is human-only** on class A. Quarantine is reversible and
  file-scoped, so it is not a "human release" action. Defender has no kill action: class A = quarantine (FILE-SAFE
  rules) + page.
- **High = sequence:** the High column's host actions (kill, quarantine, isolation) come only from `AIA-SEQ` (≥ 3
  distinct steps on one host in a sliding 60 min, at least one EDR-evidenced) or `AIA-03` **KEY PROVEN** (the
  `aspnet_regiis.exe` image under the worker; review 11 - a KEY EXPRESSION High pages and never acts alone). A single
  step signal (marker, page write, decode, recon, download, impairment ...) is Medium: notify / page, the validated
  single-attacker-IP block, and only the approved T0 prevention (Falcon IOA page-write Block and AIA-06a-d Kill /
  Block, AV, ASR). "T0 prevention only" in the Medium column means exactly those inline stops - never isolation, never
  any other automated kill or quarantine. Test-lab invariant S11.
- Auto IP blocks expire after **7 days**, except class A.
- Allowlist: the site's own scanners, partners and managed-security (MDR) providers.
- Never automatic, on any class: disabling accounts, deleting files, wiping.
- Web-only detections (no EDR evidence) never isolate or kill automatically: the High cells' host actions need EDR
  evidence; web-only High = block IP + page/notify, isolation human-approved.
- A host in more than one class (any combination) gets no automated action: notification only. Exceptions, for
  C/D/E-only conflicts: Defender's optional Near-real-time response variant (Rollout modes) and SentinelOne's ranked
  dynamic groups (below).
- **Role `hosting` = alert only, every row of the matrix, every Mode:** a host whose inventory Role holds the whole
  role `hosting` (`;`-separated, any case) gets **no** IP block or hold, kill, block-write, quarantine, isolation,
  collect package or app-pool recycle; the alerts still fire with their usual severity and routing (paging included).
  No exception, no relaxation (unlike conflicts). Test-lab invariant S17. Details: the Role table in docs/DEPLOY.md
  and each platform README.
- Class E never gets an automated IP block (E Medium = notify; E High = isolate on endpoint evidence only).
- **FortiEDR:** single-event scheduled queries (no regex, no sequence): Medium step signals classified Suspicious
  (notify), `AIA-03` Malicious (only the `aspnet_regiis.exe` decrypt image - the one read Lucene can prove = KEY
  PROVEN; the other KEY forms are `AIA-03s`, Suspicious = the FortiEDR form of KEY EXPRESSION, notify only, never
  Terminate, and it feeds the FortiSIEM AIA-SEQ as the KEY step); the High cells' host action is **Collector
  isolation** from the C / D / E Collector-Group playbooks on `AIA-03`, Full, and from a FortiSIEM `AIA-SEQ` High only
  through a person or an optional, unverified FortiSIEM remediation. Optional kill = the `AIA-03` query's Terminate
  Process on the **Target** process (Contain-light / Full). **Not natively possible:** the sequence inside FortiEDR
  (FortiSIEM joins it), AIA-06's 30-min anchor, the random-hex marker and the quote-aware page-destination parser (no
  regex), file quarantine, kill tree, isolation of established sessions / inbound RDP / ICMP. **Never:** Delete file
  (permanent), the playbook's Block address on Firewall (no expiry / unblock: IP blocks stay on the FortiGate /
  FortiSIEM path), Community Query.
- **SentinelOne:** the High cells' host action is **Network Quarantine** only, on the C / D / E copies of `AIA-03` and
  of the `AIA-SEQ` correlation rules (`AIA-SEQ-c1/c2/c3`), Full. **Not natively possible:** the class A / B automatic
  **kill** and the A-D **file quarantine** (the only per-rule form is "Treat as Threat", which hands the match to the
  policy's kill / quarantine / remediate / rollback with no undo for the last two - **never used**): A / B High = page
  (A: a person isolates; B: one-click), and the class A kill is covered by the Falcon / Defender guidance only. "Any 3
  of 9 steps" is only in the **scheduled** PowerQuery rules, which cannot carry a response (alert only); the
  correlation rules (fixed conjunctions) cover the observed step triples. Classes = ranked dynamic groups (A > B > C >
  D > E): a C/D/E-only tag conflict lands in its top-ranked class and may be quarantined (deviation like Defender NRT;
  A/B never). No IP block, no web steps.

## Rollout modes (one switch per platform)

**Defender XDR ships Audit and Full only.** Its response actions are fixed per rule instance, so a third mode would
add about 20 more instances. Sentinel, CrowdStrike and FortiSIEM keep all three modes. **Defender XDR ships two
response variants; the district chooses, default = Strict** (details, switch and undo in
`microsoft/defender/README.md` §3a):
- **Strict** (default): device actions (isolate / quarantine / collect package) only on the hourly action instances
  that confirm exactly one class tag (ACTION GATE). Containment up to about 1 h; prevention (AV / ASR / EDR block mode
  / indicators) stays immediate. Any class conflict = notification only.
- **Near-real-time (ranked groups)**: actions on the Continuous (NRT) rule instances of the C/D/E device groups;
  groups ranked `AIA-Conflict` > A > B > C > D > E so a multi-tag device lands in its **safest** class (A/B are never
  isolated by a conflict; A/B quarantine and the hourly rules stay behind the gate). The hourly conflict check stays
  an alert-only page so a person fixes the tag. **Deviation (Defender; SentinelOne's ranked dynamic groups work the
  same way):** "class conflict = notify only" (cross-platform rule 15) is relaxed for **C/D/E-only** conflicts, which
  are isolated like their top-ranked class (they differ only in collect package). **Prerequisites to switch:** tags
  verified (no device with two class tags in the conflict report for 2 weeks) and the C+D conflict test from
  `docs/DEPLOY.md` passed. The test lab runs both variants (`--defender-variant`) with this relaxation as an explicit,
  A/B-excluding entry in its invariant config. The only Continuous rule that acts is AIA-03 (KEY; KEY PROVEN only -
  the new Continuous rule AIA-03e, KEY EXPRESSION, is alert / page only in both variants); `AIA-SEQ` needs a union and
  a self-join, so it is hourly and gated in **both** variants (a sequence on a conflicted device is notify only in NRT
  too), and the relaxation covers isolation only (AIA-04a does not quarantine).

**Class A keeps automatic process kill** where the platform supports it (Falcon IOA Block; FortiSIEM/Sentinel through
the EDR). Defender has no kill action, so on Defender class A = quarantine + page.

**SentinelOne and FortiEDR** keep the three modes as their configuration allows: S1 Audit = every copy
`networkQuarantine` false; Contain-light = the same (no safe per-rule kill / quarantine on S1); Full = Network
Quarantine on the C/D/E copies of `AIA-03` / `AIA-SEQ-c*`. FortiEDR Audit = playbooks in Simulation with isolate /
terminate unticked; Contain-light = the optional `AIA-03` Terminate Process (Target); Full = + isolation on
`AIA-PB-C/D/E`.

1. **Audit:** detect and notify only. About two weeks, to measure the district's false-positive rate. **Audit blocks
   nothing on any platform:** FortiGate IPS sensors log only, with no quarantine; Defender indicators are Audit (alert
   only) and ASR rules are in Audit mode; Falcon IOA rules are in Detect; FortiSIEM remediation is off; the Sentinel
   playbook refuses; SentinelOne copies have `networkQuarantine` false; FortiEDR playbooks are in Simulation with
   isolate / terminate unticked; the analyzer writes no block list, only a separately labelled *candidates* report.
   Switching back to Audit revokes existing automated blocks (cross-platform rule 22).
2. **Contain-light:** auto IP-block plus process kill and file quarantine; isolation needs a human.
3. **Full:** the matrix as designed.

The deployment guide lists what to check before each step.

## Per-platform implementation

**Notification = native only:**
- **Defender XDR:** incident/alert email notification rules (Settings → Microsoft Defender XDR → Email notifications),
  filtered by severity / detection source / device group.
- **Sentinel:** incidents surface in the unified Defender portal, which carries those same email notification rules.
  The incident assignment, severity and tags come from the analytics rule and automation rule (no playbook needed to
  notify).
- **CrowdStrike:** Falcon Fusion's built-in notification actions (email / in-console), triggered by detection severity
  and host group.
- **LogScale:** built-in alert actions (email action).
- **FortiSIEM:** Notification Policy (email / SNMP / syslog) on the incident's rule + CMDB group.
- **FortiEDR:** the Collector-Group playbook's Notifications (email, syslog), one playbook per class; FortiSIEM routes
  the sequence.
- **SentinelOne:** Settings → Notifications per site / account (email, syslog); class A Mediums page through the
  severity-High `-A` rule copies.
- **Open source:** no SIEM, so the analyzer writes a report and a block list for the district's own process.

Our detections set **severity, title, entities and tags** so those native filters can route by AIA confidence and
asset class (e.g. tag `AIA-High`, `AIA-ClassB`).

**Response = native first:**
- **Defender:** custom detection response actions; indicators (block IP/URL/file) instead of a firewall playbook where
  Network Protection covers it.
- **Sentinel:** automation rules (tag/assign/severity). The Logic App firewall-block playbook is an **optional** extra
  for districts that want it.
- **CrowdStrike:** custom IOA block + Fusion built-in containment.
- **FortiSIEM:** built-in FortiGate remediation.
- **FortiEDR:** Collector-Group playbooks (Collector isolation), the `AIA-03` query's Terminate Process (Target).
- **SentinelOne:** the STAR rule's `networkQuarantine` (never `treatAsThreat`).

| Platform | Prevent (T0) | Auto-contain (T1) | Notify (T2) | Investigate (T3) | Asset class source |
|---|---|---|---|---|---|
| Defender XDR | AV block mode; ASR "block webshell creation for servers"; block indicators | custom detection rules with response actions: isolate, collect package, quarantine file - **only on `AIA-SEQ` (hourly, gated in both variants) and `AIA-03` KEY PROVEN** (`AIA-03e`, KEY EXPRESSION, pages only; quarantine FILE-SAFE on the page the sequence wrote, A-D High through the gate). **Strict** (default): actions on hourly gated instances; **Near-real-time**: AIA-03 on the continuous C/D/E instances (ranked groups) - see Rollout modes | built-in incident/alert email notification rules | advanced hunting + score query | asset criticality levels + device tags |
| Sentinel | — | NRT and scheduled analytics rules → automation rule → Logic App playbook (firewall block, Defender isolate on approval, app-pool recycle via MDE live response *optional*); host actions only on `AIA-SEQ` (web steps tied to the host + EDR steps) and AIA-03a (KEY PROVEN; AIA-03e pages only) | via the unified portal's built-in email notification rules; isolation approval = analyst action in the portal | score query, workbook, hunting | watchlist `AIA_AssetClass` |
| CrowdStrike | custom IOA rule groups in **block** mode on server groups: AIA-03r1 / 03r2 Kill (High, KEY PROVEN - the aspnet_regiis.exe image; the KEY EXPRESSION IOAs 03a / 03a2 / 03b / 03b2 are Detect at High); AIA-04 page-write Block (Medium, T0); AIA-06a–06d Kill / Block (Medium, T0 incl. class E, never containment); AIA-01 / 04b Detect only | Fusion workflows: network containment only on the LogScale `AIA-SEQ` alert or a KEY PROVEN detection (`AIA-03 High` 03p, IOA `AIA-03r1/03r2`; never KEY EXPRESSION), per host group | Fusion built-in notification actions | LogScale queries + score | host groups per class |
| FortiSIEM | — | rules → remediation (FortiGate address-group block via API) | built-in Notification Policy | rules, score report, dashboard | CMDB device groups |
| FortiEDR | the district's Execution Prevention / policies (not changed by the pack) | scheduled Threat Hunting queries (one per step; `AIA-03` Malicious) → Collector-Group playbooks: isolation C/D/E Full; `AIA-SEQ` in FortiSIEM → isolation by a person (optional FortiSIEM remediation [ASSUMPTION]); never Delete file / firewall block | playbook Notifications (email, syslog) | Threat Hunting | Collector Groups (one per class + `AIA-Conflict`) |
| FortiGate / PAN | IPS signatures for NemesIIS shapes; rate-limit policy for agent tempo | target of block actions | — | — | — |
| SentinelOne | the agent's own policy (not changed by the pack) | STAR rules: Network Quarantine on the C/D/E copies of `AIA-03` (single event) and `AIA-SEQ-c1/c2/c3` (correlation, storyline, 60 min), Full; scheduled `AIA-SEQ-ep/sl` (any 3 of 9) alert only; never Treat as Threat | Settings → Notifications (site / account) | Event Search / PowerQuery | ranked dynamic groups (tags `AIA-Class-*`) |
| Open source | — | analyzer emits a block list (plain IPs, EDL-compatible) | report + block-list file (no SIEM to notify from) | Sigma + `analyzer/aia_analyze.py` on raw IIS/firewall exports | CSV |

**Platform authoring limits (2026-12-13), part of each platform's implementation:**
- **Microsoft Sentinel:** an analytics-rule query is at most **10,000 characters** (portal and ARM / API alike). Every
  shipped rule query fits as shipped (comments live in the YAML header, never in `query:`); `AIA-SEQ` and `AIA-14`
  call **saved workspace functions** (`microsoft/sentinel/functions/`, deployed before the rules; bodies also held to
  10,000 characters [ASSUMPTION: no documented limit of their own]). A scheduled rule sees only data inside its
  `queryPeriod`, functions included: every look-back of the rule and its functions stays inside it, and the
  host-identity map reads DeviceInfo over exactly that period (`AIA_IdentityMap(idwindow)`: AIA-SEQ 26 h, AIA-14 2 h).
  The split does not change the semantics (per-host sliding 60 min, FINGERPRINT targeted and <= 24 h before the first
  post-exploit step, NETRECON, KEY tiers, rolling de-dup, the `WindowIngested` slice, 26-h query period). Test lab S15
  enforces all of it.
- **AIA-04a CMS-folder exclusion (Defender / SentinelOne / FortiEDR: `__AIA_EXCLUDE_CMS_FOLDER_n__`; Sentinel since
  v0.1.2-test: `AIA_Config` rows `CmsExclude`):** a **bounded folder prefix** - the full folder path plus a separator;
  only paths under that folder are excluded (never a neighbouring `uploads2`, never the folder name elsewhere). KQL
  normalises `/` to `\` and trims trailing separators; SentinelOne (`starts_with`) and FortiEDR (prefix wildcard) take
  the Windows path as written. Lab: `atk82`, `bn56`, `atk88`, `bn58`.
- **Microsoft Sentinel configuration (v0.1.2-test):** the shipped rule / function files carry **no placeholder**;
  every site value is an `AIA_Config` row and the pilot scope is the `AIA_AssetClass` column `Pilot` (docs/DEPLOY.md
  section 3.1). Defender XDR cannot read watchlists: its placeholders and its device-group scope stay.
- SentinelOne (regex <= 1,000 bytes, correlation sub-query <= 8,192 characters) and FortiEDR (no regex) limits: S12.

**Platform notes:**
- **Defender XDR** has no web-log table: AIA-03w, the web form of AIA-05, AIA-07, AIA-08w, AIA-09, AIA-10 and the
  tempo booster live in Sentinel, LogScale, FortiSIEM, Sigma and the analyzer.
- **Falcon IOA:** on key theft alone, Kill and Fusion containment only for KEY PROVEN (03r1 / 03r2: the
  `aspnet_regiis.exe` image with verified web-worker lineage). The KEY EXPRESSION IOAs (03a / 03b under a native
  worker, 03a2 / 03b2 under a JVM whose own command line proves an application server) are **Detect**, High, page
  only; an unverified Java parent is 03j1 / 03j2, Medium, detect only.
- **FortiEDR:** one scheduled Threat Hunting query per step (Lucene wildcards; documented fields, with community-only
  fields marked [ASSUMPTION]); Suspicious for step signals, Malicious for `AIA-03`; never Community Query. The
  sequence runs in FortiSIEM: `AIA-SEQ-e<STEP>` rules turn FortiEDR step events into `aiaStep` incidents (host =
  FortiEDR Device Name mapped to the CMDB), which the `AIA-SEQ` rule counts as endpoint steps and which anchor AIA-06
  at their activity time (1800 s). Collector Groups are the classes (one per device; CMDB conflicts go to
  `AIA-Conflict`, notify only). A collection profile beyond `Inventory` is required on web servers.
- **SentinelOne:** STAR single-event rules (S1QL 2.0 with `queryLang` 2.0 set explicitly, Java regex of at most 1,000
  bytes, doubled backslashes, parenthesised negations) for the step signals (Medium, alert only) and `AIA-03` (KEY,
  High). AIA-06 is two in-order correlation rules (endpoint key, 30 min). `AIA-SEQ` is three correlation rules
  (storyline, 60 min, any order, three contiguous precedence groups = three distinct steps; the fast path and the only
  sequence rules with a response) plus two scheduled PowerQuery rules per endpoint / storyline (any 3 of 9, every 5
  min over 60 min, alert only) and the `AIA-SEQ-cap` health check, which reports "coverage degraded" to a person when
  the first stage or the qualifying results approach the result limit. The host-scoped IMPAIR form is not a sequence
  step on SentinelOne.

## Safety rules for the content we ship

- Every response action is **disabled or audit-only by default**; the district enables it per mode.
- Every automated block has an expiry (class A: released by a person) and an allowlist check. Every automated action
  writes an audit entry (who, what, why, undo).
- No action deletes data. Isolation is reversible and documented with its undo step.
- Content is generic: no site names, no victim addresses (only published IOCs with attribution), no internal
  hostnames.

- **No automated action is keyed on a KEY EXPRESSION rule alone**: a command-line regex cannot prove that a key
  expression ran. The only stand-alone KEY action is KEY PROVEN (the `aspnet_regiis.exe` process image, never a
  command-line string). Test-lab invariant S14 (mutation-tested).
- **Role `hosting` never acts**: a host whose inventory Role contains `hosting` gets no automated host or network
  action of any kind on any platform, in any Mode; alerts and paging only. Test-lab invariant S17 (mutation-tested).

## Layout

- `docs/`: this specification, the deployment guide (DEPLOY), and the KILL-CHAIN and RESPONSE-MATRIX summaries.
- `microsoft/defender/`, `microsoft/sentinel/`: Microsoft Defender XDR and Sentinel.
- `crowdstrike/`: Falcon custom IOA, Fusion and LogScale.
- `fortinet/fortisiem/`, `fortinet/fortiedr/`, `fortinet/fortigate/`: FortiSIEM, FortiEDR and FortiGate.
- `sentinelone/`: SentinelOne Singularity (STAR rules).
- `sigma/`: Sigma rules and correlations.
- `analyzer/`: the raw-log analyzer for sites without a SIEM.
- `testlab/`: the synthetic test lab (scenarios, emulations, safety invariants).
