# Deploying the AI-agent attack detection & response pack (AIA)

**For:** district IT, security and on-call staff.
**From:** CCC Security Center.
**Status:** test release (v0.1.1-test). Every rule ships in **Audit** mode and acts on nothing until you promote it.

> **Production safety: new controls only.** Every rollout step in this guide adds **new** AIA rules and controls. Where a
> step says to put a control in Audit, Detect, Monitor, Pass or Simulation, it means the new AIA control, never your
> existing protection. **Never** weaken existing prevention (AV, ASR, IOAs, IPS sensors, EDR policies or playbooks),
> and don't move production servers or collectors into new groups (device groups, host groups, FortiEDR Collector
> Groups, SentinelOne groups) unless the effect on their existing policies, playbooks, collection and notification
> routing has been reviewed and approved independently. Without a test environment, follow
> [PRODUCTION-PILOT.md](PRODUCTION-PILOT.md).

## 1. What this is and why it exists

Attackers now drive intrusions with AI agents. An agent fires an exploit, checks that it worked, drops a web shell,
steals keys and sets up persistence without waiting for a person. Public reporting has full chains finishing in about
**90 seconds**, with each step following the last within seconds.

That speed changes what detection has to do. By the time an IIS log reaches a SIEM (3–10 minutes), the attack is over.
So this pack works in four layers, and each layer does what its speed allows:

| Layer | Speed | Where it runs | What it does |
|---|---|---|---|
| **T0 Prevent** | instant | EDR on the server, firewall | Stops the known steps (web-shell writes, key theft, marker commands) before they finish |
| **T1 Contain** | seconds | EDR / SIEM automation | Blocks the attacker's IP, kills the process, quarantines the file, isolates the host (only where the asset class allows) |
| **T2 Notify** | < 1 minute | your SIEM's built-in notifications | Pages the right people, with what was seen and what was already done |
| **T3 Investigate** | minutes+ | SIEM hunting, agent score, raw-log analyzer | Rebuilds the timeline; for servers without EDR this is the only layer |

**What it detects.** It looks for 14 behaviours (AIA-01 … AIA-14), plus the host sequence AIA-SEQ, that set an agent apart from a person or an ordinary
scanner:
- marker strings agents echo around command output;
- several distinct attack steps on the same server within an hour (the host sequence), often within minutes;
- machineKey theft;
- web shells driven through headers or parameters;
- exploit requests at machine tempo;
- probing for AI/LLM endpoints;
- network recon from the server: internal scans, AD/LDAP enumeration, password spraying;
- known agent infrastructure.

An **agent score** per source and per host adds them up for triage. The full catalogue is in `docs/SPEC.md`.

## 2. What you need

**Pick your path** (use every one that applies):

| You have | Deploy | Folder |
|---|---|---|
| Microsoft Defender for Endpoint / Defender XDR | custom detections + device groups | `microsoft/defender/` |
| Microsoft Sentinel | saved workspace functions (deploy **first**, 2026-12-13) + analytics rules + watchlists + automation rules | `microsoft/sentinel/` |
| CrowdStrike Falcon (Insight, Fusion; LogScale / NG-SIEM optional) | custom IOA rule groups + Fusion workflows + LogScale queries | `crowdstrike/` |
| FortiSIEM (+ FortiGate) | rules + CMDB groups + notification policies + FortiGate remediation | `fortinet/fortisiem/` |
| SentinelOne Singularity (Complete; Scheduled Detections on) | STAR single-event, correlation and scheduled PowerQuery rules + ranked dynamic groups (2026-12-13) | `sentinelone/` |
| FortiEDR (Threat Hunting add-on) | scheduled Threat Hunting queries + one Collector Group / playbook per class; the sequence runs in FortiSIEM (2026-12-13) | `fortinet/fortiedr/` (+ `fortinet/fortisiem/`) |
| Another SIEM | Sigma rules, converted with sigma-cli for your backend | `sigma/` |
| No SIEM / no EDR (IIS + firewall logs only) | the raw-log analyzer, run on exported logs | `analyzer/` |

> **Microsoft Sentinel: functions first, then rules (2026-12-13).** Sentinel accepts at most **10,000 characters** of
> analytics-rule query (the portal and the ARM / API route alike). Every shipped rule query now fits as it is (comments
> moved to the YAML header; nothing to strip by hand). `AIA-SEQ` and `AIA-14` were far longer, so they call **seven saved
> workspace functions** (`microsoft/sentinel/functions/`): save each in **Logs > Save as function** (or deploy them as
> `savedSearches` with a `functionAlias`) **before** you create the two rules, in the order `microsoft/sentinel/README.md` §4 gives;
> a rule that names a missing function fails validation. A scheduled rule only sees data inside its query period, so the
> host-identity map reads DeviceInfo over that period (AIA-SEQ 26 hours, AIA-14 2 hours): **put every web server's full
> name in the `AIA_AssetClass` watchlist** so its web steps never depend on that window. Details: `microsoft/sentinel/README.md` §4b.
> A watchlist you just created or re-uploaded can return no rows for a few minutes: the rules read its columns through
> `column_ifexists()` and fall back (unlisted = class B, nothing allowlisted, Mode = Audit) instead of failing.

**Log sources.** The more of these you have, the more of the pack works:
- **Endpoint telemetry from web servers** (process, file, network). This matters most: it's the only data fast enough
  for T0 and T1.
- **IIS W3C logs** with these fields on: `date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip
  cs(User-Agent) sc-status sc-substatus time-taken`.
  - If the site is behind a load balancer or reverse proxy, also log `X-Forwarded-For`. Without it every request
    appears to come from the proxy, and IP blocking must stay off for that site.
  - **Logging `X-Forwarded-For` is not enough to block on it.** Any client can send a forged header naming someone
    else's address. Automatic blocking on a proxied site needs all three of these, or it stays off for that site:
    1. **The proxy sanitises the header:** it overwrites or strips any `X-Forwarded-For` the client sent, or appends
       the real peer address as the right-most entry. Check this on the device; don't assume it.
    2. **The detector trusts the header only from your proxy:** configure the proxy's address as the one trusted
       proxy (each platform README says where; analyzer: `--xff-field X-Forwarded-For --trusted-proxy <proxy IP>`).
       A request whose immediate peer is not that proxy is attributed to its own source address, and its header is
       ignored. An unclear chain (an internal or malformed hop where the client should be, or no address left)
       blocks nothing.
    3. **An end-to-end test:** from a test client outside your network, send one harmless request through the proxy
       with a forged `X-Forwarded-For: 192.0.2.10`. The detection must name the test client's real public address,
       never `192.0.2.10`, and never the proxy. Repeat it directly to the server if the server is reachable without
       the proxy.

> **EDR-only district? Ingest your IIS W3C logs into the SIEM (strongly recommended, 2026-12-13).**
> Much of a real web-server intrusion runs as .NET code **inside** the web server process (`w3wp.exe`): the attacker's
> inline code checks that the exploit worked, maps the web root, reads the configuration and writes files without
> starting a single child process. Whole chains like this have been seen in observed intrusions. The EDR records no process for
> those steps (often only the final page write), so an **EDR-only** deployment (Defender XDR alone, Falcon IOA without
> IIS logs in LogScale / NG-SIEM, Sigma on process and file events only) usually sees one step of such a chain and
> **will never reach the three EDR-visible steps that `AIA-SEQ` needs**. Without IIS logs, such a district gets only:
> - **prevention** (AV, the ASR web-shell rule, Falcon IOA blocks, IPS signatures), and
> - the **`AIA-03` key-read High** (when the key theft itself starts a process the EDR can see; since review 11 it
>   isolates on its own only for **KEY PROVEN** - `aspnet_regiis.exe -pd/-pdf/-px` under the web server - while a
>   PowerShell key expression pages you but never acts alone);
> - everything else stays Medium: no automatic containment, however long the chain.
>
> **What to do:** forward every internet-facing web server's IIS W3C logs (fields above) to a SIEM that also holds the
> EDR data (Sentinel with the AMA IIS data collection rule, LogScale / NG-SIEM with the Falcon LogScale Collector,
> FortiSIEM with its agent or syslog), and keep the **logging server's own name** on every line (`Computer` /
> `host.name` / reporting device): that is how a web step is tied to the host. Then the code that ran inside the web
> server counts towards the sequence (with at least one EDR step), and the web rules (AIA-03w, 05, 07, 08w, 09, 10, 13)
> work as well. Expect the IIS log to arrive 3-10 minutes late: the sequence window (60 min) allows for it.
>
> **Another reason (2026-12-13): fingerprinting counts towards the sequence only from the IIS log.** Real attackers
> probe a server for hours (often from a different address) before they exploit it. Those probes - exploit-shaped
> requests, .NET build enumeration, path sweeps, AI / LLM-endpoint probes - are logged only by the web server, so an
> EDR-only deployment never sees them. With IIS logs in the SIEM, probing of a server in the 24 hours before the first
> risky step on it counts as one step (*fingerprint*), and an attack is contained one step sooner. **Only targeted
> probing counts (2026-12-13):** every internet-facing server is probed all day by background scanners, so a probe counts
> only when it is exploit-shaped (the payload-free shape of the exploited flaw / web-shell code) or comes from an address
> that probed at most two of your servers. Ingest the IIS logs of **all** your internet-facing servers: the "at most two
> servers" test needs to see them all. If the SIEM holds fewer than three servers' logs, set the tunable
> `FP_MAX_SERVERS` to 0 (exploit-shaped probes only; Sentinel `let FpMaxServers`, LogScale `test(fp_breadth <= ...)`).

- **Firewall traffic and IPS logs** (FortiGate, Palo Alto).
- **Inbound SSL inspection** on the firewall, if you want the FortiGate IPS signatures to see HTTPS. Without it they see
  nothing.

**People.**
- One owner per platform.
- An on-call rota that can respond to a High page within 15 minutes.
- Someone who can say which servers are which (section 3).

## 3. Classify your assets (do this first)

What the pack does on a detection depends on **what the asset is**. Taking a domain controller offline is a crisis;
taking one node of a load-balanced pool offline is routine.

| Class | What goes here | Examples |
|---|---|---|
| **A: identity & core** | systems whose loss breaks the district, or whose compromise owns it | domain controllers, AD FS, certificate authority, Entra Connect, your SIEM/EDR consoles |
| **B: critical single-instance service** | student- or business-critical, only one copy | student self-service / SIS portal, ERP (Colleague, PeopleSoft, Banner), payment, a main website on one server |
| **C: redundant or low-impact internet-facing** | losing one is cheap | a node in a load-balanced pool, departmental sites, test/dev, kiosk back ends |
| **D: internal non-critical server** | no public exposure, no critical service | file/print, internal app servers |
| **E: endpoint** | user devices | staff and lab workstations |
| **Untagged** | anything you didn't classify | **treated as B**: never auto-isolated |

**How to do it:**
1. Start from your own scans and asset inventory: list every internet-facing asset, then classify it.
2. Put each server in **exactly one** class. A host listed in two classes (any two, for example C and D) is a
   **conflict**: every platform then takes **no automatic action** on it (no block, kill or isolation) and only
   notifies, until you fix the inventory. A weekly conflict check is in each platform README.
   **One exception, Defender only, and only if you choose it:** under Defender's optional **Near-real-time** response
   variant, a device tagged with two of C, D and E (never A or B) is treated as its highest-ranked class until it is
   tagged `AIA-Conflict` (C before D before E), so a C+D device can be **isolated** on an `AIA-03` key read (since
   2026-12-13 nothing else acts in Near-real-time; `AIA-SEQ` is hourly and gated, so a conflict there is notify only). Under the default **Strict** variant, and on every other platform, a
   conflict is notification only (`microsoft/defender/README.md` §3a).
   **A second exception, SentinelOne (2026-12-13):** S1 puts an agent in its highest-ranked matching dynamic group
   (A, then B, C, D, E), and its rules cannot re-check tags when they act - so a device tagged with two of C, D and E
   lands in the higher-ranked one and can be **network-quarantined** by that class's `AIA-03` / `AIA-SEQ` correlation
   copy until you fix the tag; a device with an A or B tag lands in A/B (never quarantined) (`sentinelone/README.md`
   §2). **FortiEDR** holds each device in exactly one Collector Group, so a CMDB conflict is resolved by moving the
   device into the `AIA-Conflict` group (notify only) (`fortinet/fortiedr/README.md` §2).
3. Record each class where your platform reads it:
   - **Defender:** device tags `AIA-Class-A` … `AIA-Class-E`, plus device groups.
   - **Sentinel:** the `AIA_AssetClass` watchlist.
   - **CrowdStrike:** host groups.
   - **FortiSIEM:** CMDB device groups, plus the nested helper groups `AIA-Class-All` and `AIA-Class-Not-A` …
     `AIA-Class-Not-D` that the `[block]` copies use to resolve a target's name and address together (review 7,
     `fortinet/fortisiem/aia_response_fortisiem.md` § 1).
   - **SentinelOne:** endpoint tags `AIA-Class-A` … `AIA-Class-E`, plus five **dynamic groups** ranked A, B, C, D, E
     (an agent sits in the highest-ranked group it matches); untagged = Default Group = B.
   - **FortiEDR:** one **Collector Group** per class (`AIA-Class-A` … `AIA-Class-E`), plus `AIA-Conflict`; a device
     is in exactly one group. Untagged web servers go to `AIA-Class-B`, never the default group. FortiSIEM maps the
     FortiEDR Device Name to the CMDB device for the sequence.
   - **Analyzer:** `assets.csv`.
4. Re-check the classes every quarter, and whenever a server changes role.
5. **Fill the `Role` column** (2026-12-13). A role is an overlay, not a class: the server keeps its one class and the
   role changes what the pack does with it.

   | Role | Put it on | What changes |
   |---|---|---|
   | `dc` | domain controllers | never counted as a network-recon source (DC replication) |
   | `scanner` | your vulnerability scanners | never counted as a network-recon source |
   | `management` | backup / monitoring / management servers (SCCM, Intune connectors) | never counted as a network-recon source |
   | **`hosting`** (design decision 2026-12-13) | **student / shared web hosting servers**: any server where users upload and run their own code (student web space, course PHP sites, FTP-upload sites) | **alerts and paging only - no automated action of any kind**, in every mode and whatever the class: no IP block, no kill, no quarantine, no isolation. Detection and severity are unchanged |

   **Student / shared hosting servers: Role `hosting`.** On these servers coursework that calls `shell_exec` looks exactly
   like a web shell, and a compromised student account *is* a ready-made web shell, so an automatic block or isolation
   would break teaching and cannot tell the attacker from the class. Give them their normal class (usually B) **and**
   Role `hosting`. You still get every alert at its usual severity (a High still pages); a person decides what to do.
   Role `hosting` stops only the pack's own automated actions; your EDR's own automation (for example Defender's automated
   investigation and remediation, which can still quarantine files if the device group allows it) stays exactly as you set
   it - change that in your own EDR settings if you want it off on student / shared servers.
   Several roles on one row: separate them with `;` (`dc;hosting`); each role is compared whole, in any case (`non-hosting` is not hosting).
   **Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`). Where your
   platform reads it:
   - **Sentinel:** `AIA_AssetClass` column `Role` (the optional playbook reads it when it runs).
   - **Defender:** device tag `AIA-Hosting-<class>` **plus** the device groups `AIA-Hosting-B` / `-C` / `-D` / `-E` (`microsoft/defender/README.md` §2).
   - **CrowdStrike:** host group `AIA-Hosting` with its Detect-only prevention policy; Fusion excludes it
     (`crowdstrike/falcon_custom_ioa.md`, `crowdstrike/fusion_workflows.md`); LogScale: `aia_asset_class.csv` column `role`.
   - **FortiSIEM / FortiGate:** CMDB group `AIA-Hosting`, excluded from every block policy; never in `AIA-QZ-Dest`.
   - **SentinelOne:** tag `AIA-Hosting-<class>` and the dynamic groups `AIA-Class-Hosting-B` … `-E` (`sentinelone/README.md` §2).
   - **FortiEDR:** nothing to tag - hosting devices stay in their own Collector Group. While any hosting device exists, keep
     the AIA actions off district-wide (`AIA-03` saved as Suspicious, Terminate unticked: `fortinet/fortiedr/README.md` §4).
   - **Analyzer:** `assets.csv` column `Role`.

### 3.1 Microsoft Sentinel: configure through watchlists, never edit a query (v0.1.2-test)

Import the shipped Sentinel files **unedited** (`microsoft/sentinel/import/`, fixed rule IDs): a later re-import of a newer version
updates the same rules and would overwrite any edit made inside a query. Everything a district sets lives in two
watchlists instead, read every time a rule runs:

| Watchlist | Key / column | Value (plain text: no regex, no escaping) | Read by |
|---|---|---|---|
| `AIA_AssetClass` | column `Pilot` | `yes` on the rows of the pilot servers (put Host **and** IP on the same row; a row with only an IP is ignored as a pilot row); blank elsewhere | every rule |
| `AIA_Config` | `WebRoot` | a site root outside inetpub / wwwroot / htdocs / webapps / /var/www, full path (`D:\Sites`) | AIA-04a, AIA-04b, AIA-SEQ |
| `AIA_Config` | `CmsExclude` | a CMS upload / page folder, full path (`C:\inetpub\wwwroot\portal\uploads`) | AIA-04a, AIA-SEQ |
| `AIA_Config` | `DeployTool` | an approved deployment program (`msdeploy.exe`; a full path is reduced to its file name) | AIA-04b, AIA-SEQ |
| `AIA_Config` | `DeployFolder` | a release staging folder named on the deployment command line (`D:\Release`) | AIA-04b, AIA-SEQ |
| `AIA_Config` | `InternalNet` | an internal range beyond 10/8, 172.16/12, 192.168/16 (`100.64.0.0/10`) | AIA-14, AIA-SEQ |

- **One row per value**; a key may repeat. An empty value means "none" - it never excludes or includes everything. A
  folder (`WebRoot`, `CmsExclude`, `DeployFolder`) must name at least one real directory below a drive or a share
  (`C:\Sites`, `\\server\share\web`): a drive root (`C:\`), a share root (`\\server\share`), wildcards (`*`, `?`), `..` and
  relative names are ignored. `DeployFolder` matches the folder path followed by `\` on the command line (`/` works too). **DeployTool and DeployFolder
  work as a pair:** a command is excluded only when the process or its parent is a configured `DeployTool` AND a configured
  `DeployFolder` is on its command line. With no `DeployTool` configured, `DeployFolder` excludes nothing (and a tool with no
  folder excludes nothing): a decode that merely names the release folder as a junk argument still alerts.
- **Pilot:** while any `AIA_AssetClass` row says `Pilot = yes`, every Sentinel rule raises alerts only for those servers;
  the rules still look at every server's data (a scan that touches three servers is still recognised as a broad scan).
  Remove the `yes` values to go wide - no re-import. A pilot row must name a **Host**: a `Pilot = yes` row with only an
  IP is ignored, and if every pilot row is IP-only the pilot is off and every server alerts (never none). While a pilot
  is active, `AIA-SCORE` raises a score only when the alerts behind it target a pilot server.
- During a pilot, AIA-06 and AIA-SCORE are built from `SecurityAlert`, which then holds only the pilot servers'
  alerts, so scores and the multi-alert view can read lower than in a full deployment. That is expected: a pilot is
  watch-only and nothing acts on it. Pilot rows need a Host: IP-only `Pilot = yes` rows are ignored, and if they are the
  only pilot rows the pilot is off and everything alerts (fail-open, never silent); the pre-flight query
  `microsoft/sentinel/preflight/aia_preflight_2_watchlists.kql` flags IP-only Pilot rows (WARN). **Defender** cannot read watchlists: its pilot stays the device
  group / `DeviceName` scope of each rule instance and its site values stay placeholders in the query
  (`microsoft/defender/README.md`); keep the two in step by hand.
- **Blind spot (2026-12-13):** A page uploaded by a file-transfer service (FTP / SFTP / WebDAV) is written by that service, not the web worker, so AIA-04a cannot see a web shell dropped that way at write time; its later activity may be caught if it matches a rule (AIA-01 / 02 / 03e / SEQ) and that rule's data is collected, but nothing guarantees it - pre-flight 4 (`microsoft/sentinel/preflight/aia_preflight_4_coverage.kql`) lists the web servers where this applies.
- After a watchlist upload, wait a few minutes before you judge a rule (a new watchlist can return no rows briefly).
- **Check it in your own tenant:** `sentinel/replay/queries/<rule>_replay.kql` runs a rule's exact logic, read-only, over
  synthetic events with your real watchlists and says in its header what it should return.
- Every Sentinel alert title starts with the exact rule (`AIA-04a`, `AIA-04b`, `AIA-03a`, `AIA-03e`, `AIA-03w` ...), the
  rule description is a short analyst text (what it catches, severity, first step), and the custom detail `AIA_Version`
  says which pack version raised it (`v0.1.2-test`).

## 4. What happens on a detection: the response matrix

**Confidence (changed 2026-12-13: "High = sequence").** One risky action on its own is no longer enough to contain a
host. In observed intrusions the attackers always took several risky steps before they stole keys (check the server is
exploitable, look around, write a page, download or decode a tool, steal the keys), so the pack now waits for a
**sequence**:
- **High (host containment per the matrix)** comes from exactly two detections:
  - **`AIA-SEQ`**: at least **three different risky steps** on the **same server** inside any **60-minute window**. The
    steps are: *verify* (a marker echo, `whoami`, `hostname`), *recon* (`net user`, `systeminfo`, `ipconfig`, directory
    listings, reading `web.config` whole), *write* (a script page written into the web root), *decode* (`certutil
    -decode` / `FromBase64String` into a page), *download* (a download tool run by the web server), *privesc* (potato
    tools, SAM / LSASS dumps), *key* (below), *persist* (scheduled task, service, run key, new account) and *impair*
    (switching off antivirus / EDR, a vulnerable driver). Ten recon commands count as one step. The first two steps are
    Medium alerts; the third one raises `AIA-SEQ` High at that moment. **Two more steps (2026-12-13):**
    - *fingerprint*: someone probed **this server** in the IIS log (exploit-shaped requests, .NET build enumeration, a
      path sweep, code reaching the server without running, AI-endpoint probes), from **any** address, in the **24
      hours** before the first of the other steps. However many probes, it counts as **one** step, it never counts as the
      EDR-seen step, and it never causes an action on its own. Only Sentinel, LogScale and FortiSIEM (and FortiEDR
      through FortiSIEM) see it, because only they hold the IIS log. **Targeted probing only (2026-12-13):** the probe
      must be exploit-shaped (the NemesIIS request shape or injected page code, not plain version / build enumeration,
      a path sweep or an AI-endpoint probe), **or** come from an address that probed at most 2 of your servers in that
      window (`FP_MAX_SERVERS`, a tunable; 0 = exploit-shaped only). Background scanners that sweep 3 or more of your
      servers never count. FortiSIEM (and FortiEDR through it) counts exploit-shaped probes only.
    - *network recon*: the server itself scans the internal network (20 or more internal addresses, or 15 or more ports
      on one internal server, within 5 minutes), runs domain-enumeration commands (`net group ... /domain`, `nltest`,
      `dsquery`, `Get-ADUser`, PowerView-style tools) under the web server, or fails logons for 10 or more different
      accounts within 10 minutes (a password spray from the server). Its own alert is `AIA-14` (Medium, a notification:
      the source is your own server, so nothing is blocked). **Allowlist your scanners, monitoring, backup and
      management servers** (and give them the `scanner` / `management` role in the asset list) before you enable it.
    Every window is counted **per server on its own timeline** (sliding, never clock-aligned buckets), and steps on two
    different servers never add up. All steps must come from the web server's own
    process tree ("under the web server" = **verified process ancestry**: `w3wp.exe` and the like is the parent or
    grandparent, or the event is joined to such a process by process ID and lifetime; a shared service account alone
    is never enough), except that an *impair* step on the same server counts when another step came before it. On
    Sentinel, LogScale and FortiSIEM, code the attacker ran **inside** the web server (seen only in that server's own
    IIS log) counts as a step too, as long as at least one of the three steps was seen by the EDR. **Without IIS logs
    in the SIEM, such in-process steps are invisible and the chain stays Medium** (see the box in section 2).
  - **`AIA-03` key theft**: an actual read of the ASP.NET machineKey or the connection strings (not just a file or
    program whose name contains "machineKey"). This is High on its own. **Review 11 (design decision 2026-12-13): only a PROVEN read acts on its own.** *KEY PROVEN* = the
    `aspnet_regiis.exe` program itself, started under the web server with a decrypt / export switch (`-pd`, `-pdf`,
    `-px`): the EDR sees the program, not just words on a command line. *KEY EXPRESSION* = a PowerShell command line that
    contains a key-reading expression (MachineKeySection reflection, `GetSection("system.web/machineKey")`,
    `$x.ValidationKey`, `ConnectionStrings`): it still **pages you at High** and counts as the key step of a sequence,
    but it **never isolates, kills or quarantines on its own** - a command line cannot prove the expression ran (it
    could be text printed by `Write-Output '...'; Get-Date`, a here-string or a comment). **Response (review 12):** a
    KEY PROVEN alert is a key compromise - rotate the machineKey **and** the connection strings; a KEY EXPRESSION alert
    (and the Medium key-search step) is a potential exposure - verify the read first and rotate when it is confirmed or
    cannot be ruled out (section 7).
  - **Web-log evidence** (at least two command- or secret-bearing requests from one source within 30 minutes) is still
    called High, but it only blocks the attacker's IP and pages you: it never touches the host.
- **Medium** now includes **one or two risky steps** (a marker command, one page write, a decode, a recon or download
  command, an impairment): you get the alert or page and, where a web rule names exactly one attacker address, the IP
  block. Inline prevention still acts at once (Falcon blocks the page write and kills known EDR-killer tools, Defender
  AV and the ASR web-shell rule block what they recognise), but **no host is isolated and nothing else is killed or
  quarantined** until the third step or a key read.
- **Medium (also):** an exploit reached the server at agent tempo, or a single command-bearing request arrived, but
  there's no sign it executed.
- **Low:** probing only.

**Web-log-only detections never isolate a host or kill a process, on any platform.** A web log can't prove what ran on
the server, so those detections can block the attacker's IP and page you, and that's all. Isolation and process kill
need endpoint evidence.

| | High | Medium | Low |
|---|---|---|---|
| **A** | block attacker IP (until a human releases it), kill the process, quarantine the file, **page now**; isolation only by a person (target < 15 min) | block IP, page; inline prevention only | notify |
| **B / untagged** | block IP, kill process, quarantine file; isolation is **one click** for the analyst | block IP, notify; inline prevention only | daily review |
| **C** | **isolate automatically** + block IP + collect investigation package | block IP, notify; inline prevention only | daily review |
| **D** | **isolate automatically** + block IP | block IP, notify; inline prevention only | daily review |
| **E** | **isolate automatically** | notify; inline prevention only | daily review |
| **Role `hosting`** (any class, 2026-12-13) | **alert and page only**: nothing automatic | notify / page as its class; no IP block, none of the pack's inline blocking | as its class |

**What triggers isolation now:** only `AIA-SEQ` (three different steps on one server: the risky steps within 60
minutes, a *fingerprint* of that server - targeted probing only - up to 24 hours before them counting as one step; at least one risky step seen by
the EDR) or an `AIA-03` **KEY PROVEN** read (the `aspnet_regiis.exe` program decrypting config under the web server;
Review 11), on a class C, D or E server, in Full mode, with a clean classification. A PowerShell key expression
(**KEY EXPRESSION**) pages you at High but never isolates on its own; it isolates only as one of the three steps of an
`AIA-SEQ`. A single page
write or marker command no longer isolates anything, and neither do probes: a chain made only of web-log, firewall-log
or logon-log evidence (fingerprint, web recon / key reads, a scan seen only by the firewall) blocks the attacker's IP and
pages you, but never isolates.

**Class A, precisely:** the kill and the file quarantine in the class A High cell are **automatic** (a quarantine is
reversible and touches only the dropped file). What waits for a person on class A is the **IP block release** (the block
never expires on its own) and **isolation**.

**Never automatic, on any class:** disabling accounts, deleting files, wiping or reimaging.
**IP blocks** apply only to the specific attacker source, are checked against your allowlist, and **expire after 7
days**, counted from the newest event that on its own justified the block (re-reading old logs, or a later Low hit,
never extends it). Class A blocks are the exception: they stay until a person releases them, and they use a
**separate human-release mechanism**: a dedicated firewall address group plus a deny policy that only a person
empties (each platform README names it), or notification only. They never go through FortiGate's IPS quarantine or
banned-user list, which always expire.

An IP block needs exactly one clear attacker address, and it must be a **public unicast** address. Nothing is
blocked, and the incident says why, when:
- the incident holds no address, or several candidate addresses;
- the address is private, loopback, link-local, multicast, reserved, CGNAT (`100.64.0.0/10`) or a documentation
  range;
- it is one of your own servers, a proxy or load balancer, or on the allowlist.

**Any automated action needs a clean classification, checked at the moment it acts.** A host listed in two classes
gets notification only, and so does an attacker address whose targets include such a host. The check covers the host
name **and every IP address** the detection saw for it, and every platform re-checks blocks that are already active
when the inventory changes: a block whose target later gains a second class is withdrawn. **Exception (Defender
Near-real-time variant only, opt-in):** a device with two of C/D/E can be isolated as its highest-ranked class on an
`AIA-03` KEY PROVEN read (the `aspnet_regiis.exe` image; the only Near-real-time action since 2026-12-13; `AIA-SEQ` stays hourly and gated); A and B are
never part of that exception. Under Strict (the default) it is notification
only. "Known agent
infrastructure touching the edge" (inbound AIA-11, Low) is never blocked automatically on any platform.

"Server calls known agent infrastructure" (AIA-11o, Medium) only applies to hosts in your inventory as class A–D. An
unlisted device contacting the same infrastructure is reported as Low.

Not every platform can do every cell natively, and each platform README says exactly what it does instead. For
example:
- **Defender:** can't block an inbound IP from a detection, so IP blocks come from your firewall. It ships two
  response variants (`microsoft/defender/README.md` §3a): **Strict** (default; host actions within about an hour, after the class
  is re-checked) or **Near-real-time** (`AIA-03` KEY PROVEN reads act in seconds on C/D/E; `AIA-03e` KEY EXPRESSION only pages; a C/D/E device with two class tags
  may be isolated). `AIA-SEQ` runs hourly in both. Defender has no web log, so code run inside the web server (no
  process) never counts as a step there: pair it with Sentinel and ingest the IIS logs (section 2), or in-process
  chains never reach `AIA-SEQ`.
- **Falcon:** has no edge block.
- **SentinelOne (2026-12-13):** the only response is **Network Quarantine**, on the C/D/E copies of the `AIA-03` (KEY PROVEN; `AIA-03e` KEY EXPRESSION never quarantines) and
  `AIA-SEQ` correlation rules, in Full. It **never** uses "Treat as Threat" (that hands the match to the policy's kill /
  quarantine / remediate / rollback, with no per-rule control and no undo for rollback), so the class A/B automatic
  kill and the file quarantine of the matrix are **not available** on S1: A/B High pages, a person acts. "Any 3 of 9
  steps" is only checked by S1's **scheduled** rules, which page but cannot act; the correlation rules (which can act)
  cover the observed step triples. No web log: pair it with a SIEM that holds the IIS logs.
- **FortiEDR (2026-12-13):** custom detections are single-event scheduled queries (every 15 minutes, no regex): the
  sequence is joined **in FortiSIEM**. Isolation (Collector isolation, which has an undo) runs from the C/D/E
  Collector-Group playbooks on the only Malicious AIA query, `AIA-03`, in Full; a FortiSIEM `AIA-SEQ` High reaches
  FortiEDR isolation through a person (or an optional FortiSIEM remediation you verify first). **Never** "Delete file"
  (permanent) and **never** the playbook's "Block address on Firewall" (no expiry, no unblock): IP blocks stay with the
  FortiGate / FortiSIEM path. Isolation leaves established sessions and inbound RDP / ICMP open.
- **FortiSIEM:** has no host isolation.
  - Its address-group IP block **ships disabled** for classes B–D, because it has no verified automatic expiry. When
    you enable it, it checks first that the incident names exactly one public attacker address that is not a proxy,
    load balancer, your own server or on the allowlist, and blocks nothing otherwise.
  - Automatic blocking on FortiGate uses the IPS quarantine, which does expire. Single signature hits are only logged;
    the rate signatures quarantine. The IPS sensor can't see your asset list or detect a conflict when it fires, so
    the check happens **when you place servers behind it**. A quarantining sensor may only protect servers that have
    one verified class other than A. Put class A servers, and any server in two classes or with an unclear class,
    behind a **log-only** sensor. Section 6 lists the prerequisites.
- **Analyzer (no SIEM):** in Audit it writes only a commented `_AUDIT_block_candidates.txt`. In Contain-light and Full
  its block list is rebuilt from a state file holding only unexpired entries. A block expires 7 days after the
  **newest attack request that justified it on its own** (re-reading an old log never extends it). When a person
  releases a class A block, the analyzer keeps a **release marker**. Re-reading the same old log never brings the
  block back; only newer qualifying evidence can. The list only shrinks when something runs, so a
  **scheduled `refresh` and a firewall reload of the list are mandatory** (section 6). Switching back to Audit empties
  the list the firewall reads, **and every other copy of it the analyzer has written**, and records the change.
- **Every automated block, on every platform, keeps its target and its evidence time** (the server's name **and**
  address, and the newest event behind the block). Whenever a server's class changes, and whenever a platform goes
  back to Audit, the active blocks are re-checked and withdrawn when they are no longer allowed (the server now has
  two classes, is an endpoint, became class A under an expiring block, or is no longer class A under a hold). A block
  a person released is never re-created from the same or older evidence. How each platform does it: analyzer (built
  in), Sentinel (the optional playbook's companion `-Revalidate` workflow and the `AIA_Released` watchlist), FortiSIEM /
  FortiGate (`fortinet/fortisiem/aia_response_fortisiem.md` § 7 and the `AIA-Released` group), LogScale (`AIA-Block-Revalidate`
  and `aia_released.csv`), Defender (manual block indicators, `microsoft/defender/README.md` §4).

Use the platforms together where you have them.

## 5. Notifications

The pack uses **only your platform's built-in notification features**. There are no custom webhooks or scripts to
maintain.

| Platform | Where you set it up |
|---|---|
| Defender XDR / Sentinel | Defender portal → Settings → Microsoft Defender XDR → **Email notifications** (incidents), filtered by severity and device group |
| CrowdStrike | Falcon Fusion workflow **notification actions**, by severity and host group |
| FortiSIEM | **Notification Policy**, by rule and CMDB group |
| LogScale | alert **email action** |
| SentinelOne | Settings → **Notifications** (per site / account, email and / or syslog); the class A copies of the Medium rules run at severity High so a class A Medium pages |
| FortiEDR | the Collector-Group **playbook's Notifications** (email, syslog) - one playbook per class, so route by class; FortiSIEM routes the sequence |

The rules set **severity** from confidence and, where the platform can, raise it for class A:
- High confidence → High severity everywhere.
- Medium confidence → High on class A, Medium elsewhere.
- Low confidence → Medium on class A, Low elsewhere.

**Severity alone is not enough on every platform.** Some platforms don't know a host's class when they set severity
(a web-log rule may not see the asset list, a Falcon IOA has a fixed severity). Route on **severity AND class**:

| Platform | Route on |
|---|---|
| Defender XDR / Sentinel | severity **and** device group (`AIA-Class-A` group → on-call), or the `AIA-ClassA` tag on Sentinel incidents |
| CrowdStrike | Fusion: detection severity **and** host group (class A host group → on-call at any severity) |
| FortiSIEM | Notification Policy: incident severity **and** CMDB group (class A group → on-call at any severity) |
| LogScale | the alert's `class` field: separate class A alerts with the on-call email action |
| SentinelOne | the rule copy: the `-A` copy of every rule is severity High (page); notifications are per site, not per group |
| FortiEDR | the Collector Group's playbook (`AIA-PB-A` mails on-call); FortiEDR has classification, not severity |

**Recommended routing:**
- High, and **anything on class A** (including Medium) → on-call phone or email.
- Medium → the security mailbox.
- Low → daily queue review.
- Class conflict notifications → the security mailbox (fix the inventory).

**Optional copy to us.** If you add `notifications@cccsecuritycenter.org` to your High and Medium notifications, we can
spot the same agent hitting several colleges, which is how the NemesIIS wave unfolded. This is optional, and you can
remove it at any time.

## 6. Roll out in stages

Every platform ships in **Audit**: everything detects and notifies, and nothing acts.

| Mode | What acts | Platforms |
|---|---|---|
| **Audit** | nothing; detect + notify only. Moving a platform **back** to Audit also withdraws what it put in place, as one recorded change: the analyzer empties every block list it wrote (and logs the change); the Sentinel `-Revalidate` workflow revokes the playbook's blocks; on FortiSIEM / FortiGate and LogScale consumers, export the active AIA blocks, turn the response actions off and remove every listed quarantine and block-group entry (section 4 links the procedure) | all |
| **Contain-light** | IP block, process kill, file quarantine; isolation needs a person | Sentinel, CrowdStrike, FortiSIEM, analyzer; FortiEDR (only the optional `AIA-03` Terminate Process); SentinelOne = Audit behaviour (no safe per-rule kill / quarantine) |
| **Full** | the matrix in section 4, per asset class | all |

**Defender goes straight from Audit to Full.** Its actions are fixed per rule, so a middle step would mean dozens of
extra rule copies.

### Phase 1: Audit (about 2 weeks)
- Deploy the rules, classes, allowlist and notifications. Don't switch on any response action.
- The **new AIA** prevention controls go in **audit/warn** too, so nothing new is blocked yet. **Your existing
  prevention stays exactly as it is**: don't move existing ASR rules, indicators, IOAs or IPS sensors to audit for this.
  - **Defender:** any **new** AIA indicators set to Audit. Any **new** threat-intel feed you add for this pack (ours or
    anyone's) stays **Audit (alert only) in every mode**; existing feeds and indicators stay exactly as they are; only single attacker addresses that pass the checks in section 4 are ever set to
    Block, with a 7-day expiry (class A: until a person releases them). Don't change existing ASR rule modes.
  - **Falcon:** the AIA IOA rule groups in their `-Detect` copy.
  - **FortiGate:** the AIA signatures only in a **new** test sensor on a lab or isolated test policy, action **Monitor**
    with logging, no quarantine. Applying a sensor to a policy replaces the one already there, so never apply the AIA
    sensor to a production policy during Audit (see PRODUCTION-PILOT.md).

  Switch the new AIA controls to block only when you promote, after DEPLOY's action and rollback tests.
- Each week, count alerts per rule and per asset class, and look at every High.
- **Allowlist your own scanners before you leave Audit.** In our testing, nearly all false positives came from:
  - the district's own vulnerability scanner;
  - an MDR provider's scanner;
  - routine cloud scanners probing every server.
- Add exclusions for known-good activity:
  - CMS or deployment tools writing `.aspx`/`.php` pages. On Defender, SentinelOne and FortiEDR the CMS placeholder
    (`__AIA_EXCLUDE_CMS_FOLDER_n__`) takes the **full path of the folder**; on Sentinel (v0.1.2-test) the same path is an
    `AIA_Config` row `CmsExclude` (section 3.1). Only paths under that folder are excluded - not a neighbouring `uploads2`,
    not the same folder name in another site. Test one page write in the intended folder (no alert) and one in a
    neighbouring folder (alert) before you leave Audit;
  - a backup agent reading `web.config`;
  - approved applications calling AI APIs.
- **Network recon (`AIA-14`, 2026-12-13):** during Audit, list every server that `AIA-14` names. Backup, monitoring,
  inventory, SCCM / Intune and vulnerability-scanner servers belong on the allowlist **and** get the `scanner` or
  `management` role in the asset list (domain controllers: `dc`); a web server that trips it in normal operation is worth
  a look (a scheduled job or an application that sweeps the network). The thresholds (20 internal addresses or 15 ports
  on one server in 5 minutes; 10 accounts failing logon in 10 minutes) are deliberately conservative: raise them for a
  named server rather than lowering them for everyone.

### Phase 2: Contain-light (not on Defender)
Promote when **all** of these hold:
- [ ] Each High rule has fewer than ~1 false positive per week. You decide the bar; write it down.
- [ ] Every server you care about is classified, and you've reviewed what sits in "untagged".
- [ ] The allowlist holds your scanners, MDR, monitoring and partners.
- [ ] IP block **and release** tested against a public test address you control (record the release as described in the
      block lifecycle test below, so the released address is not blocked again from the same evidence) (for example a spare address of
      your own or a short-lived cloud VM you own, never someone else's). Also confirm that a detection naming a
      documentation address (for example `192.0.2.10`) or a private address blocks **nothing** and says why: the
      address check works.
- [ ] Quarantine **and restore** tested on a harmless test file in a lab web root.
- [ ] Proxied sites: the three `X-Forwarded-For` conditions in section 2 hold (proxy sanitises the header, the
      detector trusts only your proxy, the forged-header test named the real client). Otherwise IP blocking is off
      for those sites.
- [ ] **Block expiry runs on a schedule, without new logs.** Analyzer: `aia_analyze.py refresh --assets <your assets.csv>` runs at least daily (with `--assets` it also withdraws
      any active block whose target has since gained a second class)
      (cron / Task Scheduler) and the firewall reloads the block list after it (an external dynamic list / threat
      feed with a refresh interval of an hour or less). Test it end to end: put a test entry with a short expiry in a
      test state file, stop feeding logs, and confirm the address leaves the firewall's loaded list after the
      expiry. Other platforms: confirm the native expiry (FortiGate quarantine time, Defender indicator expiry)
      removes a test block on its own.
- [ ] **FortiGate IPS quarantine, if you use it:**
  - Your allowlisted scanners, MDR, monitoring and partners are exempt from the quarantining sensor (exempt addresses
    or a policy ahead of it). A test from one of them is not quarantined.
  - The firewall sees the real attacker address, not your proxy or load balancer. Put the sensor where the client
    address is visible, or keep quarantine off for proxied sites.
  - **Every server behind the quarantining sensor has exactly one verified class, and that class is not A.** Class
    A servers, and servers in two classes or with an unclear class, sit behind a log-only sensor. Re-check this
    whenever the inventory changes.

  If any of these can't be met, leave quarantine off (log only).
- [ ] **Class conflict (C+D) test, before every promotion.** Put a test server in two classes (for example C and
      D) on every platform you use: tag, group, watchlist or `assets.csv`. Raise a test High and a test Medium
      detection against it, including one through the FortiGate sensor path. Confirm you get notification only:
      no IP block, quarantine, process kill or isolation. On Defender this test runs under **Strict** and must give
      notification only. Then remove the second class. Don't promote until this passes on every platform.
      **Approved exceptions (review 9; like Defender's optional Near-real-time variant, SPEC "Response matrix"):**
      - **Defender, Near-real-time variant only:** C+D lands in C and an `AIA-03` key read is isolated (expected);
        B+C lands in B: no device action (`microsoft/defender/README.md` §3a). Strict: notification only.
      - **SentinelOne (ranked dynamic groups):** with **Full** enabled, the C+D endpoint lands in its top-ranked class C
        and a test `AIA-03` key read (or an `AIA-SEQ-c*` triple) **is network-quarantined** (expected); a **B+C**
        endpoint lands in B: alert only (A / B are never quarantined by a conflict). Under Audit and Contain-light S1
        carries no response at all (`networkQuarantine` false on every copy), so the test gives notification only
        there. Any other action (IP block, kill, file quarantine, Treat as Threat) fails the test on S1 too.
      - **Also add a class to a server with an active test block** (analyzer: `refresh --assets`; Sentinel: run
        `<PlaybookName>-Revalidate`; LogScale: `AIA-Block-Revalidate` at the consumer; FortiSIEM / FortiGate: the
        `AIA-Active-Blocks` revalidation over the current quarantine inventory read from the FortiGate, including an
        IPS quarantine made while the server was single-class; clear one test quarantine by hand first and confirm it
        drops out of `AIA-Active-Blocks` although its IPS log remains, review 6): the
        block must be withdrawn on every platform, and the withdrawal recorded with its reason.
      - **Name and address in different classes (review 7).** Give a test server's NAME class C and list its
        ADDRESS under a second inventory entry in class D (FortiSIEM: a second CMDB device with that IP; analyzer:
        a second `assets.csv` row). A test High web detection against it must give notification only on every
        platform (FortiSIEM: the `[block]` copy must not match - `<ONECLASS>`).
      - **Analyzer hold / expiry changes (review 7):** a test block whose target becomes class A, and a class A
        hold whose target becomes class C, must both leave the list on `refresh --assets` (audit log
        `revoke-revalidation`); only newer qualifying evidence re-creates them under the current class.
      - **Defender Near-real-time variant (only if you will switch to it):** repeat on Defender with the variant on.
        Expected: a **C+D** test device with a test key-read detection (`AIA-03`) **is isolated** as class C; a test
        `AIA-SEQ` on it gets notification only (hourly, gated in both variants); a **B+C** test device gets **no device action** (notification only, because
        B outranks C). Any other result means the device groups are ranked wrongly: switch back to Strict.
- [ ] **Class A block and release test:** raise a test Medium detection that names your public test address
      against a class A test host. Confirm the block lands in the class A **human-release**
      address group, not the IPS quarantine or banned-user list, with no expiry. Release it by hand, re-run the
      detection over the same old events, and confirm the block doesn't come back.
- [ ] **Block lifecycle test (review 5), every platform that blocks.** Every automated block must keep what it
      was blocked for: the targeted server's name **and** address, and the time of the newest event behind it. Then:
      - **Switch to Audit with a test block active**: the block disappears everywhere it can be loaded from (analyzer:
        `aia_edl*.txt` **and** every `<prefix>_blocklist*.txt`; Sentinel: the revalidation workflow writes
        `revoke-audit`; FortiSIEM / FortiGate: the AIA quarantines and block-group members are cleared, per
        `fortinet/fortisiem/aia_response_fortisiem.md` § 7; LogScale: the consumer empties its AIA block group / EDL). Switch
        back afterwards.
      - **Release watermark**: release a test block by hand (record it: analyzer `release`; Sentinel `AIA_Released`
        watchlist; LogScale `aia_released.csv`; FortiSIEM `AIA-Released` group), replay the same old events, and
        confirm nothing is blocked again. Only a newer event may block that address again (FortiSIEM: none at all
        until a person removes it from `AIA-Released`).
      - **Host header test** (web logs): a test request carrying an unknown `Host` header to a server whose address is
        in two classes blocks nothing (the server's name and address are resolved together).
- [ ] **Class A paging test:** raise a test **Medium** detection on a class A test host (or its group/tag) and
      confirm it pages on-call, not only the mailbox. Run the same check on every platform you use.

### Phase 3: Full
Promote when **all** of these hold:
- [ ] Contain-light (or Audit, on Defender) has run for at least 2 more weeks with no wrong action.
- [ ] **Defender (no Contain-light step):** every Phase 2 check that applies to it is done before Full, in particular
      the class A paging test, the indicator expiry test, the device-group conflict check and the C+D conflict test.
- [ ] **Defender response variant:** go to Full with **Strict** (the default: device actions within the hour, only on
      a verified single class; any conflict = notification only). The **Near-real-time** variant (actions in seconds on
      C/D/E through ranked device groups, for `AIA-03` key reads only; a device tagged with two of C/D/E can then be
      isolated, A/B never) is a later, separate switch: only after 2 weeks with no device carrying two class tags and
      the Near-real-time C+D (isolated) and B+C (no action) tests in Phase 2 passed (`microsoft/defender/README.md` §3a).
- [ ] **Sequence test (2026-12-13), every platform you use:** on a class C test server, from a lab page under the web
      server, run `cmd /c echo AIA-TEST-END & whoami` (verify), 30 s later `cmd /c dir <web root>` (recon), 30 s later
      write a harmless `hello.aspx` into the web root (write). The first two must give Medium alerts only (no
      isolation); the third must raise `AIA-SEQ` High and isolate in Full. Repeat with the three actions spread over
      40 minutes (0 / 20 / 40 min): `AIA-SEQ` High at the third (inside 60 minutes). Repeat once more with the third
      action 70 minutes after the first (0 / 35 / 70 min): Medium only. A benign helper named like `MachineKeyMonitor.exe --health` under the web server must give
      no `AIA-03`.
- [ ] **Key tier test (review 11, every platform you use; class C test server, Full; the lab page runs these under
      the web server; nothing real is decrypted - use a lab site whose `web.config` holds a test section):**
      1. **KEY EXPRESSION alone = High page, no action:** `powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"`
         and, separately, `powershell -c "$s=[System.Web.Configuration.WebConfigurationManager]::GetSection('system.web/machineKey')"`.
         Expected on every platform: a High page (Defender / Sentinel / LogScale / FortiSIEM / S1 `AIA-03e`, Falcon IOA
         `AIA-03a` / `03b` **Detect**, Sigma `aia03_key_expression`; FortiEDR `AIA-03s` Suspicious = Medium notify) and
         **no** isolation, kill, quarantine, Fusion containment, Network Quarantine, Malicious classification or Terminate.
      2. **KEY PROVEN = High + action on C-E:** `cmd /c %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\aspnet_regiis.exe -pdf "<test section>" <lab site path>`.
         Expected: `AIA-03` High and, in Full on class C: Defender isolation (Strict: the hourly `-ACT-C` copy; Near-real-time:
         the Continuous C instance), Falcon IOA `AIA-03r2` Kill (Contain-light / Full) + Fusion containment, LogScale
         `AIA-03 High` -> Fusion containment, S1 `AIA-03-C` Network Quarantine, FortiEDR `AIA-03` Malicious -> Collector
         isolation (+ the optional Terminate of the Target process), FortiSIEM `AIA-03a` in `AIA-High-Endpoint` (the EDR acts).
         Repeat on class D and E (isolation) and on class A / B (page; A kill where the platform has one, no isolation).
      3. **Sequence still completes with an expression:** KEY EXPRESSION + `whoami` + `dir <web root>` within 60 min =
         `AIA-SEQ` High and isolation in Full (the KEY EXPRESSION is one of the three steps).
      **Expected alert and action per platform and response path (review 9; Full, class C test server; the
      "isolate" above is the platform's own containment where it has one):**

      | Platform / path | Alert at the third action | Automatic action (Full, class C) |
      |---|---|---|
      | Defender XDR, Strict (default) and Near-real-time | `AIA-SEQ` High from the **hourly** rule (both variants; up to ~1 h + ingestion) | isolate + collect investigation package on the `-ACT-C` instance after the ACTION GATE; FILE-SAFE quarantine of `hello.aspx` |
      | Sentinel | `AIA-SEQ` High incident (15-min schedule + IIS lag) | none by Sentinel: Defender isolation on analyst approval (or the Defender rule above) |
      | CrowdStrike (LogScale `AIA-SEQ` -> NG-SIEM correlation -> Fusion `WF-CDE-H-C`) | `AIA-SEQ High` (5-min interval + lag) | network containment |
      | FortiSIEM (Sysmon / 4688 endpoints) | `AIA-SEQ High` incident | notification (`AIA-High-Endpoint`); containment is the EDR's own automation or a person |
      | SentinelOne, correlation fast path | `AIA-SEQ-c2` High (VERIFY + RECON + WRITE: the `{KEY..WRITE} x {RECON} x {VERIFY}` triple), at the completing event | **Network Quarantine** (C copy) |
      | SentinelOne, scheduled any-3 (`AIA-SEQ-ep` / `-sl`) | High alert about 10-15 min after the third action (lag + slice) | **none - alert only** (scheduled rules carry no response); a combination outside c1 / c2 / c3 is alert-only on S1 |
      | FortiEDR (default) | step queries (Suspicious) every 15 min, then the **FortiSIEM** `AIA-SEQ High` over the `AIA-SEQ-e*` step incidents | **none automatic: an analyst isolates** the Collector (the optional, unverified FortiSIEM remediation only if you enabled it); the C/D/E playbook isolates automatically only on `AIA-03` (Malicious) |
      | Sigma on your own backend | `aia_seq_host_sequence` High, once per host per rolling 60 min (the backend throttle in `sigma/README.md`) | whatever your backend / EDR is wired to; with no throttle: a person only |

      The first two actions are Medium everywhere (no isolation, no kill beyond T0). The 0 / 20 / 40-min run gives the same
      table at the third action; the 0 / 35 / 70-min run gives Medium only on every row.
- [ ] **Host kill chain tests (2026-12-13), on the SIEM sequences (Sentinel, LogScale, FortiSIEM; FortiEDR through
      FortiSIEM):** on a class C test server with IIS logs ingested:
      1. **Fingerprint at T-20 h + verify + recon within 60 min = High.** From a lab client, send a handful of
         **exploit-shaped** probes (the payload-free NemesIIS request shapes with the directive quote from
         `testlab/out/*/iis/`, all 404) to the test server; about 20 hours later, from a **different** lab address, run the verify and recon actions of the sequence
         test above (verify, then recon 30 s later; both are EDR-seen). `AIA-SEQ` High at the recon step; the step list
         shows FINGERPRINT, VERIFY, RECON; isolation in Full. EDR-only platforms (Defender, Falcon IOA, SentinelOne):
         Medium only (two steps) - expected.
      2. **Fingerprint + one step = Medium**: the probes, then only the verify action: Medium, no isolation.
      3. **Fingerprint 30 h before = Medium**: the probes, then verify + recon 30 hours later: Medium, no isolation.
      3a. **Exploit-shaped probe + verify + recon (EDR) = High (2026-12-13, targeted probing)**: send the exploit-shaped
         probe of test 1 to **four** test servers (a broad source), then verify + recon on one of them from a different
         address 18 h later: `AIA-SEQ` High at the recon step (FINGERPRINT, VERIFY, RECON) on Sentinel / LogScale /
         FortiSIEM (+ FortiEDR) - an exploit-shaped probe counts whatever its breadth (lab atk59).
      3b. **Background sweep of 3+ servers + verify + recon = Medium (2026-12-13)**: from one lab address, send plain
         build-enumeration probes (`/Windows/WinSxS/...aspnet_webadmin..._4.0.<build>_.../default.aspx`, no directive
         quote), an AI-endpoint probe (`/v1/models`) and a traversal probe to **three** test servers, then verify + recon
         on one of them from a different address an hour later: **Medium** everywhere, no isolation (lab atk58). With the
         same plain probes sent to only **two** servers: High on Sentinel / LogScale (narrow source), Medium on FortiSIEM
         / FortiEDR (exploit-shaped only) - expected (lab atk60).
      4. **Network recon**: verify, recon, then (still under the lab page) a harmless TCP connect to port 445 on 25
         internal test addresses within a minute: `AIA-14` Medium and `AIA-SEQ` High at the 20th address (EDR network
         events; a firewall-only view gives the Medium `AIA-14` and the step, but the EDR steps carry the isolation).
         Repeat from your backup or management server (allowlisted, role `management`): nothing.
      5. **Two servers never combine**: verify + recon on test server 1 and a page write on test server 2 within 10
         minutes: Medium on each, no `AIA-SEQ`.
- [ ] **SentinelOne (2026-12-13):** every rule copy has `treatAsThreat` `UNDEFINED` (never Treat as Threat); set
      `networkQuarantine: true` **only** on the C, D and E copies of `AIA-03` and `AIA-SEQ-c1/c2/c3` and re-open each
      copy's scope (its own class group only, never the Default Group, A or B). **C+D test:** a lab endpoint tagged
      `AIA-Class-C` + `AIA-Class-D` with a test key read lands in C and **is network-quarantined** (expected, the S1
      exception in section 3); a **B+C** one lands in B: alert only. `AIA-SEQ-cap` (row-limit health) has never fired.
      Connect to Network tested.
- [ ] **FortiEDR (2026-12-13):** the web servers' Collector Groups use a collection profile beyond `Inventory` (else
      every query is silently blind); Delete File and Community Query never ticked on any query; "Block address on
      Firewall" and "Delete file" unticked on every playbook; "Isolate device with Collector" ticked only on
      `AIA-PB-C/D/E` (Malicious); the FortiSIEM "FortiEDR Device Name vs CMDB class" report empty for 2 weeks (every
      CMDB conflict in `AIA-Conflict`); `AIA-SEQ-e*` step rules seen in FortiSIEM on the sequence test; Remove isolation
      tested, and the analysts know isolation leaves established sessions and inbound RDP / ICMP open.
- [ ] Isolation **and release** tested on one class C or D test server.
- [ ] Each isolated server has a written way back in: console or out-of-band access, and who holds it.
- [ ] The on-call rota has acknowledged the High page and the first-15-minutes steps below.
- [ ] Your leadership knows that class C, D and E systems may be taken offline automatically.

You can promote one class at a time. For example: E and C to Full, B in Contain-light, A always human-decided.

## 7. When a High alert fires: the first 15 minutes

1. **Read what already happened, and why it is High.** The alert says which actions ran: IP blocked, process killed,
   file quarantined, host isolated. Don't undo them yet. An `AIA-SEQ` alert lists its steps and when each happened:
   read them in order (they are the attacker's checklist so far). **Key alerts come in three kinds - read which one you
   have** (review 12):
   - **KEY PROVEN** (`AIA-03` on the `aspnet_regiis.exe` program: Defender AIA-03, Sentinel AIA-03a, LogScale 03p, Falcon
     03r1 / 03r2, FortiSIEM AIA-03a, SentinelOne AIA-03, FortiEDR AIA-03 Malicious, Sigma `aia03_key_proven`): the web
     server ran the decryption tool itself. **Treat it as a key compromise:** the machineKey and the connection strings
     must be rotated (step 4).
   - **KEY EXPRESSION** (`AIA-03e`, Falcon 03a / 03b, FortiEDR AIA-03s, Sigma `aia03_key_expression`) and **KEY SEARCH**
     (the Medium key-search step: `AIA-02` KEY / `AIA-02k`, Falcon 03c, Sigma `aia02_step_key`), and the web views
     (`AIA-03w` / `03c`): the evidence is a command line or a request, which can also be a printed, quoted or searched
     string. **Verify it:** did the expression actually run and did key material leave the worker (a response or page
     carrying the keys, a file written with them, a decrypted config), or was it text? Treat it as a potential key
     exposure until you know; if the read is confirmed **or you cannot rule it out**, rotate as for KEY PROVEN.
   A **Medium** step-signal alert (one or two steps) on the same server is your early warning: confirm it now, before a
   third step makes it High; isolating a confirmed Medium host by hand is always allowed.
2. **Confirm.** Look at the host's process tree and the web log for the source IP around the alert time.
   - Agent attacks look like bursts of requests a few seconds apart, followed by `cmd`/`powershell` under the web
     server (`w3wp.exe`).
   - Look for marker words echoed in command lines, new `.aspx`/`.ashx` pages, `certutil -decode` and `%TEMP%`
     files.
3. **Contain what automation didn't:**
   - **Class A:** isolate now if confirmed. That needs a person by design.
   - **Class B:** decide on isolation with the service owner. If the server stays up, block the IP at every edge,
     recycle the app pool and remove the planted page **after preserving it**.
4. **Plan for stolen keys.** These agents routinely dump the ASP.NET machineKey and `web.config` secrets, often as the
   step right after the third. After a **KEY PROVEN** alert, or an `AIA-SEQ` that already includes *write* or
   *download*, rotate the machineKey **and** the connection-string credentials after cleanup: a stolen key survives
   patching. After a **KEY EXPRESSION / KEY SEARCH** alert, rotate when step 1's check confirms the read or cannot rule it
   out; record what you checked either way.
5. **Preserve before you clean:** the IIS logs, the planted files and an EDR investigation package.
6. **Tell us** if you want help: the alert, the host's class, and the time window.

## 8. Keeping it healthy

- **Weekly:**
  - review Lows and the daily digest;
  - check the IP block list for false positives;
  - confirm expired blocks really dropped off, and that the scheduled refresh ran (its log has a line per run);
  - run the class-conflict check and fix any host listed in two classes;
  - confirm that no class A server, and no server in two classes, has moved behind a quarantining FortiGate sensor.
- **Monthly:**
  - re-check asset classes for new or changed servers;
  - review allowlist entries.
- **When we publish an update:** read the [CHANGELOG](../CHANGELOG.md), re-import the changed rules, and keep your
  exclusions.

## 9. What this pack does not do

- **It can't stop an agent where there's no EDR.** On a server without EDR, detection comes from IIS and firewall logs,
  minutes after the fact. That means investigation and IP blocking, not prevention. Put EDR on internet-facing servers.
- **EDR alone misses code that runs inside the web server.** Without the server's IIS logs in the SIEM, an in-process
  chain (no child processes) never reaches `AIA-SEQ`: you get prevention and the key-read High only (section 2).
- **It doesn't replace patching.** Detections like AIA-08 ("an exploit reached the code but didn't run") mean the
  server is still vulnerable.
- **Not every rule has been tested in a live tenant yet.** Rules were tested against synthetic attack scenarios, plus emulations of each platform's rules. Many platform field names are marked `[ASSUMPTION]` in the
  files. **That's what the Audit phase is for:** confirm each rule behaves in your tenant before it can act.
- **Slow, human-paced attackers** won't trip the tempo logic. The execution rules (marker commands, web-shell writes,
  key theft) still catch them, and they don't depend on speed.

## 10. Contacts

**CCC Security Center:** `notifications@cccsecuritycenter.org`. Send questions, false-positive reports and tuning
requests there. Include the rule ID (AIA-xx), your platform, and an example event with personal data removed.
