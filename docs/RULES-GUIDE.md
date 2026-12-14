# Catching AI-Agent Intrusions: The AgenticDetect Detection Rules Explained

**Project:** [AgenticDetect-Toolkit on GitHub](https://github.com/hsiawen-hull/AgenticDetect-Toolkit)
(https://github.com/hsiawen-hull/AgenticDetect-Toolkit), test release v0.1.2-test.

A plain-language guide to the Microsoft rules in this pack: the Sentinel analytics rules in
[microsoft/sentinel/rules/](../microsoft/sentinel/rules/) and the Defender XDR custom detections in
[microsoft/defender/aia_custom_detections.kql](../microsoft/defender/aia_custom_detections.kql). It is written for
analysts who have to read an alert and decide what to do next. The full definitions are in [SPEC.md](SPEC.md); where
this guide and SPEC differ, SPEC wins.

**What "AIA" means.** Every rule in this toolkit has an ID starting with **AIA**, short for **AI-agent attack**: an intrusion carried out by an AI agent (an LLM-driven attack tool) rather than a person typing commands. AIA-01, AIA-03 and so on are the individual rules; AIA-SEQ is the rule that joins their steps into one attack chain.

The same AIA IDs exist on the other platforms (CrowdStrike, Fortinet, SentinelOne, Sigma and the analyzer), each in its
own folder with its own README. The meaning of an ID is the same everywhere; what each platform can see and do differs.

> **Pilot rule: nothing acts automatically.** While you are testing (Audit mode, the
> [quickstart](../microsoft/QUICKSTART.md)), every rule only raises alerts. Never tick a response action, never change
> an existing protection policy, device group, exclusion or automation rule because of an alert. Containment during a
> pilot is a decision a person makes, following [DEPLOY.md](DEPLOY.md) section 7.

**Pilot scope.** In Sentinel, the pilot servers are the rows of the `AIA_AssetClass` watchlist that say `yes` in the
`Pilot` column. While at least one `yes` row has a `Host`, every Sentinel rule raises alerts **only** for those servers
(if no `yes` row has a Host, there is no filter and every rule alerts for every server), but still reads
every server's data that reaches the workspace. A scan that touches many servers is recognised as broad only if those
servers' IIS logs are collected: with IIS logs from the pilot servers only, a broad scan can look targeted to `AIA-SEQ`,
so collect IIS logs from all internet-facing web servers before enabling `AIA-SEQ`, or keep it as a search. A pilot row needs a `Host`: a
`yes` row with only an IP address is ignored, and if every pilot row is like that the pilot is off and every server can
alert. During a pilot, `AIA-06` and `AIA-SCORE` only see the pilot servers' alerts, so scores can read lower than in a
full deployment; that is expected. Defender cannot read the watchlist: its pilot is a final `DeviceName` line (or a
device group) on each detection.

## What this project is for

**The problem.** Attackers now run intrusions with AI agents. An agent can probe a web server, exploit it, check that
the exploit worked, drop a web shell, steal the server's keys and set up persistence on its own, often within minutes
and without waiting for a person. Public reporting on AI-assisted intrusions against web servers in
December 2026 describes whole chains finishing in about 90 seconds. Single alerts arrive too fast and too fragmented for
an analyst to piece together in time, and the attacker's address often changes between steps.

**The approach.** AgenticDetect-Toolkit treats an intrusion as a **chain of steps on one server** rather than a pile of
unrelated alerts:

- Each rule recognises one kind of step an agent takes (probing the server, running a first command, looking around,
  writing a web page, decoding or downloading tools, escalating, persisting, switching off defences, reading the
  server's secret keys).
- A single step is typically a **Medium**-confidence signal for an analyst (a few rules are Low; on platforms that can see
  the asset class at alert time, identity and class-conflict servers get their severity raised one level, so route
  notifications by both severity and asset class or group rather than relying on severity alone).
- The main **High** paths are: **three different steps on the same server**, at least one seen by the endpoint
  security tool, with the post-exploit steps inside a 60-minute window (one targeted probe of that server can count
  from up to 24 hours earlier); and the web server
  running the key tool in a way the pack treats as **key compromise** (KEY PROVEN). In the Microsoft rules, some other alerts are
  also High without ever acting on the server (other platforms differ; see their folders). Examples, not a complete
  list: a PowerShell key read pages but
  never acts on its own (it can still count
  as one step in a three-step chain), and web-log evidence confirmed by repeated requests
  can page and, outside Audit mode and when eligible, block the attacker's address, but never isolate or stop
  anything on the server; the agent score at 60 or more and a class-conflict alert are High for triage only. Section 2 has the
  details.
- Response follows **what the server is**: after validation, lower-impact servers can be isolated automatically;
  identity and critical servers are **never isolated automatically** (a person decides), though narrower validated
  actions such as stopping one process can apply to them outside Audit mode, as the
  [response matrix](RESPONSE-MATRIX.md) sets out.

**Built on the tools districts already own.** The rules are written natively for Microsoft Defender XDR and
Sentinel, CrowdStrike Falcon, Fortinet (FortiSIEM, FortiEDR, FortiGate) and SentinelOne, with Sigma rules for other
SIEMs and a small analyzer for sites without one. Each platform's version is adapted to what that product can see:
endpoint-only tools can't see web requests, so the full chain that joins web-server logs with endpoint evidence runs
in the SIEMs (Sentinel, CrowdStrike Next-Gen SIEM / LogScale, FortiSIEM). It does need the right data flowing: endpoint
telemetry from the web servers (essential: endpoint evidence is what any automated host containment rests on; some
platforms also have their own inline prevention for single steps) and their IIS logs; each vendor folder lists what to onboard. This is independent community work, not
affiliated with or endorsed by any vendor. It has been tested against synthetic scenarios and rule emulations, and not every
rule has been tested in a live tenant yet: platform field names and behaviour marked as assumptions in the rule files must be checked in
your own environment.

**Where it comes from.** The rules grew out of the CCC Security Center's own work on AI-driven attacks: incident
response on AI-assisted intrusions against IIS / ASP.NET servers (case details stay confidential), the public
[NemesIIS-Project](https://github.com/hsiawen-hull/NemesIIS-Project) hunts and IOCs, and the
[ARTEX research](https://cccsecuritycenter.org/artex_blocklist.html) into exposed AI attack consoles. Public reporting
from other researchers describes the same pattern (see the repo README's "Related work").

**Who it is for and how it is used.** Districts and other defenders deploy it in their own tenants. It is a **test
release**: rules ship watch-only, are tried first as searches and then in a small pilot, and only add detections:
they must never weaken existing protection or act automatically while you test. The first release covers the
Microsoft web stack (Windows Server, IIS, ASP.NET); other stacks are in progress.

**What this guide does.** It explains, in plain words, what each Microsoft rule looks for, why that step matters in an
AI-driven intrusion, what the rule ignores, the data it needs, how severe its alerts are, what to do first when it
fires, and where it is blind. The full technical definition is in [SPEC.md](SPEC.md).

## 1. Words you will see

**AIA (AI-agent attack).** The prefix on every rule ID. An AI-agent attack is an intrusion carried out by an AI agent
(an LLM-driven attack tool) rather than a person: it probes, exploits, checks its own work and moves on in seconds.
The rules are named after what they catch, not after any one tool.

**Web worker.** The program that runs a website's code on the server. On Windows IIS it is `w3wp.exe` (one per
application pool). The rules also treat PHP (`php-cgi.exe`, `php.exe`, `php-fpm`), Apache (`httpd`, `apache2`),
`nginx`, Tomcat (`tomcat*.exe`) and Java (`java.exe` / `javaw.exe`, only when its command line shows an application
server such as Tomcat or JBoss) as web workers. Java counts only as the direct parent, because its own command line is
needed to prove it is an application server; a Java grandparent is not seen.

**Under a web worker.** A program whose parent or grandparent is a web worker. A website almost never needs to start
`cmd.exe`, `powershell.exe` or `whoami.exe`, so a command that runs under a web worker usually means someone is
running commands through the website. The rules check the real process family tree, not just the account name the
process runs as.

**Web shell.** A small page (`.aspx`, `.ashx`, `.php`, `.jsp` and similar) that an attacker plants on a web server so
they can send it commands over the web. Some attacks skip the file and send the code inside the request itself
("inline code").

**machineKey.** The secret keys ASP.NET uses to sign and encrypt data such as login cookies and page state. Whoever
holds them can forge those values. They live in `web.config` / `machine.config`, often next to the database
connection strings. A stolen key still works after the server is patched, so it has to be replaced (rotated).

**Step and step signal.** The pack breaks an intrusion into kinds of risky action called steps: FINGERPRINT (targeted
probing), VERIFY (for example `whoami`), RECON (looking around the server), NETRECON (the server scanning the internal
network), WRITE (a page written into the site), DECODE (a decoded file written as a page), DOWNLOAD, PRIVESC
(escalation tools and credential theft), KEY (a machineKey or secret read), PERSIST (staying on the box) and IMPAIR
(switching off security tools). A rule that reports one step is a **step signal**. Ten recon commands still count as
one RECON step. [KILL-CHAIN.md](KILL-CHAIN.md) has examples of each.

**EDR data.** What Defender for Endpoint records on the server: programs started (`DeviceProcessEvents`), files written
(`DeviceFileEvents`), network connections (`DeviceNetworkEvents`), other events such as driver loads and antivirus
detections (`DeviceEvents`), device details (`DeviceInfo`) and file signatures (`DeviceFileCertificateInfo`). In
Sentinel these are the `Device*` tables, which arrive through the Microsoft Defender XDR connector.

**IIS logs.** The web server's own record of every request: which address asked for which page, with which query
string, and what status code it got. In Sentinel they are the `W3CIISLog` table. They are the main record of an attack
that runs inside the web worker without starting a new program (the EDR may still see a page file or an antivirus
hit, as in `AIA-08`). They arrive 3 to 10 minutes late.

**Firewall logs.** Firewall or web-application-firewall events forwarded to Sentinel, in the `CommonSecurityLog`
table. Some rules use them for the edge view and for traffic between internal servers.

**Watchlist.** A small table you upload to Sentinel as a CSV file. The pack uses `AIA_Config` (the rollout mode and
your site's values: extra web roots, CMS folders, approved deployment tools and folders, extra internal ranges),
`AIA_AssetClass` (how critical each server is, its role, and which servers are in the pilot), `AIA_Allowlist` (your
scanners and approved hosts) and, optionally, the threat-intelligence lists `AIA_TI`, `ARTEX_AI` and `NemesIIS_IOC`.
Since v0.1.2-test the Sentinel rules read all your site's settings from these lists, so nobody edits a query. The
quickstart's step 5 shows how to fill them.

**Saved function.** A named, reusable piece of query stored in the Sentinel workspace. `AIA-SEQ` and `AIA-14` call
saved functions (in [microsoft/sentinel/functions/](../microsoft/sentinel/functions/)) because Sentinel limits a rule's
query to 10,000 characters. The functions must exist before those rules; stage 1 of the deployment
([microsoft/sentinel/deploy/](../microsoft/sentinel/deploy/README.md)) creates them.

## 2. How severity works

### The basic rule

- **One step on its own is Medium.** It notifies (and pages for class A), it never isolates a server, and it never
  starts an automated kill or quarantine.
- **High** means one of these:
  - **KEY PROVEN:** the web worker started `aspnet_regiis.exe` with a decrypt or key-export switch (`-pd`, `-pdf`,
    `-px`). This is treated as a key compromise.
  - **A host sequence (`AIA-SEQ`):** at least **3 different steps on one server**, at least one of them **seen by
    the EDR**. The post-exploit steps must fit in a sliding **60-minute** window; one targeted FINGERPRINT (probing
    aimed at this server) counts as one of the three when it falls between **24 hours** before the first of them and the step that
    completes the chain. Targeted means the probe looked like the
    exploit itself, or came from an address that probed at most two of your servers.
- **KEY EXPRESSION is High but page only.** A PowerShell command under the web worker that contains a key-read
  expression (rule `AIA-03e`) is High and pages, but a command line can also be a quoted or printed string, so it never
  drives an automated action. Check whether the read really ran.
- **Web-log evidence can be High for blocking and paging only.** `AIA-03w` and `AIA-05` are High when **corroborated**:
  at least 2 separate qualifying requests (they may be identical; each request counts once) from the same source address
  to the same server within a sliding 30 minutes.
  A single request is Medium. Even when High, web-log evidence never isolates or kills anything: outside Audit mode
  it can only block the attacker's address and page. A block is ever eligible only when the rule marks it so
  (`BlockOK`): exactly one validated public IPv4 source that is not a proxy, load balancer, your own network or server,
  or allowlisted, against a server whose class is unambiguous (one class, or unlisted, which counts as class B;
  never a conflict). Whether a block then actually happens depends on the class and the rollout mode (response matrix). In a pilot nothing is blocked.
- `AIA-06` (impairment) is Medium. It becomes part of a High only by completing an `AIA-SEQ` sequence.
- `AIA-SCORE` is a triage score, not a containment trigger: High at 60 points or more, Medium from 30 to 59.

### Asset classes

Every server should be in exactly one class in `AIA_AssetClass` (Sentinel) or one `AIA-Class-` device group (Defender):

| Class | What it is | What it changes |
|---|---|---|
| A | identity and core: domain controllers, AD FS, CA, Entra Connect, security consoles | A Medium alert is raised as High severity so it pages. Never isolated automatically; a person decides |
| B | critical single-instance service: student system, ERP, payments, single-box main site | Never isolated automatically; isolation is one click by an analyst. **Unlisted servers count as B** |
| C | redundant or low-impact internet-facing: pool nodes, departmental, test | In Full mode (never in a pilot) a High may isolate it |
| D | internal non-critical server | As C, without the investigation package |
| E | endpoint | Never gets an automated IP block |

A server listed in **more than one class** is a "class conflict". In Sentinel the alert shows class **X**: the pack
fails safe, so nothing automated happens and the alert pages. In Defender a device with two class tags is **not** moved
automatically: the `AIA-CONF` detection reports it so a person can tag it `AIA-Conflict` (an alert-only group). Until
then, the default Strict variant still blocks device actions, because its action copies re-check the class at action
time; the optional Near-real-time variant (never in a pilot) handles a device tagged only with classes C, D and E as
its top-ranked class (SPEC "Rollout modes"). Fix the inventory either way. Sentinel also shows class X when a web alert names more than 20 server addresses. The full table of
responses per class is in [RESPONSE-MATRIX.md](RESPONSE-MATRIX.md).

### Roles

A role sits on top of the class: the server keeps its one class, and the role changes what the pack does with it. In
Sentinel it is the `Role` column of `AIA_AssetClass`. The words are fixed: `dc`, `scanner`, `management` and `hosting`,
in any letter case, several separated by `;`. Any other word is ignored, and the pre-flight checks flag it (write
`hosting`, not `student hosting`).

| Role | Put it on | What it changes |
|---|---|---|
| `dc` | domain controllers | never counted as a network-scanning source |
| `scanner` | your vulnerability scanners | never counted as a network-scanning source |
| `management` | backup, monitoring and management servers | never counted as a network-scanning source |
| `hosting` | shared or student web servers where users upload and run their own code | **alert only: never any automated action**, in any mode and whatever the class (no IP block, no kill, no quarantine, no isolation). Alerts and severity are unchanged; a person decides |

Why `hosting`: on a student web server, coursework that runs a command looks exactly like a web shell, and a
compromised student account is a ready-made web shell. An automatic action would break teaching and can't tell the
attacker from the class. Give these servers their normal class (usually B) **and** the role `hosting`. Each platform
records the role in its own way (Defender and SentinelOne: a hosting tag and groups; CrowdStrike: a host group and the
`role` column; Fortinet: a hosting group); see [DEPLOY.md](DEPLOY.md) section 3.

### Reading the alert title

A Sentinel alert title looks like this:

```
AIA-05 [ClassC][Medium][Audit] command-parameter / header web shell traffic on web-pilot01
```

- `AIA-05` is the rule ID. Look it up in the table below.
- `[ClassC]` is the asset class (A to E, or X for a conflict).
- `[Medium]` is the **confidence** of the detection. It is not always the same as the alert's severity: on class A or
  X, a Medium-confidence alert is raised as **High severity** (so it pages) and a Low one as Medium.
- `[Audit]` is the rollout mode read from `AIA_Config`: `Audit`, `ContainLight` or `Full`. A missing or misspelled
  value reads as `Audit`. The mode is a label; it does not switch any response on or off.

Since v0.1.2-test every Sentinel title starts with the **exact** rule, for example `AIA-03a`, `AIA-03e`, `AIA-04a`,
`AIA-04b` or `AIA-03w`. Each Sentinel rule also carries a short description for the analyst (what it catches, how
severe it is, the first step) and the custom detail `AIA_Version`, the pack version that raised the alert
(`v0.1.2-test`).

Defender titles have the same shape without the mode token, for example
`AIA-04a [ClassB][Medium] Web worker wrote a script page on DEVICE`. In Defender, severity comes from the rule
instance: the class A and `AIA-Conflict` instances of Medium rules run at High severity.

## 3. At a glance

Fill in **Your status** for your site (for example: on, search only, not deployed, data missing). The **Data it needs**
column lists everything the query reads; if one of those tables, functions or watchlists is missing in your workspace,
the rule either fails or silently sees less. Sentinel rows include the tables read inside the saved functions.

### Sentinel analytics rules

**Rule ID** is the rule's family ID (the custom detail `AIA_ID`, which `AIA-06`, `AIA-SCORE` and the optional playbook
use). **Alert title starts with** is the exact rule, as the alert shows it (custom detail `AIA_Rule` where it differs).

| Rule ID | Alert title starts with | File | What it catches | Severity | Data it needs | Your status |
|---|---|---|---|---|---|---|
| `AIA-01` | `AIA-01` | `AIA-01_MarkerTokenUnderWebWorker.yaml` | A command under the web worker that echoes a marker token around its output | Medium | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-02` | `AIA-02` | `AIA-02_KillChainStagesUnderWebWorker.yaml` | One risky step (VERIFY, RECON, DOWNLOAD, PRIVESC, PERSIST, IMPAIR, key search) under the web worker | Medium | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-03` | `AIA-03a` | `AIA-03a_MachineKeyExtraction_Process.yaml` | KEY PROVEN: the web worker ran `aspnet_regiis.exe` with a decrypt switch | High | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-03w` | `AIA-03w` | `AIA-03w_MachineKeyExtraction_IIS.yaml` | A web request with inline code that reads the machineKey or config secrets, answered 200 | High if corroborated, else Medium | Tables: `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-03` | `AIA-03e` | `AIA-03e_MachineKeyExpression_Process.yaml` | KEY EXPRESSION: a PowerShell key-read expression under the web worker (page only) | High (page only) | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-04` | `AIA-04a` | `AIA-04a_WebWorkerWritesScriptPage.yaml` | The web worker (or its child) wrote a script page into a web root | Medium | Tables: `DeviceFileEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-04` | `AIA-04b` | `AIA-04b_DecodeIntoScriptPage.yaml` | A decode or write command under the web worker whose output is a script page in a web root | Medium | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-05` | `AIA-05` | `AIA-05_HeaderOrParamWebShell.yaml` | Web requests that carry a command (in a parameter, base64 parameter or inline code) | High if corroborated, else Medium | Tables: `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-06` | `AIA-06` | `AIA-06_DefenceImpairmentAfterWebExploit.yaml` | Security tools tampered with within 30 min after another AIA alert on the same server | Medium | Tables: `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceProcessEvents`, `SecurityAlert`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-07` | `AIA-07` | `AIA-07_ExploitShapesAtAgentTempo.yaml` | Exploit-shaped requests from one source at machine speed, or .NET build enumeration | Medium | Tables: `CommonSecurityLog`, `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-08` | `AIA-08` | `AIA-08_ReachedCodeWithoutExecution.yaml` | Signs an exploit may have reached the site's code (compile without a child, antivirus hit in the worker, or exploit request then compile) | Medium | Tables: `DeviceEvents`, `DeviceFileEvents`, `DeviceProcessEvents`, `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-08w` | `AIA-08w` | `AIA-08w_InlineCodeReachedWeb.yaml` | Inline-code request answered 200 or 500 without command or secret content: a sign the server is still vulnerable | Medium | Tables: `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-09` | `AIA-09` | `AIA-09_SystematicProbingThenHit.yaml` | A fast sweep of many missing paths, then a 200 on an exploit-like path | Medium | Tables: `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-10` | `AIA-10` | `AIA-10_LLMEndpointProbing.yaml` | Requests for AI/LLM API paths against servers that host no LLM | Low | Tables: `CommonSecurityLog`, `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-11` / `AIA-11o` | `AIA-11` / `AIA-11o` | `AIA-11_KnownAgenticInfrastructure.yaml` | Traffic with addresses on the threat-intelligence lists (inbound = `AIA-11`, a server connecting out = `AIA-11o`) | Low (`AIA-11`) / Medium (`AIA-11o`) | Tables: `CommonSecurityLog`, `DeviceNetworkEvents`, `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config`, `AIA_TI`, `ARTEX_AI`, `NemesIIS_IOC` | |
| `AIA-12` | `AIA-12` | `AIA-12_ServerTalksToLLMAPI.yaml` | A server connects to a public AI/LLM API or reseller | Medium | Tables: `CommonSecurityLog`, `DeviceInfo`, `DeviceNetworkEvents`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-14` | `AIA-14` | `AIA-14_ServerInternalRecon.yaml` | The server itself scans the internal network, enumerates the domain or sprays passwords | Medium | Tables: `CommonSecurityLog`, `DeviceInfo`, `DeviceNetworkEvents`, `DeviceProcessEvents`, `SecurityEvent`; Functions: `AIA_IdentityMap`, `AIA_NetRecon`; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-SCORE` | `AIA-SCORE` | `AIA-SCORE_AgentScore.yaml` | A points total of recent AIA alerts per source address and per server (triage aid) | Medium (30 to 59) / High (60+) | Tables: `SecurityAlert`, `W3CIISLog`; Functions: none; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |
| `AIA-SEQ` | `AIA-SEQ` | `AIA-SEQ_HostSequence.yaml` | 3 or more different steps on one server, at least one seen by the EDR; post-exploit steps within 60 min, and one may be a targeted probe of that server from up to 24 h earlier | High | Tables: `CommonSecurityLog`, `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceFileEvents`, `DeviceInfo`, `DeviceNetworkEvents`, `DeviceProcessEvents`, `SecurityAlert`, `SecurityEvent`, `W3CIISLog`; Functions: `AIA_IdentityMap`, `AIA_NetRecon`, `AIA_SEQ_FileSteps`, `AIA_SEQ_FpSteps`, `AIA_SEQ_ImpairHost`, `AIA_SEQ_ProcSteps`, `AIA_SEQ_WebStepsAll`; Watchlists: `AIA_Allowlist`, `AIA_AssetClass`, `AIA_Config` | |

### Defender XDR custom detections

All of these are sections of one file, `aia_custom_detections.kql`; the File column names the section (the
`// ---- RULE` line). Defender cannot read Sentinel watchlists for most rules, so classes come from device groups and
allowlisted hosts are typed into placeholders in the query.

| Rule ID (as in the alert) | File | What it catches | Severity | Data it needs | Your status |
|---|---|---|---|---|---|
| `AIA-01` | `aia_custom_detections.kql § AIA-01` | Marker-token command under the web worker | Medium (class A instance: High) | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-02` | `aia_custom_detections.kql § AIA-02` | One risky step under the web worker | Medium (class A instance: High) | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-03` | `aia_custom_detections.kql § AIA-03` | KEY PROVEN: `aspnet_regiis.exe` decrypt under the web worker | High | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-03e` | `aia_custom_detections.kql § AIA-03e` | KEY EXPRESSION: PowerShell key-read expression (page only) | High (page only) | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-04a` | `aia_custom_detections.kql § AIA-04a` | The web worker wrote a script page into a web root | Medium (class A instance: High) | Tables: `DeviceFileEvents`; Functions: none; Watchlists: none | |
| `AIA-04b` | `aia_custom_detections.kql § AIA-04b` | Decode or write into a script page | Medium (class A instance: High) | Tables: `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-06` | `aia_custom_detections.kql § AIA-06` | Security tools tampered with within 30 min after an AIA step alert or a high-severity Defender web-shell alert | Medium (class A instance: High) | Tables: `AlertEvidence`, `AlertInfo`, `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-SEQ` | `aia_custom_detections.kql § AIA-SEQ` | 3 or more different steps on one device within 60 min, at least one seen by the EDR (no web steps) | High | Tables: `AlertEvidence`, `AlertInfo`, `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceFileEvents`, `DeviceInfo`, `DeviceNetworkEvents`, `DeviceProcessEvents`, `IdentityLogonEvents`; Functions: none; Watchlists: none | |
| `AIA-14` | `aia_custom_detections.kql § AIA-14` | The device scans the internal network, enumerates the domain or sprays passwords | Medium (class A instance: High) | Tables: `DeviceInfo`, `DeviceNetworkEvents`, `DeviceProcessEvents`, `IdentityLogonEvents`; Functions: none; Watchlists: none | |
| `AIA-08a` | `aia_custom_detections.kql § AIA-08a` | Page source generated by the worker with no program started within 30 seconds either side | Medium (class A instance: High) | Tables: `DeviceFileEvents`, `DeviceProcessEvents`; Functions: none; Watchlists: none | |
| `AIA-08b` | `aia_custom_detections.kql § AIA-08b` | Antivirus exploit detection inside the web worker | Medium (class A instance: High) | Tables: `DeviceEvents`; Functions: none; Watchlists: none | |
| `AIA-11` | `aia_custom_detections.kql § AIA-11` | A device sees a listed address, not as an outbound connection (optional) | Low (class A instance: Medium) | Tables: `DeviceNetworkEvents`; Functions: none; Watchlists: `AIA_TI`, `ARTEX_AI`, `NemesIIS_IOC` | |
| `AIA-11o` | `aia_custom_detections.kql § AIA-11o` | A server connects out to a listed address (optional) | Medium (class A instance: High) | Tables: `DeviceInfo`, `DeviceNetworkEvents`; Functions: none; Watchlists: `AIA_TI`, `ARTEX_AI`, `NemesIIS_IOC` | |
| `AIA-12` | `aia_custom_detections.kql § AIA-12` | A server connects to a public AI/LLM API | Medium (class A instance: High) | Tables: `DeviceNetworkEvents`; Functions: none; Watchlists: none | |
| `AIA-CONF` | `aia_custom_detections.kql § AIA-CONF` | A device carries more than one class tag (configuration check) | High (no action) | Tables: `DeviceInfo`; Functions: none; Watchlists: none | |

The same file also holds the **ACTION GATE** (a `DeviceInfo` check appended only to the `-ACT-` copies that carry
device actions, which are not used in a pilot) and two **hunting** queries (an `AIA-SCORE` per host and `AIA-03n`,
bare key names), which never raise alerts.

### Names that don't match

- **Renamed in v0.1.2-test:** the Sentinel file `AIA-03b_MachineKeyExtraction_IIS.yaml` is now
  `AIA-03w_MachineKeyExtraction_IIS.yaml`, so the file name matches the alert it raises, **`AIA-03w`** (the web view of
  `AIA-03`). The rule's fixed ID did not change, so a re-deploy or re-import updates the same rule: **do not delete the
  deployed rule**. Only an old local file named `AIA-03b_...` can go. If you once created a separate copy by hand in the
  portal (it has a different rule ID), disable that copy first, check the updated rule is running, then delete it. `AIA-03w` has nothing to do with a "03b" on any other platform.
- **KEY PROVEN has two names.** In Sentinel its alerts are titled **`AIA-03a`**; in Defender (and the other platforms)
  **`AIA-03`**. Both mean the same thing: the web worker ran `aspnet_regiis.exe` with a decrypt switch.
- Since v0.1.2-test, Sentinel titles carry the exact rule (`AIA-03a`, `AIA-03e`, `AIA-04a`, `AIA-04b`), as Defender's
  already did. Before that, Sentinel titled both key rules `AIA-03` and both page rules `AIA-04`; the family ID is still
  in the `AIA_ID` custom detail, and `KeyTier` (PROVEN or EXPRESSION) and `Step` (WRITE or DECODE) still tell them
  apart. If you route or search alerts by title, use the new titles: a filter on `AIA-03 ` (with the space) no longer
  matches the Sentinel key alerts.
- Sentinel's single `AIA-08` rule covers what Defender splits into **`AIA-08a`** (compile without a child) and
  **`AIA-08b`** (antivirus detection in the worker).
- The Sentinel `AIA-11` rule raises either **`AIA-11`** (inbound or unclassified device, Low) or **`AIA-11o`** (a
  classified server connecting out, Medium). Defender has them as two separate detections.
- The file name `AIA-02_KillChainStagesUnderWebWorker.yaml` is historic: the rule used to be a "three stages in 120
  seconds" High. It is now the one-step Medium signal "Risky step under a web worker"; the multi-step High is `AIA-SEQ`.
- `AIA-13` (agent user agents) is not a rule: it only adds points inside `AIA-SCORE`.

## 4. Rule by rule

This is the heart of the guide. The rules are described by their AIA IDs, so each section applies on every platform
that implements that ID. The data sources and schedules named here are the Microsoft ones (Sentinel tables and
Defender XDR); the CrowdStrike, Fortinet, SentinelOne, Sigma and analyzer folders list their own equivalents and say
where their version can see more or less.

Schedules are from each rule's YAML (`queryFrequency` = how often it runs, `queryPeriod` = how far back it looks) or
from the Defender section header. "NRT" means near-real-time (no schedule to set). Every Sentinel rule skips hosts listed as
`Host` in `AIA_Allowlist`, and every Sentinel web rule skips source addresses listed as `IP` or `CIDR` there. While a
pilot is set (the `Pilot` column, see the top of this guide), every Sentinel rule raises alerts only for the pilot
servers. Defender
cannot read that list for most rules: only its `AIA-01`, `AIA-02`, `AIA-04a`, `AIA-04b`, `AIA-14` and `AIA-SEQ`
detections have host placeholders (`__aia_allow_host_n__`) that you type the allowlisted short names into; the others
have no host exclusion.

**First steps for any alert** (DEPLOY section 7, "the first 15 minutes"): read which steps happened and when; confirm
on the server's process tree and in the IIS log for the source address around the alert time; preserve the IIS logs,
any planted file and an EDR investigation package before anything is cleaned; then follow your incident process. In a
pilot nothing is contained automatically. Containment is a person's decision: DEPLOY section 7 says a class A server is
isolated only by a person once confirmed, and a class B server's isolation is decided with its service owner. A server
with the Role `hosting` never gets any automated action, in any mode: its alerts are worked by a person, like any
other (section 2, "Roles").

### AIA-01: marker-token command under a web worker

- **Catches:** a command started by the web worker (or its child) that prints a marker token around its output, such
  as `echo 5f1c9a2e & whoami & echo 5f1c9a2e`, `NEMESIIS-DL:OK` or `__X_DONE__`. Automated attackers do this to find
  where their command's output starts and ends. It is a VERIFY step.
- **Why it matters:** Agents read their own command output automatically, so they wrap it in markers. A person typing commands rarely does this, which makes it one of the clearest signs that a program, not a human, is driving the web shell.
- **Ignores:** ordinary words (`echo Converting ... echo Done`); only marker-like tokens count. A line that is also a
  higher step (for example recon or a download) is left to that step's rule.
- **Data it needs:** Sentinel NRT on `DeviceProcessEvents`; Defender Continuous (NRT).
- **Severity:** Medium (High severity on class A or X). High only as part of `AIA-SEQ`.
- **If it fires:** look at the full command line and the parent process; look for other steps on the same server in the
  last hour. One more and two more steps would make it an `AIA-SEQ` High.
- **Blind spots:** commands run inside the web worker without starting a program; process trees deeper than
  worker, child, grandchild; a command whose grandparent (not parent) is a Java application server.

### AIA-02: risky step under a web worker

- **Catches:** one alert per risky command under the web worker, with the step in the title and the `Step` custom
  detail: VERIFY (`whoami`, `hostname`), RECON (`net user`, `systeminfo`, `ipconfig`, directory listings, a whole-file
  read of `web.config`), DOWNLOAD (`certutil -urlcache`, `Invoke-WebRequest`,
  `curl` with a URL), PRIVESC (potato tools, LSASS dumping), PERSIST (scheduled tasks, services, new accounts), IMPAIR
  (turning off Defender, clearing logs). A targeted search of `web.config` for the `machineKey` or `connectionStrings`
  element shows as Step `KEY` (KEY SEARCH): Medium, alert only.
- **Why it matters:** After getting in, an agent runs the same checklist every time (who am I, what is this server, fetch tools, stay, switch off defences) within seconds. Each command is one step of that checklist.
- **Ignores:** compilers and helpers the worker starts normally (`csc.exe`, `vbc.exe`, `conhost.exe`, `WerFault.exe`
  and similar); actual key reads (that is `AIA-03`); page writes and decodes (that is `AIA-04`); domain and network
  enumeration such as `net group ... /domain` or `nltest` (NETRECON, raised by `AIA-14`).
- **Data it needs:** Sentinel every 5 min over 10 min on `DeviceProcessEvents`; Defender Continuous (NRT).
- **Severity:** Medium (High severity on class A or X). High only as part of `AIA-SEQ`.
- **If it fires:** read the step and the command; check the IIS log for who was talking to the site at that moment. For
  a KEY SEARCH, follow DEPLOY section 7 step 1: verify whether key material was actually read, and treat it as a
  possible key exposure until you know.
- **Blind spots:** as `AIA-01`.

### AIA-03 (KEY PROVEN): Sentinel file and title AIA-03a, Defender section AIA-03

- **Catches:** `aspnet_regiis.exe` started by the web worker (parent or grandparent) with `-pd`, `-pdf` or `-px`: the
  server decrypted or exported its protected configuration on the attacker's behalf.
- **Why it matters:** Stealing the machineKey is the usual goal of these intrusions: with it the attacker can forge cookies and page state and get back in after the server is patched.
- **Ignores:** PowerShell key expressions (those are `AIA-03e`), file names that merely contain a key word (such as a
  `MachineKeyMonitor.exe` helper), a whole-file `type web.config` (RECON), and administrators running the tool outside
  the web worker's process tree.
- **Data it needs:** NRT on `DeviceProcessEvents` (both platforms).
- **Severity:** High on every class. It is the only key alert that may drive an automated action on its own, and only
  outside a pilot, in the modes DEPLOY describes.
- **If it fires:** treat it as a **key compromise**. Follow DEPLOY section 7; plan to rotate the machineKey **and** the
  connection-string credentials on this server and every server that shares them, after cleanup.
- **Blind spots:** a key read inside the web worker that starts no program (the IIS view `AIA-03w` covers part of
  that).

### AIA-03e (KEY EXPRESSION): Sentinel and Defender AIA-03e

- **Catches:** a PowerShell command under the web worker containing a key-read expression, for example
  `GetSection("system.web/machineKey")`, `$obj.ValidationKey`, reflection on `MachineKeySection`, or
  `ConfigurationManager` `ConnectionStrings`.
- **Why it matters:** Agents often read the key with a short PowerShell or .NET snippet instead of a tool, so this is the most common shape of key theft, even though it cannot be proven from the command line alone.
- **Ignores:** commands that only print text (`echo` or `Write-Output` of the words and nothing else); scripts not under
  the web worker.
- **Data it needs:** NRT on `DeviceProcessEvents` (both platforms).
- **Severity:** High, **page only**. It never drives an automated action, because a command line cannot prove the
  expression ran. It still counts as the KEY step for `AIA-SEQ`.
- **If it fires:** verify (DEPLOY section 7 step 1): did the expression run and did key material leave the worker, or
  was it text? Treat it as a possible key exposure; rotate if the read is confirmed or cannot be ruled out, and write
  down what you checked.
- **Blind spots:** as `AIA-03` KEY PROVEN.

### AIA-03w: machineKey read through a web request (Sentinel file AIA-03w, formerly AIA-03b)

- **Catches:** a request whose URL carries inline page code (for example `End+Sub`, `#If+P=`, `HttpContext`) together
  with a secret word (`MachineKey`, `ValidationKey`, `ConnectionStrings`, `web.config` and similar), answered **200**.
  If such code runs, it runs inside the web worker, so usually no program starts and the EDR has nothing to show; the
  IIS line may be the only record. Corroborate with the server's own evidence before treating it as a confirmed read. It shows a request that was shaped to read secrets and was answered 200, not proof that keys left
  the server.
- **Why it matters:** Inline-code attacks run inside the web worker and usually start no program, so the EDR may see
  nothing. The web log may be the only witness of an attempt to read the key.
- **Ignores:** requests without the code shape (for example an ordinary documentation page mentioning `web.config`) and
  requests not answered 200.
- **Data it needs:** every 10 min over 40 min on `W3CIISLog` (the 40 minutes absorb IIS log delay). Defender has no
  version: it has no web log.
- **Severity:** High when corroborated (at least 2 separate secret- or command-bearing requests, counted together with
  `AIA-05`, from the same source to the same server within a sliding 30 min); a single request is Medium. Either way it
  is web-only evidence: outside Audit mode it can block an eligible address (`BlockOK`, see section 2) and page; it
  never isolates or kills on this alone.
- **If it fires:** as for KEY EXPRESSION: assume the keys may be exposed, check the response sizes and what followed
  from that address, and plan the rotation (the rule's own guidance is to rotate the machineKey and the connection-string
  credential).
- **Blind spots:** without the query string (`cs-uri-query`) in the IIS log it sees only code that is in the URL path; behind a load balancer the source address may
  be the balancer; the code markers match the NemesIIS payload family and may miss other families.

### AIA-04a: web worker wrote a script page (Sentinel and Defender AIA-04a)

- **Catches:** the web worker, its child, or a download tool started by the worker creating, changing or renaming an
  `.aspx`, `.ashx`, `.asmx`, `.php`, `.jsp`-type page under a web root (`inetpub`, `wwwroot`, `htdocs`, `webapps`,
  `/var/www/` and the site roots you add: `WebRoot` rows in `AIA_Config` for Sentinel, the web-root placeholders for
  Defender). This is how web shells are planted.
- **Why it matters:** A planted page is the attacker's way back in. An agent writes one within seconds of first access, then sends it commands.
- **Ignores:** `Temporary ASP.NET Files` and Tomcat's `work\Catalina` compile output; files outside web roots; the
  content-management upload folders you list (`CmsExclude` rows in `AIA_Config` for Sentinel, the CMS-folder
  placeholders for Defender; a bounded folder path: a neighbouring folder still alerts).
- **Data it needs:** NRT on `DeviceFileEvents` (both platforms).
- **Severity:** Medium (High severity on class A or X). High only as part of `AIA-SEQ`.
- **If it fires:** find the page and **preserve it** (copy and hash) before anyone removes it; check the IIS log for
  requests to that page afterwards.
- **Cannot see:** pages uploaded by a **file-transfer service** (FTP, SFTP or WebDAV). Such a page is written by that
  service, not by the web worker, so this rule can't see it being written. What that web shell does later **may** be caught,
  if it matches a rule (for example `AIA-01`, `AIA-02`, `AIA-03e` or `AIA-SEQ`) and that rule's data is collected; neither
  the upload nor its later use is guaranteed to be seen. The Sentinel pre-flight query
  `aia_preflight_4_coverage.kql` lists the web servers where this applies.
- **Blind spots:** web roots not covered by the defaults or your `WebRoot` rows (Defender: placeholders) are silently
  missed; content systems that legitimately save pages need a narrow folder exclusion (quickstart step 9).

### AIA-04b: decode or write into a script page (Sentinel and Defender AIA-04b)

- **Catches:** a command under the web worker whose **output destination** is a script page in a web root:
  `certutil -decode x.b64 C:\inetpub\wwwroot\shell.aspx`, a base64 decode, `echo ... > page.aspx`, `Set-Content`,
  `WriteAllBytes`. The `Step` detail says DECODE or WRITE.
- **Why it matters:** Agents often send a web shell as base64 text and decode it into a page on the server, because that passes filters that look for page uploads.
- **Ignores:** a page that is only named on the line (for example printed inside quotes), decoding *from* a page into
  another file, and approved deployments: in Sentinel, a command whose program (or its parent) is a `DeployTool` **and**
  whose command line names a `DeployFolder` from `AIA_Config` (either one alone excludes nothing); in Defender, the
  deployment placeholders. Your `WebRoot` rows count as web roots here too.
- **Data it needs:** NRT on `DeviceProcessEvents` (both platforms).
- **Severity:** Medium (High severity on class A or X). High only as part of `AIA-SEQ`.
- **If it fires:** as `AIA-04a`; a DECODE into a page is the classic web-shell drop.
- **Blind spots:** a write the command-line parser cannot follow; `AIA-04a` still sees the file being created.

### AIA-05: command web-shell traffic (Sentinel only)

- **Catches:** web requests that carry a **command**: a command parameter on a script page (`cmd=whoami`,
  `c=net user`), a base64 parameter that decodes to a command, or inline page code with an execution or file token
  (`Process.Start`, `WScript.Shell`, `Server.MapPath` ...) answered 200 or 500 (a 500 can still mean the command ran). The
  shipped query does not require the page to be new, in an upload folder or hit at machine speed (the rule's
  description mentions those for base64 parameters); it records them as extra detail.
- **Why it matters:** requests like these are what a web shell in use looks like: each one may carry a command the
  agent sends. Several in a short time from one address suggest someone is operating the server through the site. The
  rule sees the request, not the result: confirm on the server (EDR, the page itself) whether commands ran.
- **Ignores:** requests without command content, including a script page in an upload folder or a new page requested
  quickly with no command (hunting signals only); application values such as `cmd=netstat_report`; base64 that does not
  decode to a command.
- **Data it needs:** every 10 min over 1 day on `W3CIISLog` (the day is the baseline for "new page"; the detection
  itself looks at the last 40 min).
- **Severity:** High when corroborated (2 or more separate command- or secret-bearing requests from the same source to
  the same server within a sliding 30 min), otherwise Medium. Web-only: outside Audit mode it can block an eligible
  address (`BlockOK`, see section 2) and page; it never isolates or kills on this alone.
- **If it fires:** check the EDR on that server for programs started under `w3wp.exe` at the same times; look for the
  page that is receiving the commands.
- **Blind spots:** commands hidden in request **headers** (`X-Cmd`) are not in `W3CIISLog`; without `cs-uri-query` in
  the IIS log the parameter and base64 branches see nothing and inline code is seen only if it is in the URL path; a load balancer in front hides the real source.

### AIA-06: defence impairment after an earlier alert

- **Catches:** Defender or logging being switched off, a security-killer tool, a driver loaded from a temp or
  ProgramData folder (or a known vulnerable driver), an **unsigned** service installed from temp or ProgramData, or a
  tampering attempt, within **30 minutes after** another AIA alert on the same server. The earlier alert ("anchor") is
  listed in the alert.
- **Why it matters:** Turning off security tools is how an intrusion moves from noisy to silent. Coming right after another alert on the same server, it is rarely a coincidence.
- **Ignores:** impairment with no earlier alert on that server in the 30 minutes before; ordinary services installed from
  temp or ProgramData folders unless the EDR records their file as unsigned (a service named like a known
  security-killer tool counts even if signed, in Sentinel).
- **Data it needs:** Sentinel every 10 min over 2 h; Defender every hour over 4 h.
- **Severity:** Medium (High severity on class A or X). High only by completing an `AIA-SEQ` sequence.
- **If it fires:** treat the anchor alert and this one together; the attacker may be trying to blind your tools, so
  check the server's Defender health and preserve evidence early. Don't change existing protection settings yourself;
  raise it with their owner.
- **Blind spots:** it depends on the anchor rules being on. Sentinel anchors on alerts whose titles start
  `AIA-01` to `AIA-05`; Defender anchors on its `AIA-01`, `AIA-02`, `AIA-03`, `AIA-04a`, `AIA-04b` alerts and on
  Defender's own high-severity web-shell alerts. Renaming those rules breaks the anchor.

### AIA-07: exploit-shaped requests at agent tempo (Sentinel only)

- **Catches:** one source sending **5 or more** exploit-shaped requests (NemesIIS markers, traversal and encoding
  tricks, build enumeration) with at least half the gaps 3 seconds or shorter, **or** asking for **3 or more**
  different .NET build paths within 5 minutes at any speed.
- **Why it matters:** Agents try many exploit variants quickly and check the exact .NET build to choose one. Speed and variety from one address are the signs of an automated tool rather than a browser.
- **Ignores:** exploit words that appear only in the user agent, referer or cookies; slower, smaller bursts.
- **Data it needs:** every 10 min over 40 min on `W3CIISLog` and `CommonSecurityLog`.
- **Severity:** Medium (High severity on class A or X, like every Medium rule, so it can page there). SPEC's intent
  for this rule is to block the address with an expiry rather than to page.
- **If it fires:** usually internet scanning. Check whether the same address later shows up in `AIA-05`, `AIA-03w` or
  an EDR alert.
- **Blind spots:** firewall rows carry URLs only when the firewall inspects the web traffic; IIS log times are to the
  second.

### AIA-08: exploit reached the code without running anything

- **Catches (Sentinel `AIA-08`):** page source generated by `w3wp.exe` with no child process (other than `conhost.exe`
  or `WerFault.exe`) from 30 seconds before to 30 seconds after it, an antivirus detection that is either named `SuspVbBreakOut` (anywhere on the server), raised by the worker, or in
  `Temporary ASP.NET Files`, or an
  exploit-shaped IIS request followed within 10 seconds by a compile. **Defender** splits it into `AIA-08a` (the
  compile without a child) and `AIA-08b` (the antivirus detection).
- **Why it matters:** the evidence suggests the exploit got far enough to reach the server's code and only the last
  part failed or was blocked. The next attempt may succeed.
- **Ignores:** in normal cases, ordinary compiles after a deploy or app-pool restart (the compiler runs, so there is a
  child within the 30 seconds). A compiler logged outside that window, or missing from the EDR data, can still
  trigger it, so baseline each server.
  Note that the request-then-compile branch does not check for child processes: if it fires, also look for
  execution alerts (`AIA-01`, `AIA-02`, `AIA-04`) on the same server, since the exploit may have gone further.
- **Data it needs:** Sentinel every 30 min over 2 h; Defender `AIA-08a` every hour over 4 h, `AIA-08b` NRT.
- **Severity:** Medium (High severity on class A or X).
- **If it fires:** treat the server as possibly still vulnerable and confirm its patch level with the **patch owner**
  as well as the SOC. The compile branch shows the worker generated page source with no program started within 30 seconds either side; for the
  antivirus branch, check the detection's process and path before blaming IIS (a `SuspVbBreakOut` name matches
  anywhere); the request-then-compile branch ties an
  exploit-shaped request to a compile within 10 seconds. Do not quarantine
  `App_Web_*` files: they are the site's own compiled code.
- **Blind spots:** sites built as VB/C# Web Forms compile pages normally; baseline each server.

### AIA-08w: inline code reached the server (Sentinel only)

- **Catches:** a request with inline page code answered 200 or 500, **without** command or secret words in it. The
  rule and SPEC treat this as a lead that the injected code reached the page compiler and the server may still be
  vulnerable. The rule only sees the request and its status, so confirm with the server owner's patch level and the
  EDR record of that server.
- **Why it matters:** a request carrying page code that gets a 200 or 500 may mean the server accepted and compiled
  it, so the flaw an agent needs may be open, even if this request did no harm. Confirm before concluding.
- **Ignores:** requests with command words or the secret words in its own exclusion list (such as `MachineKey` or
  `web.config`; the two rules use different secret-word lists). Those with execution or file words go to `AIA-05`
  (200 or 500); those with `AIA-03w`'s secret words go to `AIA-03w` only when answered 200. So an inline request
  carrying one of `AIA-08w`'s excluded secret words, answered **500**, with no execution word, is raised by neither
  rule: a blind spot worth a manual IIS search.
- **Data it needs:** every 10 min over 40 min on `W3CIISLog`.
- **Severity:** Medium (High severity on class A or X).
- **If it fires:** route to the patch owner as well as the SOC; check for later `AIA-05` / `AIA-03w` from the same
  address.
- **Blind spots:** without the query string (`cs-uri-query`) in the IIS log it sees only code that is in the URL path.

### AIA-09: systematic probing, then a hit (Sentinel only)

- **Catches:** one source asking for **50 or more** different paths in 5 minutes, **80 % or more** answered 4xx, at a
  steady machine pace, and **after** that sweep a 200 on an exploit-like path (an upload-folder script, a backup or
  config file, `.git`, `.env`, a command-shaped request) within 30 minutes.
- **Why it matters:** Agents map a site fast, then go straight for what they found. The hit after the sweep is the moment probing turned into access.
- **Ignores:** a 200 on the site root or default page; a 200 that came before the sweep was complete.
- **Data it needs:** every 10 min over 40 min on `W3CIISLog`.
- **Severity:** Medium (High severity on class A or X).
- **If it fires:** read the URL in the alert (it always got a 200) and the matching IIS record for the details. Do
  not open it in a browser: it may be a web shell or expose secrets. Ask the server owner whether that path should be
  public, and leave any test of it to the incident lead.
- **Blind spots:** background scanners trip the sweep part daily; only the follow-up 200 makes it an alert.

### AIA-10: AI/LLM endpoint probing (Sentinel only)

- **Catches:** requests for AI API paths such as `/v1/models`, `/v1/chat/completions` or `/api/tags` against any server not
  listed in `AIA_Allowlist` with Type `LLMHost`. The rule does not know which servers really host an AI service: an
  unlisted one that does will also alert.
- **Why it matters:** AI-driven tools look for exposed AI endpoints as they go, and this probing was seen before an
  AI-driven intrusion. The requests alone do not show how the scanner is operated; on a server with no AI service they
  are a weak lead worth noting.
- **Ignores:** servers listed in `AIA_Allowlist` with Type `LLMHost`.
- **Data it needs:** every hour over 1 h on `W3CIISLog` and `CommonSecurityLog`.
- **Severity:** Low (Medium severity on class A or X). It feeds `AIA-SCORE`.
- **If it fires:** usually a daily review item; it matters when the same address appears in other AIA alerts.
- **Blind spots:** firewall rows need web inspection to carry the path.

### AIA-11 and AIA-11o: known agentic infrastructure

- **Catches:** traffic with an address on `ARTEX_AI`, `NemesIIS_IOC` or your own `AIA_TI`. Inbound or unclassified
  hits are `AIA-11`; a server with a positive class A to D connecting **out** to a listed address is `AIA-11o` (a
  download or call-back, not just edge noise).
- **Why it matters:** These addresses were seen running AI-driven attack tooling. A server reaching out to one is more serious than one knocking on the edge, because it suggests a download or call-back.
- **Ignores:** network ranges (the lists hold single addresses only). In Sentinel an unlisted device connecting out
  stays `AIA-11` (Low). In Defender, `AIA-11` leaves out outbound connections and `AIA-11o` covers only classified
  servers, so an outbound connection from an unclassified device raises **neither**; rely on the Indicators path for
  those devices.
- **Data it needs:** Sentinel every hour over 1 h on `CommonSecurityLog`, `W3CIISLog` and `DeviceNetworkEvents`;
  Defender (optional) every hour over 4 h. Defender's primary path is importing the lists as Indicators.
- **Severity:** `AIA-11` Low, `AIA-11o` Medium (each one step higher on class A or X).
- **If it fires:** a list hit is a lead, not proof. Check the list's age and attribution, and what the server did
  around that time.
- **Blind spots:** the lists must exist and return rows; an empty or missing list matches nothing. Build them with
  `analyzer/build_feed_lists.py` (section 5).

### AIA-12: server talks to AI/LLM APIs

- **Catches:** a server (Defender says it is a server, or it is class A to D) connecting to a public LLM API or
  reseller such as `api.openai.com` or `api.anthropic.com`: unapproved AI use, or an attacker driving a model from
  inside.
- **Why it matters:** An attacker inside can drive a language model from your own server, and staff can run unapproved agents there. Servers rarely have a reason to talk to these APIs.
- **Ignores:** non-servers; hosts listed as approved in `AIA_Allowlist`.
- **Data it needs:** Sentinel every hour (events from the last hour; the 7-day period is only for device details);
  Defender NRT, scoped to server groups.
- **Severity:** Medium (High severity on class A or X).
- **If it fires:** ask the server owner whether an approved integration does this; if not, find the process that made
  the connection.
- **Blind spots:** `RemoteUrl` is filled only for some connections; firewall or proxy logs with host names see more.

### AIA-13: agent user agents (a booster, not a rule)

- **Catches:** requests to exploit-like paths whose user agent is a tool or a bare client string: `(NemesIIS)`,
  `python-httpx`, `aiohttp`, `Go-http-client`, `curl/`, `nuclei`, `sqlmap`, a bare `Mozilla/5.0` and similar.
- **Why it matters:** many AI-driven tools never set a browser-like user agent. Combined with other signals it makes an
  automated attacker more likely.
- **Ignores:** everything on its own. A user agent is trivial to fake, so `AIA-13` never raises an alert by itself.
- **Data it needs:** `W3CIISLog` (the user-agent field), inside the Sentinel `AIA-SCORE` rule. Defender has no web log
  and no `AIA-13`.
- **Severity:** none. It adds 5 points to `AIA-SCORE`.
- **If you see it:** it appears only as part of an `AIA-SCORE` alert; work the alerts behind the score.
- **Blind spots:** attackers who copy a normal browser's user agent; IIS logs without the user-agent field.

### AIA-14: server does internal reconnaissance

- **Catches:** the server itself as the **source** of: domain enumeration commands under the web worker; a burst of
  connections to **20 or more** internal addresses, or **15 or more** ports on one internal address, within 5 minutes;
  **30 or more** LDAP connections in 5 minutes from a child of the web worker; or **10 or more** different accounts
  failing to log on from it within 10 minutes. The title says which evidence (`edr`, network log or auth log).
- **Why it matters:** After the web server, an agent looks for the next target: domain controllers, file shares, accounts. A web server that scans or sprays the network is being used as a stepping stone.
- **Ignores:** allowlisted hosts; for the network-burst and password-spray evidence only, servers whose `Role` is
  `scanner`, `management` or `dc` (Defender: the `AIA-Role-` device tags). Domain-enumeration commands under a web
  worker still alert on those servers. Also ignored: the web worker's own LDAP binds.
- **Data it needs:** Sentinel every 15 min over 2 h, using the saved functions `AIA_IdentityMap` and
  `AIA_NetRecon`; Defender every hour over 4 h.
- **Severity:** Medium (High severity on class A or X). Never an IP block (the source is your own server). High only as
  part of `AIA-SEQ`.
- **If it fires:** confirm it is not a scanner or management tool you forgot to list; if it isn't, look for the other
  steps on that server.
- **Blind spots:** a NAT or proxy between the server and the domain controller hides the source of logon failures.

### AIA-SEQ: the attack chain

- **Catches:** **3 or more different steps on one server** within a sliding **60 minutes**, at least one of them seen by
  the EDR. Sentinel combines EDR steps with web steps from that server's own IIS log, and can count one targeted
  FINGERPRINT from up to 24 hours before the first post-exploit step (or later, up to the completing step). The title lists the steps, for example
  `3 distinct steps in 60 min (FINGERPRINT,VERIFY,RECON)`.
- **Why it matters:** An agent finishes its checklist in minutes (about 87 seconds in public reporting). One step can be a false positive; three different steps on one server within an hour rarely are.
- **Ignores:** repeats of one step (ten recon commands are one step); chains seen only in web, firewall or logon logs
  (they never make `AIA-SEQ`); probing that is not targeted, that is, neither exploit-shaped nor from an address
  that probed at most two of your servers (an exploit-shaped probe counts however many servers it hit); a fingerprint
  more than 24 hours before. It alerts once per server per rolling 60 minutes.
- **Data it needs:** Sentinel every 15 min over 26 h, using seven saved functions (deploy them first); Defender every
  hour over 4 h, endpoint steps plus password-spray NETRECON from Defender for Identity logon failures
  (`IdentityLogonEvents`, not EDR evidence), with no web steps and no FINGERPRINT.
- **Severity:** High on every class.
- **If it fires:** this is the pack's most important alert. The step list in the title is not in time order:
  rebuild the order from the timestamps of the underlying EDR events and IIS records. The alert itself gives the step
  names, the step count and the first step's time (Defender: the event that completed the chain); the per-step
  evidence is only in the rule's query results, so rerun the rule's query as a search or look up the events. Read in order, the steps are the attacker's checklist so far. Follow DEPLOY section 7 in full. If the steps include WRITE or DOWNLOAD, plan for stolen keys (DEPLOY section 7
  step 4).
- **Blind spots:** Defender's version misses attacks that run inside the web worker without starting programs. The
  Sentinel version needs `SecurityEvent`, `CommonSecurityLog` and `SecurityAlert` to exist in the workspace, or the
  query fails (quickstart step 2), and its web steps do not see commands in request headers.

### AIA-SCORE: agent score (Sentinel rule; Defender hunting query)

- **Catches:** a points total of the AIA alerts of the last 30 minutes per source address and per server. Each AIA
  ID counts **once**, at its highest weight (High 40, Medium 20, Low 5, never more than the ID's catalogue weight; web
  views count as their parent, `AIA-03w` as `AIA-03`). A threat-list hit (`AIA-11` / `AIA-11o`) is raised to 40 when
  the same key also has a High alert. Then it adds a speed bonus (+15) and an agent user-agent bonus (+5, `AIA-13`).
  Example: two `AIA-02` alerts (20, counted once) plus one `AIA-05` Medium (20) plus the speed bonus (15) = 55, "agent
  activity".
- **Why it matters:** Many weak signals from one address or server add up. The score helps you decide which alerts to work first.
- **Ignores:** totals under 30; the speed bonus when `AIA-07` is the only behaviour.
- **Data it needs:** every 10 min over 30 min on `SecurityAlert` and `W3CIISLog`.
- **Severity:** 60 or more = "agent intrusion likely" (High); 30 to 59 = "agent activity" (Medium). It drives triage
  only and never contains anything.
- **If it fires:** open the alerts that make up the score and work them in order of severity.
- **Blind spots:** it only sees alerts whose titles start with the AIA ID; renamed rules drop out.

### AIA-CONF: device in two classes (Defender only)

- **Catches:** a device with more than one `AIA-Class-` tag, or a tag that disagrees with its device group.
- **Why it matters:** A device with two classes could get the wrong response once automation is on; the pack fails safe and asks a person to fix it.
- **Ignores:** devices already in the `AIA-Conflict` group (they are already failing safe).
- **Data it needs:** every hour over 4 h on `DeviceInfo`.
- **Severity:** High (page), no action in any mode.
- **If it fires:** tell the person who owns the device groups; the device needs one class. Don't move devices between
  groups yourself during a pilot.
- **Blind spots:** it reads manual device tags only; dynamic tags are not compared here (the action gate checks both).

## 5. What widens coverage

- **IIS logs in Sentinel (`W3CIISLog`).** If the table doesn't exist in the workspace at all, rules that read it can fail
  instead of returning nothing: leave those rules (`AIA-03w`, `AIA-05`, `AIA-08w`, `AIA-09`, `AIA-SEQ`) disabled until
  the table exists and pre-flight 1 passes. If the table exists but holds no rows for a server, `AIA-03w`, `AIA-05`, `AIA-08w` and `AIA-09` see nothing for it,
  `AIA-07` and `AIA-10` see only what inspecting firewalls forward in `CommonSecurityLog`, and `AIA-SEQ` loses its web steps and FINGERPRINT, so an attack that runs only inside the web worker cannot reach it
  (sequences with enough endpoint, network or logon steps still can). Log the
  query string (`cs-uri-query`) and user agent; adding fields is a change for the server owner (quickstart step 2).
- **The saved functions.** `AIA-SEQ` and `AIA-14` cannot run without them. With them, Sentinel's `AIA-SEQ` adds web
  steps and targeted FINGERPRINT to the chain, which Defender alone cannot see, and counts NETRECON from firewall and
  Windows logon logs as well as from the EDR.
- **The threat-intelligence watchlists.** `AIA-11` / `AIA-11o` read `AIA_TI`, `ARTEX_AI` and `NemesIIS_IOC`;
  each list that exists and returns rows contributes matches on its own, and a missing or empty one matches nothing. Build them on an analyst workstation with `analyzer/build_feed_lists.py`, excluding your own
  public networks, and reuse lists that already exist instead of replacing them (quickstart step 5).
- **Defender `Device*` tables in Sentinel.** With the endpoint tables streamed into the workspace, the Sentinel rules
  watch the endpoint too and `AIA-SEQ` can join EDR steps with web steps from the same server. Connecting the Defender
  XDR connector is a separate change for its owners (quickstart step 2).
- **Firewall logs (`CommonSecurityLog`)** add the edge view (`AIA-07`, `AIA-10`, `AIA-11`) and east-west scanning for
  `AIA-14` and `AIA-SEQ`. **Windows logon events (`SecurityEvent`)** add the password-spray form of NETRECON.

## Keeping an eye on the rules (read-only)

These read Sentinel tables. Run them in the **Log Analytics workspace → Logs** (always works), or in Defender
**Advanced hunting** if your Sentinel workspace is onboarded to the unified Defender portal (the Sentinel tables are
visible there; time picker "Set in query"). Run one block at a time; in Advanced hunting a blank line ends a query.

The pack's pre-flight queries in [microsoft/sentinel/preflight/](../microsoft/sentinel/preflight/) do most of this
for you: `aia_preflight_3_health.kql` shows, for each AIA rule, whether its latest run succeeded. To check one rule's
logic in your own tenant without waiting for an attack, run its replay query from
[microsoft/sentinel/replay/queries/](../microsoft/sentinel/replay/queries/): it runs the rule's exact logic over a few
made-up events, changes nothing, and says in its header what it should return. The queries below are the manual
versions.

**M1: alerts from AIA rules in the last day.** Normal result: none.

```kusto
SecurityAlert
| where TimeGenerated > ago(1d)
| where AlertName startswith "AIA-"
| project TimeGenerated, AlertName, AlertSeverity, CompromisedEntity, Status, SystemAlertId
| order by TimeGenerated desc
```

**M2: incidents that contain AIA alerts.** This finds them through the alert IDs, so it also catches an AIA alert
that was grouped into an incident with a different title.

```kusto
let AiaAlerts = SecurityAlert
| where TimeGenerated > ago(14d)
| where AlertName startswith "AIA-"
| distinct SystemAlertId;
SecurityIncident
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, Title, Status, Severity, Owner, AlertIds) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| where AlertId in (AiaAlerts)
| summarize arg_max(TimeGenerated, Title, Status, Severity, Owner) by IncidentNumber
| order by IncidentNumber desc
```

It takes each incident's latest version before matching, so it shows current details. It only looks back **14
days** for both alerts and incidents: an incident whose AIA alert is older than that won't appear (widen both
`ago(14d)` values, within your budget, to look further back).

**M3: rule health records.** Each row summarises the health records for one rule (not strictly one per run; look
at `Failures` and `LatestIssue` first). This only returns rows if Sentinel's **Auditing and health monitoring** has **Analytics
health** turned on (it's off by default). An empty result is **inconclusive**: it can mean health monitoring is off, or
that no rule ran or reported in the last day. Check the monitoring setting first; if it's on and a rule you enabled
has no rows, find out why it isn't running. Without health monitoring, use each rule's **Insights** tab.

```kusto
SentinelHealth
| where TimeGenerated > ago(1d)
| where SentinelResourceName startswith "AIA-"
| summarize HealthRecords = count(), Failures = countif(Status != "Success"), LastRecord = max(TimeGenerated)
    by SentinelResourceName
| join kind=leftouter (
    SentinelHealth
    | where TimeGenerated > ago(1d)
    | where SentinelResourceName startswith "AIA-" and Status != "Success"
    | summarize arg_max(TimeGenerated, Description) by SentinelResourceName
    | project SentinelResourceName, LatestIssueAt = TimeGenerated, LatestIssue = Description
  ) on SentinelResourceName
| project SentinelResourceName, HealthRecords, Failures, LastRecord, LatestIssueAt, LatestIssue
```

**M4: who created or changed AIA rules** (needs the auditing setting). An import often shows as **two** successful
writes (create, then save) a couple of minutes apart. Don't assume that's harmless: check that the caller, the
operation, the time and the rule all match a change you planned. This query returns the account name of whoever made
each change: **keep its output out of anything you share**.

```kusto
SentinelAudit
| where TimeGenerated > ago(7d)
| where SentinelResourceName startswith "AIA-"
| project TimeGenerated, SentinelResourceName, OperationName, Status, Caller = tostring(ExtendedProperties.CallerName)
```
