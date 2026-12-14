# CrowdStrike Falcon

> **New here? Start with [QUICKSTART.md](QUICKSTART.md)**: a plain, step-by-step walkthrough that is safe to follow in production.

## The effective workflow

**Next-Gen SIEM / LogScale is the focal point.** Falcon endpoint telemetry and IIS logs flow into it, because a host
kill chain is only fully visible when the two are joined; firewall logs add the edge and east-west view. Falcon custom IOAs keep their own path for
stopping single steps on the server, and Falcon Fusion carries notification and containment.

1. **Onboard the telemetry.**
   - Install **Falcon Insight** on every web server and domain controller.
   - Make Falcon telemetry searchable in Next-Gen SIEM (native) or LogScale.
   - Send **IIS W3C logs** from every internet-facing server, and **firewall** logs (FortiGate, Palo Alto or other),
     through the **Falcon LogScale Collector**.
2. **Tag your assets once.** Classes A–E become host groups (sensor grouping tags), each with its own prevention
   policy and Fusion workflow. Untagged servers are treated as class B (critical, a person decides).
3. **Falcon custom IOAs watch the server.** They flag each risky step under the IIS worker. After validation, a small
   set acts inline: a Process Creation rule with the **Kill Process** action on an actual key-extraction process, and
   File Creation rules with the **Block** action on script pages written into the web root by the IIS worker. Check
   that your sensor version and platform support each action; single-step IOAs never trigger host containment.
4. **Next-Gen SIEM / LogScale connects the steps into one kill chain per host.**
   - It joins Falcon events with IIS requests (targeted probing, and requests that may have reached code inside the web server process) and firewall logs.
   - One or two steps raise a Medium detection.
   - Three distinct steps on the same host within an hour (one seen by Falcon; a targeted fingerprint of the host may
     come up to 24 hours earlier), or key extraction on its own, are intended to raise a High correlation detection.
5. **Fusion routes and acts.** Workflows keyed on severity and host group send the built-in notifications. After
   validation, they apply network containment to lower-impact servers on High only. Identity and critical servers
   are never contained automatically; a person decides (IOA kill or block of a single process or file may still apply,
   per the [response matrix](../docs/RESPONSE-MATRIX.md)).
6. **The analyst works the detection in the Falcon console** and follows the "first 15 minutes" steps in
   [docs/DEPLOY.md](../docs/DEPLOY.md).

```mermaid
flowchart LR
  subgraph WebServer["Web server"]
    FS[Falcon sensor]
    IIS[IIS W3C logs]
  end
  FW[Firewall / WAF]
  FS --> IOA[Custom IOA rule groups]
  IOA -- "inline kill / block<br/>(after validation)" --> FS
  FS -- "Falcon telemetry" --> NGS[Next-Gen SIEM / LogScale<br/>queries, AIA-SEQ]
  IIS -- "LogScale Collector" --> NGS
  FW -- "LogScale Collector (syslog)" --> NGS
  IOA --> DET[Detections]
  NGS -- "correlation detections" --> DET
  DET --> FUS[Fusion workflows<br/>by severity and host group]
  FUS --> NOTE[Built-in notifications]
  FUS -. "network containment<br/>C/D/E High, after validation" .-> FS
```

| Source | How | What it enables | Priority |
|---|---|---|---|
| Falcon Insight on web servers and domain controllers | Falcon sensor, host groups per asset class | Endpoint steps, key extraction, logon failures for spray detection, inline IOA actions, containment | **Required** |
| Falcon telemetry in Next-Gen SIEM / LogScale | Native in Next-Gen SIEM; check how your subscription makes it searchable in LogScale | Endpoint steps inside the host sequence | **Required** for the host sequence |
| IIS W3C logs from every internet-facing server | Falcon LogScale Collector | Targeted fingerprinting, web shells, exploit shapes, requests that may have reached code (request evidence, not proof of execution) | **Strongly recommended** |
| Firewall / WAF logs | Falcon LogScale Collector (syslog) | Edge view, east-west scans from a server, server-to-LLM traffic | Recommended |

## Product details

**Description:** custom IOA rule groups (detect and block variants), Falcon Fusion workflows for notification and containment by host group, and LogScale queries for step and sequence detection.

**Prerequisites:** Falcon Insight on the web servers; Fusion; LogScale / Next-Gen SIEM for the sequence rules.

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. See **How to integrate**
> below.

> **Linux web servers: keep them out of automated response for now.** This test release is built for Windows/IIS; on
> Linux web servers (PHP-FPM, Tomcat) some rules also fire on normal WordPress updates, template caches and CI tools.
> Until the Linux rules ship, **don't enable any AIA automated action for a scope that contains Linux hosts**, and treat
> their AIA alerts as watch-only. Do this by leaving AIA actions off for those scopes, never by moving hosts or
> changing their existing policies, and check that existing automation can't act on those alerts. In Contain-light and Full mode, `AIA-04d`'s page-write **Block** could block a
> WordPress plugin update. **How:** on any prevention policy that applies to Linux hosts, attach only the AIA
> **Detect-only** rule group; if an AIA Block or Kill group is already attached there, detach or disable that AIA group.
> That changes only the AIA rule group's attachment; leave every other prevention setting as it is, and never move
> Linux hosts to another prevention policy (a host gets one policy, and moving it changes all its protection). Keep
> Fusion AIA workflows from containing Linux hosts (exclude them in the workflow's host conditions, or keep the
> workflow notification-only).

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

> Integrate the rules first in a lab, a non-production environment, or a production pilot in Audit mode
> ([PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md)), with **every automated response action turned off**, and check field names and syntax marked `[ASSUMPTION]` in the
> rule files on your platform version. Production use, and turning on blocking, killing, quarantine or isolation,
> come only after testing shows the rules behave in your environment, following the rollout in `docs/DEPLOY.md`.
>
> **Before testing, check your existing automation.** Rules from this pack create alerts named `AIA-…`. Make sure no
> automation already in your environment will act on them: automated investigation and remediation, SOAR playbooks,
> automation rules, Fusion workflows, SIEM remediation policies, or EDR policy-driven mitigation. Keep the shipped
> rule names (the correlations depend on them). A production pilot is for a tenant where none of this pack's rules run
> yet; if some already run, change them through DEPLOY's process instead. Verify the `AIA-` exclusion matches no
> unrelated alert and apply it at alert or rule level, never to a whole incident; otherwise keep the rules as searches. If you can't confirm this, don't test there.

1. **Custom IOAs:**
   - Under **Endpoint security → Custom IOA rule groups**, create a rule group per platform and add each rule with the
     fields given in the rule file.
   - Use the **Detect** (monitor) action only; never **Block** or **Kill** during testing.
   - **In a lab:** assign the group to a prevention policy that applies only to a test host group.
   - **In a production pilot:** don't create, reassign or edit prevention policies or host groups. Keep the IOA logic as
     Next-Gen SIEM / Event Search queries only. Deploy the IOA rule group itself later, in a lab or after DEPLOY's
     tests, through a separately reviewed change.
2. **LogScale / Next-Gen SIEM:**
   - Save each query as a saved search. In a production pilot, restrict the **alert targets** to the pilot servers after
     correlation, but keep every input complete (for example `AIA-FP breadth` needs all internet-facing servers);
     if that doesn't fit the capacity budget, run the query manually.
   - Add an alert with the **built-in email action** to a test or pilot mailbox.
3. **Falcon Fusion:**
   - **In a production pilot, keep the AIA workflows disabled** (see PRODUCTION-PILOT.md).
   - In a lab, build workflows from the definitions with **notification actions only**, and **don't add network
     containment or kill actions** during testing.
4. Review detections and alerts weekly and record false positives per rule.

## Contents

**AIA** = AI-agent attack: an intrusion run by an AI agent rather than a person.

This is the CrowdStrike part of the AIA
(AI-agent attack) detection-and-response pack. Spec: `../docs/SPEC.md`. Districts deploy it in **their own** Falcon
tenant. Nothing here has been run in a tenant yet. Items marked **[ASSUMPTION]** must be checked in your console first.

## Files

| File | Layer (SPEC) | What it holds |
|---|---|---|
| `falcon_custom_ioa.md` | **T0 prevent** | Custom IOA rule groups for AIA-01, 03, 04, 06 (plus Detect-only 02s, 12a): every field, action per mode, severity, and host group |
| `fusion_workflows.md` | **T1 contain / T2 notify** | Fusion workflows per asset class × severity, using built-in triggers and actions only: containment, email, comment, release |
| `aia_logscale.md` | **T1 correlate / T2 notify / T3 score** | Queries for AIA-01..14 (AIA-14 NETRECON, 2026-12-13) and AIA-SEQ, the agent score (per IP, per host), alert settings (built-in email action), and the Low digest |
| `aia_asset_class.csv` | lookup | `host,class,ip,role` template (A–E; 2026-12-13: `ip` maps a firewall / logon source to its host, `role` scanner / management / dc is never a NETRECON source). Untagged = B for response routing; AIA-11o needs a positive A–D row (server IPs) |
| `aia_agentic_infra.csv` | lookup | `ip,source,added` template for AIA-11. Fill it from published feeds only |
| `aia_released.csv` | lookup | `ip,watermark_ms,released_by,why` (review 5): release watermark. Keep the marker row `0.0.0.0` (without it every block fails closed); one row per address a person released |
| `aia_netrecon_exclusions.csv` | lookup | `host,reason` (2026-12-13): allowlisted NETRECON sources (name or address): district scanners, monitoring / backup / management servers, SCCM / Intune |
| `aia_block_exclusions.csv` | lookup | `cidr,reason` (review 2): proxies / load balancers / NAT egress, own servers, scanners, partners, security-center egress. ATTACKERIP marks any match `block_ok="false"` |
| `import/` | import (v0.1.2-test) | Generated import files: the custom IOA group as Terraform + Falcon API JSON (**Detect only, created disabled, attached to no prevention policy**), the starter LogScale alerts (disabled, email only, pilot-filtered) and hunting searches as package files, and a safe stdlib loader. See `import/README.md` |

## Coverage

| AIA | Custom IOA | Fusion | LogScale | Derived from |
|---|---|---|---|---|
| 01 marker echo (VERIFY, Medium since 2026-12-13) | 01a/b/c (Detect) | routes, never contains | yes | NemesIIS LogScale 1, 2. ARTEX H4 |
| 02 risky step under the worker (step signal, Medium; the 3-stage High is superseded by SEQ) | 02s download stage only | routes, never contains | yes (one row per step) | NemesIIS LogScale 1. ARTEX H4 |
| 03 machineKey = KEY (KEY PROVEN acts alone; KEY EXPRESSION = High page only, review 11) | **03r1/03r2 (Kill)**: KEY PROVEN, the aspnet_regiis.exe image; 03a/03a2/03b/03b2: **Detect** (KEY EXPRESSION, page only); 03c1/03c2 Detect (KEY SEARCH, Medium) | contains C/D/E in Full on KEY PROVEN (03r1/03r2, LogScale 03p) only; never on KEY EXPRESSION | yes + script-content; **03w** web view (Medium, High when corroborated; never contains) | NemesIIS LogScale 8 |
| 04 script page write (WRITE / DECODE, Medium) | 04a / 04a2 / 04c / 04d (Block write = T0); 04b1/2 Detect | routes, never contains | yes | NemesIIS LogScale 5, 10 |
| 05 header/param shell | — (Falcon has no HTTP data) | via NG-SIEM, notify only | yes: command content required (05a header, 05d inline exec code 200/500, 05p command parameter, 05b base64 parameter); Medium, High when corroborated; upload-folder hit = hunting | ARTEX H2. New |
| 06 defence impairment (IMPAIR, Medium) | 06a–d (Kill / Block = T0, unchanged) | routes, never contains | yes (anchored on any step, 30 min) | new |
| 07 exploit tempo | — | — | yes (≥ 5 at tempo; 07b ≥ 3 build paths / 5 min) | NemesIIS FortiSIEM 1 / Sentinel 15 |
| 08 reached code | — | — | yes; **08w** web view (Medium) | NemesIIS LogScale 3, 4 |
| 09 probing | — | — | yes | ARTEX H3, `artex_iis_hunt.py` |
| 10 LLM probing | — | — | digest | ARTEX H1 |
| 11 agentic infra | — | routes 11o (Medium) | inbound: digest + score (5); **11o** server outbound: alert (Medium, 20) | ARTEX H6, NemesIIS IOC lists |
| 12 server → LLM API | 12a (Detect) | routes (Medium) | yes | ARTEX H5 |
| 13 agent UA | — | — | score booster only | ARTEX H3 |
| **SEQ** ≥ 3 distinct steps / 60 min on one host (2026-12-13) | — (an IOA sees one event) | **the** containment trigger (with 03) | yes: Falcon steps + IIS web steps tied to the host, ≥ 1 Falcon step | SPEC "High = sequence" |

## Changes 2026-12-12 (integration pass)

From tuning (items cited by number) and the synthetic test lab (`../testlab/`):

| What | Where | Why |
|---|---|---|
| **AIA-01 MARKER rewritten.** Only sentinel-like tokens after `echo` / `Write-Output` / `Write-Host`, next to a delimiter: UPPER/digit/`_` tokens ≥ 4 chars ending `-END` `_END` `:OK` `:FAIL`, `…END-<hex>`, `ENDNMSS`, `NEMESIIS…`, `__X_DONE__`-style, mixed hex tokens ≥ 4 chars, plus `whoami & echo X & set /a`. The generic "echo T1 & cmd & echo T2" form is gone. Tokens case-sensitive in LogScale (no `/i`; command verbs case-insensitive since review 1); also safe if the IOA engine is case-insensitive. A split two-rule form is given in case of the IOA length cap | `falcon_custom_ioa.md` MARKER, `aia_logscale.md` MARKER / AIA-01 / host score | The old form fired on a benign app-pool batch wrapper (testlab `bn11`). **Must NOT fire:** `cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe" in.docx out.pdf & echo Done`. All sample attack lines still match (`../testlab/aia01_marker_check.py`) |
| Score: tempo booster needs ≥ 5 events (was 10) and is **not added when AIA-07 is the only core behaviour** | score by IP | Item 1. AIA-07 already requires tempo; double counting put every commodity exploit scanner at 35 |
| AIA-07: ≥ 5 shaped requests (was 10) with at least half the gaps ≤ 3 s, or **07b** ≥ 3 distinct .NET build paths in 5 min | AIA-07, 07b, score | Item 2. Single-target agents sent 5-12 shaped requests; build iteration is kit/agent behaviour at any pace |
| New **AIA-08w Medium**: code-shaped request answered 200/500 with no exec/secret tokens; also notify the patch owner | AIA-08w, both scores, Fusion note | Item 3. First successful probe flagged at 0 s instead of at the first command |
| New **AIA-03w High**: same shape plus MachineKey/ValidationKey/DecryptionKey/ConnectionStrings/web.config, answered 200; response = rotate machineKey and the connection-string credential | AIA-03w, both scores, Fusion note | Item 4 |
| AIA-05 web tokens: `AppDomainAppPath`, `Directory.GetFiles/GetDirectories`, `Server.MapPath`, `File.ReadAllText/WriteAllBytes/Delete`, `Request.Headers(` added; status 200 **or 500** (new 05d) | AIA-05d, score | Item 5. A 500 on a Process.Start payload still ran the command |
| AIA-09: follow-up 200 still required; a 200 on `/` or the default page no longer counts; backup/config files do | AIA-09 | Item 6 |
| AIA-11 split: inbound = Low (digest, 5); **AIA-11o** server-initiated outbound to a listed IP = Medium (block + notify, 20) | AIA-11/11o, score, digest, Fusion note | Item 7 |

**Not expressible here (or only approximately):**
- Custom IOAs see no HTTP, so none of the web changes (03w, 05d, 07, 08w, 09, 11o) exist at T0; they are LogScale /
  NG-SIEM only and reach Fusion only as correlation detections.
- The per-IP score is one aggregate per window, not the analyzer's sliding 30-min windows; 07b and AIA-09's burst
  ordering are not in it (they count through their own detections).
- AIA-09 "variation within bursts" (the analyzer's fix for a burst preceded by a long pause) is only approximated by
  filtering gaps ≤ 20 s **[ASSUMPTION: sub-pipeline syntax]**; ordering ("then a 200") is still not checked.
- AIA-11o needs server IPs in `aia_asset_class.csv`: an internal source with no A–D row is AIA-11 (Low), never 11o.

## Changes 2026-12-12 (review 1)

Offline review (`r_logscale`, 8 findings) plus the pack-wide rules in `../docs/SPEC.md`, "Cross-platform rules". Each finding was re-checked against the file before changing it.

| # | Finding (file) | Disposition | What changed |
|---|---|---|---|
| 1 | Class A/B host also in a C/D/E group satisfies Full-mode containment (`fusion_workflows.md`) | **Fixed** | Classes mutually exclusive: containment needs exactly one of C/D/E and *does not include* A, B or `AIA-NoAutoContain`; overlap fails closed to notification; new WF-CONFLICT; pre-promotion group check and a lab test (A+C host must not be contained) |
| 2 | AIA-05c: any 200 on `/files/report.aspx` = High (`aia_logscale.md`) | **Fixed** | 05c is hunting only (H-05c). Every AIA-05 alert needs command content; single request = Medium, ≥ 2 command/secret requests from the source in 30 min = High. Test lab `bn12` (single visits to `/files/report.aspx`, `/Uploads/Viewer.aspx`, `/media/gallery.aspx`; new health page polled every 2 s) fires nothing |
| 3 | AIA-06 anchor = any web-worker shell child; ProgramData exe by services.exe = tamper without a signature check (`aia_logscale.md`) | **Fixed** | Anchor = AIA-01..05 detections (`DetectName`) or the AIA-01 / 03 / 04 shapes; ProgramData/Public service and shell-started executables need `<UNSIGNED>` (branch deleted where the tenant has no signature field); each impairment joined to the latest anchor in the 30 min before it |
| 4 | Falcon AIA-04c blocks any cmd / PowerShell writing a page in a web root (`falcon_custom_ioa.md`) | **Fixed** | Split into 04c1 (worker parent), 04c2 (worker grandparent + shell parent), 04c3 (decode command line); DEPLOY_PARENTS and APP_WRITE_PATHS excludes. A deployment identity can't be excluded in an IOA (no user field): documented |
| 5 | Full workflow contains on High AIA-03w / 05d although web views "notify only" (`fusion_workflows.md`) | **Fixed** | "EDR evidence" condition: containment only on custom IOA detections or the EDR correlation rules; every web-only ID excluded by name; new WF-CDE-H-W notifies |
| 6 | AIA-02 first-to-last over the whole 5-min window (`aia_logscale.md`) | **Fixed** | `slidingTimeWindow(..., span=120s)` per event **[ASSUMPTION]**; documented fallback = 120 s buckets at 4 offsets (exact ≤ 90 s spans, never > 120 s). Emulation is exact sliding |
| 7 | IP score gives AIA-09 for 50 paths + 80% 4xx without follow-up or cadence (`aia_logscale.md`) | **Fixed** | Score s09 uses the AIA-09 conditions (exploit-like non-default 200, within-burst stdDev ≤ median); remaining approximation (30-min vs 5-min window, no ordering) documented; the score never blocks |
| 8 | Unlisted workstation defaults to B and becomes AIA-11o (`aia_logscale.md`) | **Fixed** | 11o: `strict=true` lookup and `class=/^[A-D]$/`; new 11n (non-server outbound) = Low digest; IP score x11o needs the positive class. Test lab `atk13` (untagged workstation → listed host: AIA-11, never 11o) |

Cross-cutting (SPEC review 1 rules) applied here as well:

| Rule | Change |
|---|---|
| Case-insensitive verbs | MARKER (IOA, split form, LogScale ×4 incl. AIA-06 anchor) spells echo / Write-Output / Write-Host / whoami / set /a case-insensitively; token constraint unchanged. IOA `(?i)` note excludes MARKER. Lab test with upper-case markers (`atk12`) |
| URL decoding | New WEBNORM block (`+` → space, then `urlDecode()` **[ASSUMPTION]**) on AIA-03w / 05 / 08w and the IP score; documented fallback and its limit (percent-encoded letters evade without `urlDecode()`); host-score web counts stay raw (triage weight only) |
| High needs execution / secret evidence | AIA-03w / 05 single request = Medium; 05a-alt (FortiGate IPS header signature) needs ≥ 2 hits and is Medium at most, single hit → digest; web-only IDs never contain |
| AIA-04a web roots | LogScale 04a only under `\inetpub|wwwroot|htdocs|webapps|www\`, excludes App_Data / aspnet_client + app write folders; the writer must be the worker (deploy tools never match) |
| Audit blocks nothing | Unchanged and restated: Audit = IOA `-Detect` everywhere, no containment workflow on. Design decision kept: class A keeps the automatic process kill (IOA `-Block` in Contain-light / Full), never auto-isolation |
| Score weights | Web shell 20 single / 40 corroborated (x05cmd / x03s); upload-folder page hit no longer scores (IP and host) |

Rejected: none. Test lab after the changes: emu:logscale and emu:falcon 0 MISS / 0 UNEXPECTED / 0 FIRED; the atk02
LogScale AIA-05 acceptance is removed (the base64 shell used twice now fires, Medium → High on the second request).

## Changes 2026-12-12 (review 2)

Offline review (`r_logscale`, 5 findings) plus the pack-wide round-2 rules (`../docs/SPEC.md`). Each finding was
re-checked against the file first. **5 fixed, 0 rejected.**

| # | Finding (file) | Disposition | What changed |
|---|---|---|---|
| L1 | AIA-03b: `MachineKeySection` script content with no lineage = High, can auto-isolate C/D/E (`aia_logscale.md`) | **Fixed** | 03b joins the script-control event (`ContextProcessId`) to its `ProcessRollup2` and needs the web worker as script host, parent or grandparent; without lineage it is hunting query H-03b. Lab `bn14` (admin MachineKeySection script, `ScriptControlScanTelemetry`, no worker) fires nothing; `atk03` 03b fires through `w3wp > powershell` |
| L2 | AIA-04b: decoder writing a page, no lineage / deployment exclusions; IOA kills it, High can contain (`falcon_custom_ioa.md`, `aia_logscale.md`) | **Fixed** | LogScale 04b: worker parent/grandparent required, `App_Data`/`aspnet_client` + approved folders excluded, `<DEPLOY_IDENTITY>` user exclusion, decode-without-lineage = H-04b hunting. IOA: 04b split into 04b1 (worker parent) / 04b2 (worker grandparent + shell parent) with an APP_WRITE_PATHS exclude; **04c3 (decode-only file write) removed** (same flaw; 04c1/04c2 cover the worker-descended write). Lab `bn14` (admin `certutil -decode` and `FromBase64String` into the web root) fires nothing; `atk02` still fires 04b1/04b2/04c2 |
| L3 | Any ≥ 16-char alphanumeric `p`/`cmd` value = command; 1 = Medium block, 2 = High (`aia_logscale.md`) | **Fixed** | B64DEC: the value (and a base64-looking command header, HDRB64) is URL-decoded and `base64Decode()`d **[ASSUMPTION]**; only decoded command content (DECCMD) counts. Without `base64Decode()` the branches are deleted and H-05b is hunting only. HDRCMD lost its bare-base64 alternative. Raw length relaxed to 12 + padding (decode is the gate; `{16,}` missed `p=d2hvYW1pIC9hbGw=`). Lab `bn15` (base64 state tokens) fires nothing; `atk02` base64 shell decodes to `whoami /all`, `ipconfig /all` → AIA-05 High |
| L4 | AIA-07b first-to-last over the 15-min window misses 3 builds in 1 min after an earlier probe (`aia_logscale.md`) | **Fixed** | `slidingTimeWindow(count(build, distinct=true), span=5m)` per source **[ASSUMPTION]**; fallback = 5-min buckets at two offsets, never first-to-last. Lab `atk18` |
| L5 | AIA-09 accepts a 200 *before* the sweep (`aia_logscale.md`) | **Fixed** | `last_hit200 > sweep_start` (first 4xx) in the alert and in the IP score's s09. Lab `bn16` (page visit, then 404 sweep) fires nothing |

Cross-cutting (round-2 rules) applied here as well:

| Rule | Change |
|---|---|
| 1 Host High needs worker lineage / an endpoint anchor | 03b and 04b as above. **AIA-06** carries the anchor's provenance: endpoint anchor (High AIA-01..04 IOA / correlation detection or the 01/03/04 shapes under a worker) = AIA-06 High; web-only anchor (AIA-03w / AIA-05) = **AIA-06 Medium (web-anchored)**, notify only; `sc create … binPath= ProgramData` removed from TAMPER (service impairment needs the `<UNSIGNED>` binary branches). IOA **06c / 06d** (EDR-killer name / driver drop, no anchor) are now **Medium**: still kill / block, never a containment trigger. Host score counts only High endpoint detections (`x0206`, `xioa`) |
| 2 Base64 alone is not command evidence | B64DEC / DECCMD (L3) in WEBSHELL rows and the IP score |
| 3 Corroboration | WEBSHELL rows: one row per request (a request matching several branches counts once: lab `atk19` = Medium), counted **per source** across hosts in a **sliding 30-min** window, secret (03w) and command (05) requests **together**: `high_secret` / `high_cmd`. Lab `atk14` (one secret + one command request 7 min apart) = AIA-03w High and AIA-05 High |
| 4 Class conflicts fail closed | New dynamic host group `AIA-Class-Conflict` (any two class tags) with a top-precedence `-Detect`-only prevention policy (no kill/block); every automated Fusion workflow excludes it; WF-CONFLICT notifies (and pages when one class is A); lookup conflict check query; promotion test with a C+D host. Lab `atk16` (C+D host, AIA-01 High) = notify only |
| 5 One validated attacker IP | ATTACKERIP block on every blockable alert: `attacker_ip` + `block_ok` / `block_why` (internal/reserved ranges, `aia_block_exclusions.csv`: proxies, LBs, own servers, scanners, partners); XFF-derived `source.ip` never blocks unless the proxy sanitises it. Fusion text: the edge blocks only `attacker_ip` with `block_ok="true"` |
| 7 Windows / sequence | 07b sliding 5 min (L4); AIA-09 200 follows the sweep (L5) |
| Routing | Every alert carries `aia_confidence` (this hit's) and `evidence` (`endpoint` / `web`); Fusion keys on severity **and** host group; class-A Medium pages (WF-A-M) with a promotion test; the "EDR evidence" condition also excludes `web-anchored` and `no web anchor` names |

Design decisions kept: class A keeps the automatic IOA process kill (never auto-isolation; conflicted hosts get
`-Detect`), untagged = B, Audit acts on nothing, web-only detections never contain or kill. Test lab (emulations
updated, RULE_TEXT drift 0): emu:logscale and emu:falcon 0 MISS / 0 UNEXPECTED / 0 FIRED on the 35 scenarios.

## Changes 2026-12-12 (review 3)

Offline review (`r_logscale`, 4 findings) plus the pack-wide round-3 classes (`../docs/SPEC.md`). Each finding was
re-checked against the file first. **4 fixed, 0 rejected.**

| # | Finding (file) | Disposition | What changed |
|---|---|---|---|
| L1 | AIA-06 anchored on a worker-written page without AIA-04's write-folder exclusions: a CMS write under `App_Data` + an unrelated impairment = High, could contain C/D/E (`aia_logscale.md`) | **Fixed** | Endpoint anchors are actual High endpoint detections (High AIA-01..04 IOA / NG-SIEM detections) or the High alert predicates **in full**: the AIA-04a branch now carries `App_Data` / `aspnet_client` (+ approved folders) like the alert. Same gap found in the **IOA**: `AIA-04a` (worker writes a page, **Block**) had no APP_WRITE_PATHS exclude, so it blocked, detected High and anchored AIA-06 on an approved CMS write: exclude added (one exclusion list on the alert, the anchor and the IOA) |
| L2 | AIA-11o told the firewall to block `destination.ip` with no validation, conflict check or class A handling (`aia_logscale.md`) | **Fixed** | 11o runs ATTACKERIP on `attacker_ip := destination.ip` (one public unicast remote address, not an exclusion / own server / allowlisted), CLASSRES on the server (a conflicted server = notify only), `block_mode="hold"` for a class A server (human-release group, never the IPS quarantine), `block_from` = newest outbound connection. Inbound 11 / 11n now carry `block_ok="false"` explicitly |
| L3 | ATTACKERIP started at `block_ok="true"`: multicast / documentation / reserved addresses passed; AIA-07 / 09 grouped on `src` and then read the discarded `source.ip` (`aia_logscale.md`) | **Fixed** | `block_ok` starts `"false"`; set `"true"` only for exactly one valid address outside NONPUBLIC (adds 0/8, 192.0.0/24, documentation 192.0.2/24 + 198.51.100/24 + 203.0.113/24 + 2001:db8::/32, 192.88.99/24, 198.18/15, multicast, 240/4, broadcast, ::/128, 64:ff9b::/96, 100::/64, 2001::/23, ff00::/8), not an exclusion, not an own server (asset lookup). Queries grouped on `src` set `attacker_ip := src` |
| L4 | AIA-09 compared the 200 with the sweep's **first** 4xx: 404, 200, then 49 404s fired (`aia_logscale.md`) | **Fixed** | SWEEPDONE: `sweep_done` = time of the source's **50th distinct 4xx path** (`accumulate()` [ASSUMPTION]; stricter fallback `last_hit200 > last 4xx`); the alert and the IP score's s09 need `last_hit200 > sweep_done`. Lab `bn19` |

Round-3 classes applied here as well:

| Class | Change |
|---|---|
| 1 Lineage | Host score `x01` (marker) now needs a web-worker parent (lab `bn17`: a scheduled task under NETWORK SERVICE / an app-pool identity echoing `WARMUP-END` scored 40); `xioa` no longer counts a web-only `AIA-03w High`. No CrowdStrike rule keys on a service identity: LogScale uses the identity only as an *exclusion* (04b `<DEPLOY_IDENTITY>`), IOAs have no user field. 03b already joins the script event to its process on `aid` + `ContextProcessId` (inner join, the sensor's process ID for that process instance): lab `bn18` (admin MachineKeySection script 40 s after an unrelated worker shell) fires nothing |
| 2 Conflicts at action time | CLASSRES (all memberships of a host, `X` on two or more) and TARGETS (every host the source reached) on every blockable alert; a conflict on any target = `block_ok="false"`. Fusion host-group conditions are evaluated when the workflow runs (documented); IOA prevention on a conflicted host = the top-precedence `AIA-Class-Conflict` policy with `-Detect` only (round 2, unchanged). Lab `atk20` |
| 3 IP validity | L3 / L2; inbound AIA-11 / 11n, AIA-10, AIA-13 and the score are outside the automated block set (`block_ok="false"`). Lab `atk21` (240.0.0.7) |
| 4 Class A | `block_mode="hold"` whenever a target (or the 11o server) is class A: the consumer uses a separate human-release address group, never FortiGate quarantine / banned-user, or notifies only. Lab `atk22` |
| 5 Expiry | `block_from` = the newest event supporting that alert's block (last qualifying request / last 200 after the sweep / last outbound connection); the consumer counts 7 days from it and refuses an already-expired alert |
| 6 Windows | AIA-02 `slidingTimeWindow(span=120s)` already sliding (lab `atk24` 0/60/130/170 s fires, `atk25` 0/119/121 s does not). WEBSHELL corroboration is per emitted (source, host) row, each row in its own sliding 30 min (an isolated request on another host 39 min later stays Medium). AIA-09 sequence = L4 |
| 8 Test lab | Every emulation lists its production `RULES`; alerts carry `rule`, `block_ok`, `block_mode`, `block_from`. Action models `../testlab/action_model/falcon.yaml` (IOA Kill / Block per rule incl. the Medium T0 kill of 06c / 06d, Fusion WF-CDE-H-C) and `../testlab/action_model/logscale.yaml` (edge block / hold for the block set, NG-SIEM → Fusion containment) describe the configured actions |

Not expressible / left as documented: `readFile()` inside `join()`, `collect(separator=)` and `accumulate(partitionBy=)`
are [ASSUMPTION]; their fallbacks (a resolved class lookup regenerated by the weekly conflict check; `last_hit200 >
last 4xx`) are stricter or depend on the check having run, and say so.

## Changes 2026-12-12 (response-matrix fix: class E)

| Change | Why |
|---|---|
| TARGETS counts `t_classBCD` (targets in class B, C or D; untagged = B) next to `t_conflict` / `t_classA`; ATTACKERIP adds `case { t_classA = 0 \| t_classBCD = 0 \| block_ok := "false" ... }`: a source whose targets are all class E is notify only. 11o sets `t_classBCD := 1` (its server is A–D by construction) | The SPEC matrix has no IP block for class E (E Medium = notify; E High = isolate on endpoint evidence). The edge block allowed class E at High and Medium (listed as an open deviation after review 3). Sentinel (playbook rule 22 excludes `[ClassE]`), FortiSIEM (`[R]` B–D only), the analyzer (MATRIX E has no block) and Defender (manual block A–D) already matched |
| Test lab: `_logscale.target_class` / `alert()` give `block_ok=False` for an all-E target set; `action_model/logscale.yaml` edge block = classes B–D, drift literal = the new case line | Emulation / action-model parity with the query |

## Prerequisites

- **Falcon Prevent + Insight** on IIS/web servers (custom IOAs need Prevent for Kill/Block, Insight for telemetry).
- **Falcon Fusion SOAR** (included with Insight in current bundles). **[ASSUMPTION]** that it is in your SKU.
- **LogScale / Next-Gen SIEM** with Falcon telemetry **and** IIS W3C logs (Falcon LogScale Collector). Ideally FortiGate
  or PAN logs as well. Without IIS logs, AIA-05, 07, 09, 10 and 13 return nothing, and **that doesn't mean you're safe**.
- For AIA-05a: IIS **custom-field logging** of the request headers you care about (`X-C`, `X-Cmd`, …).
- Optional: Script-Based Execution Monitoring (AIA-03b), Real Time Response in Fusion (optional extras only).
- Host groups `AIA-Class-A` … `AIA-Class-E` and `AIA-NoAutoContain`. Prevention policies split per class.

## Deployment

1. **Asset classes:** create the host groups (`falcon_custom_ioa.md`, "Rule groups") and fill `aia_asset_class.csv`.
   Untagged servers stay on the default server policy and are treated as **B**.
2. **Lookups:** upload `aia_asset_class.csv` and `aia_agentic_infra.csv` (Files). Refresh `aia_agentic_infra.csv`
   on a schedule from published feeds.
3. **Email actions:** create the built-in Email actions `AIA-Email-SOC` and `AIA-Email-Page` (the paging address).
4. **Custom IOAs:** build the `-Detect` and `-Block` groups and assign `-Detect` (Audit).
5. **LogScale:** run each query by hand for 7 days of history. Fix field names (`<IIS>`, `<FW>`, `<HDR_CMD>`), then
   save them as alerts (or NG-SIEM correlation rules).
6. **Fusion:** build the workflows, all **disabled**. Enable the Audit set.
7. **Test** on a lab host: the benign marker command in `falcon_custom_ioa.md`, step 7, and the benign wrapper that
   must **not** fire.

## Rollout modes (one switch per platform)

| Mode | Custom IOA | Fusion | LogScale |
|---|---|---|---|
| **Audit** (about 2 weeks) | `-Detect` group | notify workflows only | alerts (email) |
| **Contain-light** | `-Block` group on server classes (kills the child process, blocks the page write) | notify only. Isolation needs a human (one click) | unchanged |
| **Full** | `-Block` | `WF-CDE-H-C` auto-contains a host in **exactly one** of C/D/E on **AIA-SEQ High or AIA-03 (KEY)** only, since 2026-12-13 (never class A/B, never a host in two classes, never `AIA-NoAutoContain`, never a web-only detection) | unchanged |

Before stepping up: false-positive review complete, exclusions documented, release procedure rehearsed, and the
district's change board told.

## Notifications: native only

Fusion **Send email** and LogScale **Email** actions only (plus in-console detections). No webhooks, Slack/Teams
plugins, or scripts. Routing uses severity (confidence) and host group / `class` (asset class), per the SPEC.

## IP blocking

Falcon has no built-in **edge** IP block. Every "block IP" cell in the SPEC matrix is carried out by the district
firewall (FortiSIEM → FortiGate remediation, `../fortinet/fortisiem/`) or by hand from the score / AIA-05/07/09 outputs, which
carry `attacker_ip`. Only `attacker_ip` is blocked, and only when `block_ok="true"` (review 3: one public unicast
address, not an exclusion / own server, no conflicted target), after the allowlist check, with an expiry the block
mechanism enforces: 7 days from `block_from` (the newest supporting event; refused when already past), or for
`block_mode="hold"` (a class A target) the separate human-release address group, never the FortiGate IPS quarantine /
banned-user API. FortiSIEM's address-group auto-block ships disabled until the district verifies an expiring
mechanism (SPEC review 1, rule 2). Inbound AIA-11 / 11n, AIA-10, AIA-13 and the score never block.
**Class E never gets an IP block** (SPEC matrix: E Medium = notify, E High = isolate on endpoint evidence only): a source
whose targets are all class E carries `block_ok="false"` (`t_classBCD = 0`, 2026-12-12 matrix fix).
**Lifecycle (review 5):** the consumer keeps each block's `targets` (every alias, host name **and** target IP),
`block_from`, `block_mode` and alert, exports the active set as `aia_active_blocks.csv`, and the scheduled search
`AIA-Block-Revalidate` (hourly + after every `aia_asset_class.csv` upload or mode switch) emits the blocks to revoke
(conflict, class E only, class A under an expiring block, a hold whose target is no longer A, no stored targets).
**Entering Audit revokes every AIA block** at the consumer (block group / EDL emptied, AIA quarantines cleared).
**Release watermark:** a released address goes into `aia_released.csv`; evidence at or before its watermark never
blocks it again (`aia_logscale.md`, ATTACKERIP).

## Undo

| Action | Undo |
|---|---|
| Custom IOA kill/block | Switch the policy back to the `-Detect` group, or set the single rule to Monitor and add an exclusion |
| Network containment | Host management → **Lift containment**, or run the on-demand workflow `AIA Release containment` (it logs who and why) |
| Fusion workflow | Disable it. Detections still appear in the console |
| LogScale alert | Disable it |
| Edge block made by a consumer from `block_ok` | the consumer's own release (FortiGate: quarantine delete / remove from the group), then add the address to `aia_released.csv` (release watermark) |

Nothing in this pack deletes files, disables accounts, or wipes hosts.

**Status:** authored content, not tuned rules. Report errors or false positives to notifications@cccsecuritycenter.org.

## Changes 2026-12-12 (review 4)

| # | Finding | Disposition |
|---|---|---|
| L1 | AIA-05 High assigned to the wrong host/behaviour: `hi_cmd` set on any row whose window held a command, then merged per host | **FIXED**: WEBSHELL rows carry `corr` per request (another qualifying request from the same source within 30 min, either side, `neighbor()`); `hi_cmd` = a command row that is itself corroborated, `hi_sec` likewise; `block_from := last_high`. Test lab atk30 |
| L2 | IOA 06a / 06b treat web-worker ancestry as an AIA-01..05 anchor (High, could contain) | **FIXED**: 06a / 06b are **Medium** like 06c / 06d (T0 Kill, never containment; Fusion contains on High only). The anchored AIA-06 High is the LogScale correlation only. Design decision kept: IOA Kill / Block at Medium as T0 prevention, incl. class E for 06c / 06d |
| L3 | ATTACKERIP regex accepts `999.999.999.999` / `::::` | **FIXED**: strict IPv4 octets + `cidr()` parse, IPv6 only inside `2000::/3`; anything that does not parse stays `block_ok="false"` (emulation self-check) |
| L4 | AIA-09 ratio over the whole window, including requests after the 200 | **FIXED**: per-request trailing 5-min window (`slidingTimeWindow`); `sweep_done` = first request whose window qualifies; only a 200 strictly after it. The IP score joins the AIA-09 query itself. Test lab bn21 |
| class | Distinct requests, never log rows | 05a-alt and the score match `AIA.WebShell.HeaderCmd` exactly and count distinct sessions (the prefix also matched `.Rate`) |
| class | Worker identity | 04a: `java` / `javaw` only with an app-server command line on the writing process (joined by its unique Falcon ID), `work\Catalina` excluded; the AIA-06 anchor takes native workers only. IOA: page-write rules use WEBWORKER_PAGE (no java), new **04a2 / 04d2** for verified app-server JVMs |
| class | Process joins | Falcon `TargetProcessId` / `ParentProcessId` / `ContextProcessId` are unique per process (documented in "Data and field assumptions"); `RawProcessId` never joined |
| class | Block set completeness | AIA-08w was in the automated block set without CLASSRES / ATTACKERIP (single-row `match()`): fixed |

## Changes 2026-12-12 (review 5)

| # | Finding | Disposition |
|---|---|---|
| L1 | TARGETS resolved `coalesce([host.name, destination.ip])`: one alias only, so a C name on a D address resolved as C and could block | **FIXED**: every request's host name AND target IP are resolved (`CLASSSET` on each) and their memberships combined; two or more classes = `X`, no alias at all = unresolved = `X` (fail closed). AIA-11o combines `source.ip` with the server's name where parsed. More than 50 targets (the stored list would be truncated) = `block_ok="false"`. Test lab atk33 (emulation resolves `host.name|destination.ip`) |
| L2 | `last_high` mixed command and secret rows: a later corroborated secret-only request extended an AIA-05 block | **FIXED**: per-behaviour `last_high_cmd`, `last_high_sec`, `last_cmd`, `last_secret`; each alert's `block_from` is its own behaviour's (AIA-05 High / Medium, AIA-03w High / Medium) |
| class | Block lifecycle | Active-block export + `AIA-Block-Revalidate` + Audit transition (`aia_logscale.md`, "Block lifecycle"); test in DEPLOY Phase 2 |
| class | Release watermark | `aia_released.csv` (marker row, fail closed); ATTACKERIP refuses `block_from` at or before the watermark. Test lab S10 (atk23) |
| class | Falcon file-write Block | The IOA File Creation **Block** (04a/04a2/04c*/04d*, 06d) is modelled as its own action `block-write` in the test lab (no process is killed), with its own S3 / S8 checks; Fusion containment is bound to the workflow row's class / evidence / action / mode cells |

## Changes 2026-12-12 (review 6)

| # | Finding | Disposition |
|---|---|---|
| L1 | The AIA-06 anchor's AIA-04a branch omitted the alert's `work\Catalina` exclusion: a native Tomcat JSP compile under a web root + an unrelated impairment = AIA-06 High, containment of a C/D/E host | **FIXED**: the anchor carries the full AIA-04a predicate again (web root, not Temporary ASP.NET Files, not `App_Data` / `aspnet_client`, not `work\Catalina`). The other anchor branches (01a, 03a: worker parent only) are narrower than their alerts. Test lab bn27 (pre-fix LogScale AIA-06 fired) |
| class | Page-write destination | 04b: a second `CommandLine` filter (DESTPAGE) requires the page to be the parsed output destination; Falcon IOA 04b1 / 04b2 use the shared `DECODE_TO_PAGE` block; IOA 04a also excludes `JAVA_WORK` (the Tomcat service image). bn26, atk34 |
| class | Host-score corroboration per source | x03w was 40 for two secret requests from any two clients. **FIXED**: the first `groupBy` keeps host **and** `source.ip`, `x03w_hi` = one source with ≥ 2; the host takes the maximum |
| class | Raw-event matching | Web rules match `url.path` / `url.query` / the decoded `u`, and AIA-05a the parsed custom-header field `<HDR_CMD>`; no `@rawstring`. No change |

## Changes 2026-12-12 (review 7)

| # | Finding | Disposition |
|---|---|---|
| L1 | 04b and Falcon IOA `DECODE_TO_PAGE` matched a destination inside quoted text: `powershell -Command "Write-Output 'FromBase64String > C:\...\status.aspx'"` = LogScale High and Falcon **Kill** | **FIXED**: quote-aware - the verb / redirection must be outside quotes (balanced-quote prefix, `^`-escapes skipped, `powershell -c "..."` / `cmd /c "..."` wrapper stripped with its `'...'` strings skipped). Falcon's pattern now starts with that prefix instead of `.*` (RE2, no look-around; split guidance for length: 04b1a / b / c). Unresolvable quoting = no 04b / no Kill; the page write itself = 04a / IOA 04c. Test lab bn29 (pre-fix: LogScale High + Fusion isolate, Falcon kill), atk34 still High |
| L2 | WEBSHELL parameter branch matched command names as substrings: `/report.aspx?cmd=netstat_report` = Medium + block | **FIXED**: HDRCMD / CMDPARAM / DECCMD (definitions, WEBSHELL rows, score) need a whole command token followed by end / space / `.exe` / metacharacter; argument forms keep their shape. bn30 (pre-fix: AIA-05 High + edge block), atk35 positive control |

## Changes 2026-12-13 (design decision: High = sequence)

SPEC "High = sequence (2026-12-13)" on CrowdStrike. High (Fusion containment in Full, C/D/E only, every exclusion kept) =
the LogScale **AIA-SEQ** (≥ 3 distinct steps on one host in a sliding 60 min, at least one Falcon step) or **AIA-03**
(KEY: an actual key / config-secret read). Everything else is Medium.

| Area | What changed |
|---|---|
| Custom IOA (`falcon_custom_ioa.md`) | 01a-c Medium **Detect** (no marker Kill: not an approved T0 item); 04a / 04a2 / 04c1 / 04c2 / 04d / 04d2 Medium with the page-write **Block** kept as approved T0 prevention; 04b1 / 04b2 Medium **Detect** (the decoded page's write is still denied by 04c); 03a / 03b the only High IOAs (Kill), **[Superseded by review 11: 03a / 03a2 / 03b / 03b2 are now Detect (KEY EXPRESSION, page only); Kill and Fusion containment on key theft alone only via 03r1 / 03r2, the aspnet_regiis.exe image.]**  CREDKEY tightened to the SPEC KEY predicate (MachineKeySection reflection, `.ValidationKey` / `.DecryptionKey`, `aspnet_regiis -pd/-pdf/-px`, targeted `findstr` / `Select-String` of `<machineKey>` / `<connectionStrings>` in `web.config` / `machine.config` / `*.config`); 06a-d and 02s / 12a unchanged |
| Fusion (`fusion_workflows.md`) | WF-CDE-H-C contains only on `AIA-SEQ High` / `AIA-03 High` (NG-SIEM, KEY PROVEN 03p) and `AIA-03r1/03r2 High` (IOA, KEY PROVEN; since review 11 the expression IOAs 03a/03b are Detect and never a trigger); the "EDR evidence" condition is now "Sequence or key". Test before enabling: one Medium step must not contain; three distinct test steps in 60 min must |
| LogScale (`aia_logscale.md`) | Building blocks STEPCASE / WEBSTEP / JAVALINEAGE; AIA-01 / 04 / 06 Medium step signals; AIA-02 = one Medium row per step (RECON, DOWNLOAD, PRIVESC, PERSIST, IMPAIR, VERIFY by whoami / hostname); AIA-03 tightened (+ H-03n hunting for bare key names); AIA-06 anchored on any step of the host; new **AIA-SEQ** query; host score: SEQ and KEY 40, step signals 20 |
| Java lineage (round-8 finding) | a `java` / `javaw` parent or grandparent is the web worker only when its own command line proves an app server (JAVALINEAGE), in every lineage join: a non-web Java service running `cmd /c type web.config` is no step (test lab bn31) |
| Web steps | IIS rows logged by the host (`host.name` = the server, never the client Host header), code-ran (200 / 500). A command handed to a shell (header, command parameter, decoded base64, `Process.Start(` / `.Exec(` strings) is classified with STEPCASE (same step as the EDR event of that action); in-process code: secret token = KEY, file write (incl. `FromBase64String`, `DownloadFile(`) = WRITE, `DownloadString` / `DownloadData` / `HttpWebRequest` = DOWNLOAD, `MapPath` / `Directory.*` = RECON, the marker probe (AIA-08w shape, 200) = VERIFY; output read-back (`WriteFile`, `TransmitFile`) is no step. An all-web window never makes AIA-SEQ |

**Not expressible natively.** A custom IOA sees one event, so no IOA can count steps: the sequence lives in LogScale /
NG-SIEM and reaches Fusion only as a correlation detection (**[ASSUMPTION]** correlation rules in the SKU; without them
LogScale alerts email and a person contains). `slidingTimeWindow()` over a mixed Falcon + IIS stream, `split()` over
command values and the host-name join (Falcon `ComputerName` vs the IIS server name) are **[ASSUMPTION]**s with
documented fallbacks (shifted 60-min buckets; one STEPCASE pass per command field). IOAs still cannot verify a Java
parent's command line (custom IOAs have no parent command-line field): the IOA forms keep `java` in WEBWORKER for the
KEY rules (they need an actual key read), and the step signals that count towards SEQ are LogScale's. An in-process
chain (case ordering: marker, MapPath, WriteAllBytes inside w3wp) is invisible to every IOA except the page-write Block; it
reaches High only in the LogScale AIA-SEQ (test lab atk37).


## Review 9 (2026-12-13)

- **AIA-SEQ:** (1) a host-scoped IMPAIR is anchored **before** the window counts it (pass 1: 30-min anchor; pass 2: the
  60-min count over anchored rows only; atk48); (2) host identity = the **full** name (`ComputerName.MachineDomain` from
  aid_master; IIS `host.name` when full, else `aia_host_identity.csv` with only unique short names) - no short-name
  truncation (atk47); (3) WEBSTEP tracks `has_cmd` (shell command content present) apart from `cmd_step`: a shell command
  that is no step never falls through to the in-code tokens, which apply only to in-process code; (4) alert window 95 min
  (60 + 5 + 30 IIS lag), throttle 60 min per `seq_host` and the `ing_60m` slice (each run only newly eligible ends).
- **Falcon IOA AIA-03:** *(History, superseded by review 11: 03a / 03a2 / 03b / 03b2 are now **Detect**, High, page only; Kill and Fusion containment on key theft alone only via 03r1 / 03r2, the aspnet_regiis.exe image.)* Kill only with verified web-worker lineage - 03a / 03b under native workers (WEBWORKER_PAGE),
  03a2 / 03b2 when the Java parent / grandparent command line proves an app server (JAVA_APPSERVER); 03j1 / 03j2 (unverified
  Java) are Medium Detect only and never a Fusion trigger (bn32). LogScale score `x03` counts native parents only.
- **Precedence:** AIA-01 = `<STEPCASE> | step="VERIFY"`; Falcon 01a/b/c **exclude** STEPS_ABOVE_VERIFY (atk43).
- **KEY:** CREDKEY and the 03b ScriptContent form need a reflection verb / property access, never a bare name.

## Host kill chain + per-host windows (2026-12-13)

Design decisions 2026-12-13 (SPEC "Host kill chain + per-host windows"): A = every window keyed per host and sliding;
B = the host kill chain includes FINGERPRINT; plus NETRECON (the host doing network / identity reconnaissance).

**A. Per-host sliding windows (S13).** Changes in `aia_logscale.md`:

| Rule | Before | Now |
|---|---|---|
| Tempo block (AIA-05 / 07 / 09 / score) | gaps per source across all servers | gaps per source **and** logging server (`srv := lower(host.name)`) |
| WEBSHELL rows (AIA-03w / 05 corroboration) | `neighbor()` per source | per source **and** host: a request on host B never corroborates one on host A |
| AIA-07 / 07b | `groupBy([src])` / `groupBy([source.ip], slidingTimeWindow)` | `groupBy([src, srv])` / `groupBy([source.ip, host.name], slidingTimeWindow 5m)` |
| AIA-08 | fixed `bucket(span=2m, field=[aid, ...])` | **removed**: per `aid`, children in the sliding 2 min before and after each compile (two `slidingTimeWindow()` passes) |
| AIA-09 | trailing 5-min window per source | per source **and** host (sweep completion and the follow-up 200 on that host) |
| Score by IP | one score per source | one score per source **and** host |
| AIA-SEQ | sliding 60 min per `seq_host` (unchanged) | + FINGERPRINT join and NETRECON rows, same per-host key |

**Fixed-bucket constructs:** none remain in rule code. The documented fallbacks for a LogScale without
`slidingTimeWindow()` / `neighbor()` (fixed 30-s / 5-min / 60-min time slices for tempo, 07b, 09, AIA-14 and AIA-SEQ) are
**ALERT-ONLY APPROXIMATIONS**: notify only, never `block_ok="true"`, never the NG-SIEM correlation rule that Fusion
contains on. Test lab: `testlab/window_keys/logscale.py` (AIA-03 / 03w / 05 / 07 / 07b / 08w / 09 / 11o / SEQ / 14) and
`falcon.py` (every acting IOA = window `none`); atk50 (steps straddling an hour boundary), atk51 (sweep straddling a 5-min
boundary), atk52 (two hosts never combine).

**B. FINGERPRINT in AIA-SEQ.** `FPROWS` (saved search `AIA-FP rows`, 26 h): the requests of an AIA-07 / 07b / 08w / 09 /
10 detection of a source on that host (keyed by the logging server, any source) that WEBSTEP gave no step and that did
not run code (a 200 code-shaped request, or a 500 carrying an exec / secret token, is a step or the read-back tail of
one), plus the AIA-08 Falcon rows. Joined on `seq_host`: **one** step when a row lies in the 24 h before the window's
first post-exploit step and not after the completing step (`steps_60m >= 3 or (steps_60m >= 2 and fp_ok = 1)`); never a
stream row, so never a window end and never the EDR step (`edr_60m` counts Falcon post-exploit rows only). Falcon IOA has
no FINGERPRINT (no web logs, `falcon_custom_ioa.md`). **[ASSUMPTION]** saved-search references in a source filter /
`join()`, `join(start=26h)`, `array:filter()` (fallback: `min` / `max` of the fingerprint times, stricter).

**FINGERPRINT = targeted probing only (design decision 2026-12-13, SPEC "FINGERPRINT = targeted probing").** An FPROWS row counts only when (a) `fp_x = 1` - exploit-shaped: FPX (the NemesIIS directive quote and the
inline-code / web-shell markers on the decoded `u`), CODESHAPE, or the Falcon AIA-08 row; such a row counts with or
without an AIA-07 / 09 / 10 detection - or (b) its source's `fp_breadth` (new saved search **`AIA-FP breadth`**, 26 h:
distinct `host.name` with a 4xx or probe-shaped request from that `source.ip`; a superset of the lookback window, can only
miss) is at most **2** (`test(fp_breadth <= 2)`, the tunable `FP_MAX_SERVERS`; set `0` for exploit-shaped only - advised
when the repository holds fewer than three servers' IIS logs). Plain build enumeration, traversal, sweeps and
LLM-endpoint probes count only through (b). **[ASSUMPTION]** `test()` OR-ed with field regexes in one filter. Lab:
atk58 (sweeper of 3 servers: Medium), atk59 (exploit-shaped probe of 4 servers: High), atk60 (plain enumeration of 2
servers: High); named mutations: N 2 -> 3, gate weakened, FPX broadened to build paths, breadth keyed per (source, host),
4xx dropped from the breadth.

**NETRECON / AIA-14 (new, Medium, notify only).** STEPCASE gains NETRECON between WRITE and RECON (SPEC command form;
`net group "Domain Admins" /domain`, `nltest` are NETRECON, never also RECON). `AIA-14` (`aia_logscale.md`): 14n network
burst (Falcon `NetworkConnectIP4` = EDR, FortiGate east-west with the server as the source = network log; ≥ 20 internal
IPs or ≥ 15 ports on one internal host in 5 min, or ≥ 30 LDAP connections from a **child** of the worker), 14s spray
(`UserLogonFailed2` on the DC, `RemoteAddressIP4` = the server; ≥ 10 accounts in 10 min = auth-log step), 14c the
command form. Exclusions: `aia_asset_class.csv` `role` scanner / management / dc (new `ip,role` columns) and
`aia_netrecon_exclusions.csv`. No `attacker_ip`, no block, never Fusion containment (`fusion_workflows.md`); the rows feed
AIA-SEQ (`via` edr / fw / auth; only the Falcon form is EDR evidence). Falcon IOA: no NETRECON rule (no counting); the
command form joined STEPS_ABOVE_VERIFY (marker precedence).

**Test lab:** `logscale_AIA-14.py` (new), `logscale_AIA-SEQ.py` (FINGERPRINT + NETRECON, VIA edr / web / fw / auth),
`logscale_AIA-07 / 08 / 09 / 03w / 05 / SCORE` per host; `_logscale.netrecon_events()` (per host and evidence source,
`_seq.scan_bursts` / `spray_bursts`); named mutations `testlab/named_mutations/logscale.py` (24-h lookback, FINGERPRINT
counted once / never in the stream / never a web-step request, per-host keying of SEQ / WEBSHELL / 07 / 07b / 08 / 09 /
14, NETRECON thresholds, role exclusion, LDAP child lineage, precedence) and `falcon.py` (NETRECON in
STEPS_ABOVE_VERIFY). Scenario timing: atk01 completes at +900 s here (FINGERPRINT + VERIFY + RECON; `at_by`).

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules".
- **LogScale:** `AIA-03 High` = **KEY PROVEN** (query 03p: `FileName=/^aspnet_regiis\.exe$/i` + the decrypt / export switch
  + worker lineage); the NG-SIEM correlation `AIA-03 High` stays a Fusion WF-CDE-H-C trigger. New `### AIA-03e High` =
  **KEY EXPRESSION** (03a process form + 03b script form, not KEYLIT): High, label `AIA-PageOnly`, a KEY step for AIA-SEQ
  (STEPCASE unchanged), **never** a Fusion containment trigger (`AIA-03e High` does not start with `AIA-03 High`).
- **Falcon custom IOA:** Kill only on the new **03r1 / 03r2** (Image `.*\\aspnet_regiis\.exe`, Command line
  KEY_PROVEN_SW; parent WEBWORKER_PAGE, or grandparent WEBWORKER_PAGE under a SHELL parent). **03a / 03a2 / 03b / 03b2** =
  KEY EXPRESSION (CREDKEY_EXPR, exclude KEY_LITERAL): **Detect at High severity** - **[ASSUMPTION]** your console lets a
  Detect rule carry High severity (custom IOA severity is set per rule; if not, set the highest your console allows for
  Detect and route it to the page workflow). 03j1 / 03j2 / 03c1 / 03c2 unchanged.
- **Fusion:** WF-CDE-H-C names `AIA-03r1 High`, `AIA-03r2 High` (IOA) and `AIA-SEQ High`, `AIA-03 High` (NG-SIEM) only;
  never a KEY EXPRESSION detection. Re-run the WF-CDE-H-C "Test before enabling" (KEY EXPRESSION: page, no containment;
  aspnet_regiis: Kill + containment on class C in Full).

**Known limits (residual risk, documented):** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

## Role hosting = alert only (design decision 2026-12-13)

Shared / student web hosting servers get **no automated action of any kind** (alerts and paging only): `aia_asset_class.csv`
`role` `hosting` (LogScale ATTACKERIP **HOSTING**: `block_ok="false"`, `block_why="hosting: alert only"`, revoked by
`AIA-Block-Revalidate`), Falcon host group **`AIA-Hosting`** (top-precedence cloned prevention policy with only the
`-Detect` AIA rule groups: no IOA Kill / Block in any mode) and every Fusion action workflow excludes `AIA-Hosting`
(`falcon_custom_ioa.md`, `fusion_workflows.md`). Detections and severity unchanged. Test lab S17.

review (2026-12-13): every hosting decision reads `aia_hosting_keys.csv`, generated by `gen_hosting_keys.py` from
`aia_asset_class.csv` (alias closure over all rows, host and ip columns, marker row; upload both together, re-run on every
inventory change). The AIA-11o block also checks the **source** server: a hosting server's outbound connection never gets
its remote address blocked.

review: the attacker-IP own-server check also reads the inventory `ip` column and
`aia_hosting_keys.csv`, so a hosting server's address as the source of an attack on another server is never blocked.

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).

Review 7: `HOSTKEY` normalises the observed host (lower case, trailing dot) and also tries its short name;
AIA-11o resolves the role per event before grouping (`max(is_hosting, as=hosting_src)`); Falcon hosting protection is one
`AIA-Hosting-<baseline>` policy per existing baseline (`falcon_custom_ioa.md`).

Review 8: the AIA-14 role exclusion matches each `;`-separated value whole (`dc;hosting` stays excluded);
Falcon conflict policies are per baseline too, with explicit precedence (`falcon_custom_ioa.md`).

Review 10: `gen_hosting_keys.py` writes every address in its canonical spelling (IPv6 compressed,
IPv4-mapped -> IPv4). [ASSUMPTION] LogScale's IPv6 fields arrive compressed and lower case. Fusion: `WF-HOST-H-N` /
`WF-HOST-H-C` mirror `WF-CDE-H-N` / `WF-CDE-H-C` (no duplicate mail for a hosting host).

Review 11: **every High notifies in every mode.** In Full, the C/D/E Highs that are neither the containment
trigger (`AIA-SEQ High`, `AIA-03 High`, `AIA-03r1/03r2 High`) nor web-only - e.g. KEY EXPRESSION `AIA-03e` - now email the
SOC through the notify-only `WF-CDE-H-O`, mirrored for hosting hosts by `WF-HOST-H-O` (`fusion_workflows.md`).

Review 11 follow-up (2026-12-13): IPv6 fails closed - no automated block of an IPv6 / IPv4-mapped attacker address, or
of a source whose target is known only by IPv6 (`ipv6 not canonical: alert only`); revalidation revokes IPv6 blocks.

Review 12: the NETRECON role exclusion reads the union of every inventory row of the host and of its
address (join + `collect()`), so a `dc` row plus a separate `hosting` row stays excluded.

Review 13: IPv6 fails closed for **every** target with an IPv6 / IPv4-mapped address, named or not, and
`AIA-Block-Revalidate` revokes a block with any such stored target.

Review 14: the HOSTING join, hosting-keys marker and IPv6 target join now run in the ATTACKERIP pipeline
before the gates that read them (the `t_hosting` gate used to read the field before it was defined).

Review 18: the HOSTING gate is per detection - it reads the alert's own target; the any-target count is
the fail-closed fallback for an alert row that names no target. A source is still blocked on a non-hosting detection.
