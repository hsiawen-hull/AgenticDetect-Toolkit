# AIA: Falcon Fusion workflows (T1 auto-contain and T2 notify, built-in triggers and actions only)

Spec: `../docs/SPEC.md` (response matrix, rollout modes, native-notification rule).
Authored 2026-12-12. **Not tested in a tenant.** **[ASSUMPTION]** marks console labels that couldn't be checked against
CrowdStrike documentation, which sits behind the support portal. Fusion trigger and field names changed when Falcon
moved to unified "alerts". Match each one to the nearest label in your console.

## Ground rules

- **Built-in only.** The triggers are detection and alert triggers. The actions are **Contain device**, **Lift
  containment**, **Send email**, **Add comment** and **Update detection/alert** (status, assignee, tags).
  There are no webhooks, no third-party plugins, and no RTR custom scripts in the default set. The optional RTR extra
  is at the end, disabled.
- **Every workflow ships switched OFF.** The district turns workflows on according to the rollout mode (table below).
- **Every automated action writes an audit entry**: an **Add comment** action on the detection saying what was done,
  why (rule plus class), and how to undo it. The Fusion execution log is the second record.
- **Never automatic, on any class:** account disablement, file deletion, wiping, or RTR `rm`.
- **Hosts in `AIA-NoAutoContain` are never contained automatically.** Every containment workflow excludes them.
- **Hosts in `AIA-Hosting` (Role hosting: shared / student web hosting, design decision 2026-12-13) get no automated action of
  any kind**, in every mode and class: every workflow with an automated action (WF-CDE-H-C and every optional extra:
  RTR recycle / Get file) requires *Host groups does not include* `AIA-Hosting`, and its IOA policy is Detect only
  (`falcon_custom_ioa.md`). The notify / page workflows (WF-A-H, WF-B-H, WF-CDE-M ...) still fire by class: alerts and
  paging only. **A High on a hosting C / D / E host is emailed exactly as on a non-hosting one** (reviewes 6 / 10):
  WF-HOST-H-N mirrors WF-CDE-H-N (Audit / Contain-light), WF-HOST-H-C mirrors WF-CDE-H-C's email (Full, same trigger) and
  WF-HOST-H-O mirrors WF-CDE-H-O (Full, every other EDR High such as KEY EXPRESSION); web-only Highs go through
  WF-CDE-H-W for both. **Every High notifies in every mode** (review 11; test lab S17N coverage).

## Shared trigger and conditions

| Setting | Value |
|---|---|
| Trigger | **Detection → New detection** (newer consoles: **Alert → EPP Detection**). **[ASSUMPTION]** about the label |
| Condition "is AIA" | Detection **name / IOA rule name** *contains* `AIA-` **AND** Tactic *is* `Custom Intelligence` (only custom IOA detections) |
| Optional: Next-Gen SIEM correlation detections | If you deploy the LogScale queries as **Next-Gen SIEM correlation rules** (see `aia_logscale.md`), add a second trigger copy on **Next-Gen SIEM detection** with name *contains* `AIA-`. **[ASSUMPTION]** about trigger availability |
| Confidence | from **Severity**, which every AIA rule sets from the confidence of **that hit** (2026-12-13: the step signals AIA-01 / 02 / 04 / 06 are Medium; High = AIA-SEQ or AIA-03 KEY, plus the corroborated web views for notify / edge block) (review 2: e.g. AIA-05 one request = Medium, corroborated = High; AIA-06 web-anchored = Medium; IOA AIA-06a–06d (no detection anchor; 06a/06b since review 4) = Medium): High/Critical = High confidence. Medium = Medium. Low/Informational = Low |
| Asset class | **Host groups** *includes* `AIA-Class-A` … `AIA-Class-E`. **Untagged = B**: the "B" workflows use *Host groups does not include any of* A, C, D, E. Classes are **mutually exclusive** (next section); every workflow with an automated action also requires *Host groups does not include* `AIA-Class-Conflict` |
| Routing = severity **and** class | Every workflow keys on **both**: the severity (from the hit's confidence) and the host group. Class A pages on **Medium** as well as High (WF-A-M), so a filter on severity alone would send a class-A Medium to a mailbox. **Before each promotion** fire a test Medium detection on a class-A lab host (e.g. the AIA-12a Detect rule) and confirm it reaches the paging address |
| "Sequence or key" (containment only; 2026-12-13, SPEC "High = sequence") | Detection name *starts with* `AIA-SEQ High` (the LogScale sequence, deployed as an NG-SIEM correlation rule: ≥ 3 distinct steps on one host in a sliding 60 min, at least one Falcon step) or `AIA-03 High` (the LogScale KEY PROVEN query 03p as a correlation rule) **or** the custom IOA name *starts with* `AIA-03r1 High` / `AIA-03r2 High` (KEY PROVEN: the `aspnet_regiis.exe` image under the web worker with a decrypt / export switch; review 11). **Nothing else contains**: **KEY EXPRESSION** (`AIA-03e High` correlation, IOA `AIA-03a` / `03a2` / `03b` / `03b2 High` - a PowerShell key expression on a command line, which a regex cannot prove ran) is High and **pages** through WF-A-H / WF-B-H / WF-CDE-H-N but is **never** a containment trigger, and the step signals AIA-01, AIA-02, AIA-04 and AIA-06 (IOA and LogScale) are Medium, and the web-only IDs (`AIA-03w`, `AIA-05`, `AIA-07`, `AIA-08w`, `AIA-09`, `AIA-10`, `AIA-11`, `AIA-13`, `AIA-SCORE`) are excluded by name as before (review 1). Before 2026-12-13 any High custom IOA (marker, page write, decode) or `AIA-01/02/04/06 High` correlation detection qualified; one marker command could contain a class C host. The IOA Kill / Block of the Medium rules is T0 prevention, never containment |

## Asset-class membership: mutually exclusive, fail closed (review 1, every combination since round 2)

A host in `AIA-Class-A` that also sits in a C/D/E group (a dynamic group rule that overlaps, a copy-paste in a static
group) used to satisfy the Full-mode containment condition: a domain controller could be auto-contained. Now:

- **Verified at action time (review 3).** Host-group conditions are evaluated when the workflow runs, against the
  host's current groups, so a class change after the last weekly check still fails closed; the conflict group is
  dynamic (sensor tags) for the same reason. Never key containment on a cached class field copied into the detection.
- **Each containment condition requires exactly one class**: `AIA-Class-C` and **not** any of A, B, D, E (and the same
  for D and E), and **never** A or B, and never `AIA-NoAutoContain`. A host in two classes matches **no** containment
  workflow: it fails closed to notification.
- **Any combination fails closed (review 2).** Not only A/B with C/D/E: a host tagged C and D, or D and E, could
  still meet one of the three one-class OR groups if the condition was built loosely, and its prevention policy (one
  per host) still killed processes. Now every host with two or more class tags lands in the dynamic group
  `AIA-Class-Conflict` (`falcon_custom_ioa.md`, host groups), whose top-precedence prevention policy carries only the
  `-Detect` rule group (no kill, no block), and **every workflow with an automated action** (WF-CDE-H-C and any
  optional extra) requires *Host groups does not include* `AIA-Class-Conflict`. A conflicted host gets
  **notification only**.
- **WF-CONFLICT** (below) emails the SOC whenever an AIA detection lands on a host in `AIA-Class-Conflict` (or in more
  than one `AIA-Class-*` group), so the overlap gets fixed. The paging/notify workflows still fire for every class the host is in (the
  stricter class's paging is never lost).
- Before each promotion (Audit → Contain-light → Full), check **Host management → filter by each `AIA-Class-*` group**
  and confirm no host appears in two of them, and that every DC / AD FS / CA / Entra Connect / security console is in
  `AIA-Class-A` (dynamic rules by hostname pattern miss renamed hosts).

## Workflows (SPEC matrix, CrowdStrike column)

IP blocking isn't a built-in Falcon action. The edge block for every "block IP" cell in the SPEC is done by FortiSIEM →
FortiGate (`../fortinet/fortisiem/`) or the district's firewall, and **only** for the alert's `attacker_ip` when `block_ok="true"`
(ATTACKERIP in `aia_logscale.md`, review 2: exactly one validated public remote-client address; proxies, load
balancers, own servers, scanners, partners and ambiguous / XFF-derived candidates are never blocked). **Review 3:**
`block_ok` defaults to `"false"` and is set only for a **public unicast** candidate (multicast, reserved,
documentation, benchmarking, CGNAT, private, loopback, link-local and missing values are rejected), and never when any
host the source touched is in a class conflict (CLASSRES / TARGETS, resolved when the alert runs). The consumer applies
`block_mode`: `expire` = 7 days counted from `block_from` (the newest supporting event; an alert whose `block_from +
7 d` is past is refused), `hold` (a class A target) = the separate human-release address group, **never** the FortiGate
IPS quarantine / banned-user API. Inbound AIA-11 and 11n (Low) never carry `block_ok="true"`. Falcon handles the
**host** side: kill process (custom IOA), containment, and notification.

| WF | Name | Class | Severity | Actions (in order) | Mode it's enabled in |
|---|---|---|---|---|---|
| WF-A-H | `AIA A High: page` | A | ≥ High | 1. **Send email** to the paging address (subject `[AIA-High][Class A] {detection name} on {hostname}`). 2. **Update detection**: assign to on-call, status *In progress*, tag `AIA-High`, `AIA-ClassA`. 3. **Add comment**: "Class A. Isolation is human-approved (SPEC target < 15 min). Process kill by custom IOA (AIA-03r1/03r2 KEY PROVEN only) in Contain-light/Full. Undo: none needed." **No containment action.** An analyst contains from the console if needed | Audit, Contain-light, Full |
| WF-A-M | `AIA A Medium: page` | A | Medium | Send email (paging) + tag `AIA-Medium`, `AIA-ClassA` | all |
| WF-B-H | `AIA B High: notify, one-click isolate` | B or untagged | ≥ High | 1. Send email to SOC (subject `[AIA-High][Class B] ...`, body says "**one-click isolation**: Host management → {hostname} → Network contain"). 2. Tag `AIA-High`, `AIA-ClassB`. 3. Comment with the undo. **No automatic containment** (single-instance service) | all |
| WF-B-M | `AIA B Medium: notify` | B or untagged | Medium | Send email + tag | all |
| WF-CDE-H-N | `AIA C/D/E High: notify (Audit/Light)` | C, D, E; **not** `AIA-Hosting` (WF-HOST-H-N) | ≥ High | Send email + tag `AIA-High`, `AIA-Class{C|D|E}` + comment "isolation pending human (mode = Audit/Contain-light)" | Audit, Contain-light |
| WF-CDE-H-C | `AIA C/D/E High: auto-contain` | **exactly one** of C, D, E; **not** A or B; **not** `AIA-NoAutoContain`; **not** `AIA-Class-Conflict`; **not** `AIA-Hosting` | ≥ High **and EDR evidence**: `AIA-SEQ High` (≥ 3 distinct steps) or `AIA-03 High` / `AIA-03r1/03r2 High` (KEY PROVEN) only; never KEY EXPRESSION (`AIA-03e`, `AIA-03a/03a2/03b/03b2`) | 1. **Contain device** (network containment). 2. **Add comment**: "Auto-contained by AIA WF-CDE-H-C, rule {detection name}, class {group}, {timestamp}. Undo: Host management → Lift containment, or run on-demand workflow `AIA Release containment`." 3. Send email (subject `[AIA-High][CONTAINED] ...`). 4. Tag `AIA-Contained` | **Full only** |
| WF-HOST-H-N | `AIA Hosting C/D/E High: notify (Audit/Light), alert only` (review 10: the mirror of WF-CDE-H-N) | C, D, E **and** `AIA-Hosting` (WF-CDE-H-N's class cell, "not hosting" turned into "hosting") | ≥ High (the same detections as WF-CDE-H-N) | Send email to SOC (same recipients and subject as WF-CDE-H-N, plus `[Role hosting]`) + tag `AIA-High`, `AIA-Class{C|D|E}`, `AIA-Hosting` + comment "Role hosting: alert only - no automated action; a person decides". **Never contains** | Audit, Contain-light |
| WF-HOST-H-C | `AIA Hosting C/D/E High: notify (Full), alert only` (review 10: the mirror of WF-CDE-H-C's email) | **exactly one** of C, D, E; **not** A or B; **not** `AIA-NoAutoContain`; **not** `AIA-Class-Conflict`; **and** `AIA-Hosting` (review 20: WF-CDE-H-C's class cell with only "not hosting" turned into "hosting") | ≥ High **and EDR evidence**: exactly WF-CDE-H-C's trigger (`AIA-SEQ High`, `AIA-03 High` / `AIA-03r1/03r2 High`; never KEY EXPRESSION, never a web-only ID) | Send email to SOC (same recipients and subject as WF-CDE-H-C's email, `[AIA-High][Role hosting]` instead of `[CONTAINED]`) + tag `AIA-High`, `AIA-Hosting` + comment "Role hosting: alert only". **Never contains** | **Full only** |
| WF-CDE-H-O | `AIA C/D/E High (other): notify (Full)` (review 11: closes the Full-mode gap) | C, D, E; **not** `AIA-Hosting` (WF-HOST-H-O) | ≥ High **and not** WF-CDE-H-C's trigger (`AIA-SEQ High`, `AIA-03 High`, `AIA-03r1/03r2 High`) **and not** a web-only ID (WF-CDE-H-W) - e.g. KEY EXPRESSION `AIA-03e` / IOA `AIA-03a/03a2/03b/03b2 High` | Send email to SOC (subject `[AIA-High][Class {C|D|E}] ...`, same recipients as WF-CDE-H-N) + tag `AIA-High`, `AIA-Class{C|D|E}` + comment "High, no automatic containment for this detection: a person decides". **Never contains** | **Full only** |
| WF-HOST-H-O | `AIA Hosting C/D/E High (other): notify (Full), alert only` (review 11: the mirror of WF-CDE-H-O) | C, D, E **and** `AIA-Hosting` (WF-CDE-H-O's class cell, "not hosting" turned into "hosting") | the same detections as WF-CDE-H-O | Send email to SOC (same recipients and subject as WF-CDE-H-O, plus `[Role hosting]`) + tag `AIA-High`, `AIA-Hosting` + comment "Role hosting: alert only". **Never contains** | **Full only** |
| WF-CDE-H-W | `AIA C/D/E High web-only: notify` | C, D, E | ≥ High, web-only ID (AIA-03w / AIA-05 corroborated) | Send email (subject `[AIA-High][web][Class {C|D|E}] ...`, body: "web evidence only - block the source at the edge; contain from the console if EDR confirms") + tag. **Never contains** | all |
| WF-CONFLICT | `AIA class conflict: notify, never contain` | host in `AIA-Class-Conflict`, or in ≥ 2 `AIA-Class-*` groups (any pair) | any AIA | Send email to SOC **and** the paging address when any of the classes is A (subject `[AIA][CLASS CONFLICT] {hostname}`) + tag `AIA-ClassConflict` + comment "no automatic action while the class is ambiguous (prevention policy = Detect only)" | all |
| WF-CDE-M | `AIA C/D/E Medium: notify` | C, D, E | Medium | Send email + tag | all |
| WF-LOW | (none in Fusion) | all | Low | **Digest**: a daily LogScale scheduled search with an email action (`aia_logscale.md`, "Low digest"). Fusion sends nothing for Low | all |
| WF-R | `AIA Release containment` | — | — | **On-demand trigger** (input: device / host ID). Actions: **Lift containment** → **Add comment** "Released by {user}, reason {input}" → Send email | always enabled (manual) |

**LogScale-only IDs (revised in review 1).** The web-view behaviours reach Fusion only as NG-SIEM correlation
detections, and Fusion routes them by the severity set on the correlation rule. Set: **AIA-03w and AIA-05 = Medium for
one request, High when corroborated** (≥ 2 command/secret requests from the source in 30 min: the two saved copies in
`aia_logscale.md`), **AIA-07 / 07b = Medium**, **AIA-08w = Medium** (code-shaped request answered 200/500: also email
the host's patch owner from the WF-*-M workflow), **AIA-11o = Medium** (a positively classified server connects out to
a listed IP), **AIA-11 inbound / 11n = Low** (digest, no workflow). These are source-IP detections: the edge block is
FortiSIEM → FortiGate. **They never contain:** the "EDR evidence" condition excludes every web-only ID by name, so a
scanner whose exploit-shaped request gets a generic 200 or 500 cannot isolate a server (SPEC rule 4). High web-only
detections go to WF-CDE-H-W (notify, block at the edge). **[ASSUMPTION]** that a correlation-rule detection carries the
host (from `host.name`) so host-group conditions apply.

**C "collect investigation package":** Falcon has no single built-in "investigation package" action like Defender's.
The built-in options are an RTR **Get file** of the detection's file (if your Fusion tenant exposes RTR response
actions), or, with Falcon Forensics licensed, its collector. Both are **[ASSUMPTION]** about availability, and they
are listed in the optional extras below rather than in the default set.

**A/B "quarantine file":** custom IOA File Creation **Block** stops the write, so nothing lands to be quarantined. Files
written before the rule existed are flagged by NGAV/ML prevention (the "Quarantine on write" policy setting). There's
no separate Fusion quarantine step.

**B "recycle app pool":** not a built-in action. See the optional extras.

**2026-12-13 (host kill chain + NETRECON, SPEC "Host kill chain + per-host windows"):** `AIA-14 Medium` (the server
scanning / spraying: NETRECON step signal) is **notify only** - WF-CDE-H-N routing like the other Medium step signals,
never a WF-CDE-H-C trigger, never an IP block (the source is our own server). It raises a host to containment only as one
step of `AIA-SEQ High`. FINGERPRINT (probing of the host, any source) likewise acts only inside `AIA-SEQ`; the source-IP
alerts AIA-07 / 09 / 10 keep their Medium / Low handling. WF-CDE-H-C's condition: `AIA-SEQ High` or
the KEY PROVEN detections (`AIA-03 High`, `AIA-03r1/03r2 High`; review 11) only, EDR evidence required (a FINGERPRINT, a firewall or an auth-log NETRECON never satisfies it).

## Rollout: which workflows are ON

| Mode | Custom IOA group (see `falcon_custom_ioa.md`) | Fusion workflows enabled |
|---|---|---|
| Audit | `-Detect` everywhere (nothing killed, blocked or contained) | WF-A-H, WF-A-M, WF-B-H, WF-B-M, WF-CDE-H-N, WF-HOST-H-N, WF-CDE-H-W, WF-CDE-M, WF-CONFLICT, WF-R |
| Contain-light | `-Block` on servers, class A included (design decision: class A keeps the automatic process kill) | same as Audit. The process kill comes from the IOA, isolation stays human |
| Full | `-Block` (except `AIA-Class-Conflict` and `AIA-Hosting`: `-Detect` in every mode) | Audit set **minus WF-CDE-H-N and WF-HOST-H-N, plus WF-CDE-H-C, WF-HOST-H-C, WF-CDE-H-O and WF-HOST-H-O** (review 11: every C/D/E High still emails in Full - containment-trigger Highs through -H-C, every other EDR High through -H-O, web-only through WF-CDE-H-W; review 10: each hosting workflow mirrors its non-hosting twin, so a hosting host gets exactly the mails a non-hosting host gets - no gap, no duplicate). Class A and B are never auto-contained in any mode; class conflicts never get any automated action |

Switching modes means changing the workflow on/off toggles and the IOA group assignment. Nothing is edited inside a
workflow.

## Building one (console steps, WF-CDE-H-C as the example)

1. **Fusion SOAR → Workflows → Create workflow → From scratch**. **[ASSUMPTION]** about the menu path (older consoles:
   **Configuration → Workflows**).
2. Trigger: **Detection / New detection** (or **EPP Detection**).
3. Add condition: `Name` *starts with any of* `AIA-03r1 High`, `AIA-03r2 High` (review 11: KEY PROVEN only - never the KEY EXPRESSION rules `AIA-03a` / `AIA-03a2` / `AIA-03b` / `AIA-03b2` (High, Detect, page only); review 9: never `AIA-03j1` / `AIA-03j2`, the unverified-Java detect-only rules) AND `Tactic` *is* `Custom Intelligence` AND `Severity` *is greater than or
   equal to* `High` AND `Name` *does not contain any of* the web-only IDs (shared conditions) AND `Host groups` *does
   not include any of* `AIA-Class-A, AIA-Class-B, AIA-NoAutoContain, AIA-Hosting` AND one of three condition groups (OR):
   (`includes AIA-Class-C` and *does not include any of* `AIA-Class-D, AIA-Class-E`) /
   (`includes AIA-Class-D` and not C, E) / (`includes AIA-Class-E` and not C, D). If your console cannot nest OR
   groups, build three workflows (`WF-C-H-C`, `WF-D-H-C`, `WF-E-H-C`), each with its one-class condition. For the
   NG-SIEM trigger copy, replace the name / Tactic conditions with `Name` *starts with any of* `AIA-SEQ High`, `AIA-03 High` ("Sequence or key",
   2026-12-13; `AIA-03 High` = KEY PROVEN 03p - never the KEY EXPRESSION correlation `AIA-03e`, whose name does not start with `AIA-03 High`).
   **Test before enabling (review 11):** a KEY EXPRESSION test (`powershell -c "$s=[System.Web.Configuration.WebConfigurationManager]::GetSection('system.web/machineKey')"`
   under the lab worker) must page (High) and must **not** contain; `aspnet_regiis -pdf` under the lab worker (KEY PROVEN)
   must Kill (Contain-light / Full) and contain a class C lab host in Full. **Test before enabling (2026-12-13):** a single test marker / page-write detection (Medium) on a class C
   lab host must **not** contain it; three distinct test steps within 60 min (e.g. `whoami`, `ipconfig`, a page write
   under the lab worker) must raise `AIA-SEQ High` and contain it in Full.
   **Test before enabling (2026-12-13, Role hosting):** a lab host in `AIA-Class-C` **and** `AIA-Hosting` must page
   (High) on a KEY PROVEN test and on a three-step test sequence and must **not** be contained or have a process killed.
   **Test before enabling:** a lab host put in both `AIA-Class-A` and `AIA-Class-C`, and one put in both
   `AIA-Class-C` and `AIA-Class-D`, must **not** be contained (or have a process killed) by a test High detection
   (WF-CONFLICT emails instead). And a test **Medium** detection on a class-A lab host must reach the paging address.
4. Action: **Contain device**.
5. Action: **Add comment to detection** with the text above. Use the workflow's variable picker for detection name,
   host name and time.
6. Action: **Send email**. Recipients: the SOC distribution list. Use the built-in email action, **not** a webhook.
7. Save **disabled**. Enable it only when the district moves to Full.

## Undo (containment)

1. **Host management → Hosts →** select the host → **Lift containment**. Or run `AIA Release containment` (WF-R),
   which records who released it and why.
2. Check that the host checks back in and that services are reachable.
3. If the containment was a false positive, add an **exclude** to the custom IOA rule that fired, and document it in the
   district's deployment log.

Containment is reversible: the host keeps its connection to the Falcon cloud, and nothing on disk is changed.

## Optional extras (OFF by default; district opt-in; not "native-only")

Every extra below requires *Host groups does not include* `AIA-Class-Conflict` **and** `AIA-Hosting` (Role hosting =
alert only, 2026-12-13).

| Extra | How | Why it's optional |
|---|---|---|
| Recycle the app pool (class B High) | Fusion **Real Time Response → Run script** with a saved script `appcmd recycle apppool /apppool.name:<pool>` | It is a custom script, and the pool name has to be resolved per detection. **[ASSUMPTION]** that RTR actions are licensed in Fusion |
| Collect the dropped page (class C High) | Fusion RTR **Get file** on the detection's TargetFileName | Evidence for T3. It needs RTR |
| Kill the full process tree (class B) | Already covered by the IOA Kill Process on the child. A tree kill would have to kill w3wp, which takes the site down | **Not recommended.** Recycling the app pool is the safe equivalent |
