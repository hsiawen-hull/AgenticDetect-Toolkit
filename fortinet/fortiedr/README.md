# FortiEDR

**Description:** scheduled Threat Hunting queries for each kill-chain step and key extraction, and one Collector Group playbook per asset class. The host sequence itself runs in FortiSIEM.

**Prerequisites:** FortiEDR with the Threat Hunting add-on; a collection profile beyond the default on web servers; FortiSIEM for the sequence rule.

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. See **How to integrate**
> below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

> **Don't weaken existing protection.** In FortiEDR a Collector Group carries the collector's security policies,
> playbook and collection profile, so moving a production collector into a new class group (`AIA-…`) can change all of
> them. **Don't move production collectors during the pilot**: scope the AIA queries by device name, or run them as
> manual searches. Class groups for automated response come later, after DEPLOY's tests, and only with every policy,
> playbook and profile confirmed identical. Never put production collectors or their policies into Simulation. A Collector Group carries **one
> playbook**: never replace or edit a production group's playbook for this pack. In production, pilot the AIA queries
> with a classification that none of your existing playbooks acts on (check them first; for example, don't use
> Malicious if a playbook remediates Malicious), and take notifications from FortiSIEM. If you can't keep policies and
> playbooks unchanged, run the AIA queries as manual Threat Hunting searches only until you can. See
> [PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md).

> Integrate the rules first in a lab, a non-production environment, or a production pilot in Audit mode
> ([PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md)), with **every automated response action turned off**, and check field names and syntax marked `[ASSUMPTION]` in the
> rule files on your platform version. Production use, and turning on blocking, killing, quarantine or isolation,
> come only after testing shows the rules behave in your environment, following the rollout in `docs/DEPLOY.md`.
>
> **Before testing, check your existing automation.** Rules from this pack create alerts named `AIA-…`. Make sure no
> automation already in your environment will act on them: automated investigation and remediation, SOAR playbooks,
> automation rules, Fusion workflows, SIEM remediation policies, or EDR policy-driven mitigation. Keep the shipped
> rule names (the correlations depend on them). A production pilot is for a tenant where none of this pack's rules run
> yet; if some already run, change them through DEPLOY's process instead. Verify the `AIA-` exclusion matches no
> unrelated alert and apply it at alert or rule level, never to a whole incident; otherwise keep the rules as searches. If you can't confirm this, don't test there.

1. In **Threat Hunting**, paste each query.
2. Run it over a short recent window first (in production: within the capacity budget in PRODUCTION-PILOT.md
   step 2) and review the results.
3. Save it as a **scheduled query**. **In a lab or dedicated test collector group**, use the classification given in
   the rule file. **In a production pilot**, don't: use a classification you have verified none of your existing
   playbooks acts on, with no query-level actions, and take notifications from FortiSIEM. If you can't verify that,
   run the query manually as a Threat Hunting search instead of scheduling it.
4. **Don't tick "Community Query"**. It shares the query outside your organisation; check your product documentation
   for exactly who can see it and whether it can be withdrawn.
5. Use a **dedicated lab Collector Group, with lab collectors only**. Never move production collectors, and never
   change a production group's policies to Simulation: that weakens their existing protection. In the lab group, use a
   collection profile beyond the default so the query has data to match.
6. Give the test group's playbook **notification actions only**. **Never use "Delete file" or "Block address on
   firewall"**, and don't enable isolation or terminate during testing.
7. Send FortiEDR events to FortiSIEM if you want to test the host sequence, which runs there.

## Contents

This folder holds the FortiEDR part of the AI-agent intrusion detection and
response pack. The spec is `../../docs/SPEC.md`. Districts deploy it in their own FortiEDR console (organization). Nothing here
has been run against a console: run each query in Threat Hunting first. Authored 2026-12-13. Items marked
**[ASSUMPTION]** are unverified (list in § 10) and must be checked on your version.

| File | What it is |
|---|---|
| `aia_fortiedr_queries.md` | 10 scheduled Threat Hunting queries (Lucene): AIA-01, 02v/r/d/x/p/i, 03, 04a, 04b - one per step - with their schedule, classification and response settings; the AIA-SEQ section (the sequence runs in FortiSIEM) |
| `README.md` | This guide: prerequisites (collection profile), asset classes = Collector Groups, playbooks per class and mode, how an AIA-SEQ High reaches FortiEDR isolation, notifications, undo, what FortiEDR can't do natively, rollout, research basis |

FortiEDR sees endpoint activity only. The web-log behaviours (AIA-05, 07, 09, 10, the web views 03w / 08w, AIA-13 and
the tempo booster) and network rules (AIA-11 / 11o / 12) live on the web-log / SIEM platforms (`../fortisiem/` with the
FortiGate, `../../sigma/`, `../../analyzer/`). AIA-08 (reached the code / AV verdict) is FortiEDR's own Execution Prevention.

**High = sequence (design decision 2026-12-13, `../../docs/SPEC.md`).** FortiEDR's custom detections are **single-event** scheduled
queries: one query per step raises a security event; the sequence (≥ 3 distinct steps on one host in 60 min) is joined
**in FortiSIEM** (`../fortisiem/aia_rules_fortisiem.md`, AIA-SEQ, "FortiEDR step rules"). Only **AIA-03** (KEY) is
classified **Malicious** and therefore the only AIA query the class C / D / E Collector-Group playbooks isolate on.
**Review 10 (2026-12-13):** AIA-03 is now only the read a Lucene query can prove - `aspnet_regiis.exe` itself running
`-pd` / `-pdf` / `-px` under the worker; the other KEY forms (reflection call, `$var.ValidationKey`, `GetSection`, a
targeted `.config` search) need a regex to tell an executable read from an echoed literal or a file name
(`*.validationkey*` matched `report.validationkeymonitor`), so they are the wildcard approximation **`AIA-03s`**,
**Suspicious** (notify only, no Terminate), still the KEY step of the FortiSIEM AIA-SEQ. A reflection-only key read is
therefore Medium on FortiEDR alone; the FortiSIEM sequence or a person carries it to isolation.

## 1. Prerequisites

- Licence: **Protect and Response** or **Discover, Protect and Response**, with the **Threat Hunting add-on**
  (scheduled queries); Collectors 5.0 or later.
- **Collection profile beyond the default `Inventory`** on every web server's Collector Group (Standard, Comprehensive,
  or a clone): the queries need **Process Creation** and **File Create** activity events. Under `Inventory` the queries
  **silently miss** - "didn't fire" is not "didn't happen". A richer profile shortens the cyclic Threat Hunting
  retention (roughly halves per step: Administration → Licensing shows the estimate); the 15-min schedule needs only
  minutes of it. Check **Collection Exclusions** too: an exclusion on `w3wp.exe` or the web roots hides the attack.
- FortiSIEM (or the district SIEM) receiving FortiEDR **security events** over syslog (§ 6): AIA-SEQ needs it.
- Out-of-band access to every class C / D / E server before Full (isolation, § 4).

## 2. Asset classes A–E = Collector Groups

The SPEC classes are A (identity/core), B (critical single-instance), C (redundant or low-impact internet-facing), D
(internal non-critical server), E (endpoint). **Untagged = B.**

| Collector Group | Holds | Playbook (one per group, § 4) | Security policies |
|---|---|---|---|
| `AIA-Class-A` | class A servers | `AIA-PB-A` | the district's existing policies (unchanged) |
| `AIA-Class-B` | class B servers, and every untagged web server | `AIA-PB-B` | unchanged |
| `AIA-Class-C` / `-D` / `-E` | class C / D / E devices | `AIA-PB-C` / `-D` / `-E` | unchanged |
| `AIA-Conflict` | any device the CMDB lists in more than one class | `AIA-PB-Notify` | **Simulation** (so the optional AIA-03 Terminate never runs here) |
| Default group (yellow icon) | new Collectors | the district's default playbook | unchanged; treat as B: move web servers out of it |

- A Collector sits in **exactly one** Collector Group (Inventory → Move to Group moves it; install with `--group` /
  `DEFGROUP=`) - so FortiEDR never holds two classes for one device. A **class conflict** exists only between FortiEDR
  and the inventory / CMDB: **a device the CMDB lists in two classes goes into `AIA-Conflict`** (notify only) until its
  owner settles the class. FortiEDR cannot check the class at action time; keep the CMDB and the groups in step:
  FortiSIEM report "FortiEDR Device Name vs CMDB class" (map the Device Name to the CMDB device; FortiEDR's Collector
  Group is not a syslog field), weekly, must be empty before Full.
- Each group carries **one** playbook and one collection profile. Moving a device changes both (the "High Security"
  group pattern - not used by the pack).

## 3. Create the queries

`aia_fortiedr_queries.md` holds each query, its settings and its section notes. For each:
1. Threat Hunting → Category **All**, Device **All**, Time **Last 7 days**, paste the query in **Free-text Query**, run
   it, review the hits (and confirm every field name in the console's autocomplete - five are community-only,
   [ASSUMPTION] § 10).
2. **Save Query**: name as given (the `[step=...]` token is what FortiSIEM reads), **Scheduled Query** on, every **15
   minutes** (stagger the ten queries by a minute or two: Fortinet warns against concurrent scheduled queries),
   **Classification** as given (Suspicious; AIA-03 Malicious), **Trigger Playbook Actions** ticked, **Terminate Process**
   unticked (AIA-03: optional from Contain-light, Target Process only), **Delete File never**, **Community Query never**
   (it shares the query with every FortiEDR customer and cannot be recalled).
3. On save FortiEDR runs the query once; a "too many notifications" warning means tune it with `NOT` clauses (saved-query
   events have no Create Exception button).

## 4. Playbooks per Collector Group (response by rollout mode)

Playbooks trigger on the security event's **classification** (no severity, no per-query trigger). The AIA queries are
**Suspicious** (step signals) or **Malicious** (AIA-03 only). Clone the district's current playbook for each AIA group so
FortiEDR's own detections keep their existing handling, and set only the cells below.

| Playbook | Notifications (Suspicious + Malicious) | Isolate device with Collector (Malicious) | Terminate process (playbook) | Delete file | Block address on Firewall | Mode |
|---|---|---|---|---|---|---|
| `AIA-PB-A` | Email (on-call) + Send Syslog | never (a person isolates; target < 15 min) | never | never | never | Audit: Simulation; Contain-light / Full: Prevention |
| `AIA-PB-B` | Email (SOC) + Send Syslog | never (one-click isolation by the analyst) | never | never | never | same |
| `AIA-PB-C` | Email (SOC) + Send Syslog | **Full only** | never | never | never | same |
| `AIA-PB-D` | Email (SOC) + Send Syslog | **Full only** | never | never | never | same |
| `AIA-PB-E` | Email (SOC) + Send Syslog | **Full only** | never | never | never | same |
| `AIA-PB-Notify` | Email (on-call) + Send Syslog | never | never | never | never | Simulation always |

- **Notifications run in Simulation and Prevention** (FortiEDR docs). Investigation / Remediation actions are assumed to
  run only in Prevention **[ASSUMPTION: implied, not stated - test it in a lab group before relying on Simulation as
  Audit]**: the pack's Audit therefore also leaves every isolate / terminate cell **unticked**, not only in Simulation.
- **Isolation** = "Isolate device with Collector" (Investigation), on the **C, D and E** playbooks, **Full only**, on
  **Malicious** - which among the AIA queries is only AIA-03 (KEY). Undo exists (§ 8). Never "Isolate device with NAC"
  (invisible in FortiEDR, undo only on the NAC). **The Malicious column also fires on FortiEDR's own Malicious events**
  for those groups: that is the district's existing FortiEDR posture extended to isolation - review it before Full
  (FortiEDR has no per-rule playbook trigger).
- **AIA-03 Terminate Process** (on the query, not the playbook; optional; Contain-light and Full; unticked in Audit):
  object **Target Process** - the process that read the key, never the Source (the web worker). It runs only on
  Collectors in Prevention mode, so not in `AIA-Conflict` (Simulation). It is not class-scoped (a query option), and the
  reading process has usually exited 15 min later: low value, kept only because the matrix asks for a kill on A/B High.
  FortiEDR has no kill-tree (matrix B High).
- **Never**, on any group, in any mode: **Delete file** (permanent, no restore or quarantine documented), **Block address
  on Firewall** (adds an address object to a FortiGate group with no expiry and no unblock - IP blocking stays with the
  FortiGate IPS quarantine / FortiSIEM path of `../fortisiem/`, which has expiry, the class A hold and the release
  watermark), **Clean persistent data** (no undo), and Move to High Security group. (Test lab config invariant S12.)
- **File quarantine** (matrix A–D High): FortiEDR documents none (only Delete file): not available; a person handles
  the dropped page.
- Contain-light = the optional AIA-03 Terminate on; isolation is a person's decision. Full = + isolation on C/D/E.
- **Role hosting = alert only (design decision 2026-12-13; redesigned after review 8 - never weaken existing protection).**
  A shared / student web hosting server (users upload and run code; coursework calling `shell_exec` looks like a web shell)
  **stays in its own Collector Group with its own playbook and security policies**: the pack moves nothing, so FortiEDR's
  own detections and the district's playbook actions on that device are exactly as before. A separate hosting group with
  a notify-only playbook (the first design) would have switched off isolate / terminate for FortiEDR's OWN detections
  there - withdrawn.
  **Trade-off, stated plainly:** FortiEDR cannot cap the AIA actions for chosen devices without touching playbook
  behaviour - playbooks act on the event's classification per Collector Group (no per-rule or per-device trigger), and
  the AIA-03 Terminate is a query option that cannot be scoped. So the pack picks the option that never changes existing
  protection: **FortiEDR: keep AIA actions off district-wide while any hosting device exists.** Concretely, in a district
  with any Role `hosting` device: the `AIA-03` query is saved with Classification **Suspicious** (not Malicious) and its
  Terminate Process unticked, in every mode - so no AIA query can reach a playbook's Malicious (isolation) column and no
  AIA query terminates anything, on any device. Every AIA query still raises its event (severity / notifications
  unchanged). AIA containment on C/D/E then comes only from the optional FortiSIEM isolate remediation (§ 5), which is
  scoped per device and **never** runs for a host in CMDB `AIA-Hosting`. FortiEDR's own Malicious events and the
  district's playbook actions are untouched everywhere.
  **Trigger Playbook Actions OFF under the cap (review 16).** A district's own playbook may act on Suspicious too (its
  Suspicious column is the district's, not the pack's), and every AIA query is Suspicious or Malicious, so while any Role
  hosting device exists **every AIA scheduled query is saved with Trigger Playbook Actions unticked**, in every mode: an
  AIA event then reaches no playbook on any device (no isolate, terminate, block or any other playbook action), while the
  district's playbooks keep acting on FortiEDR's OWN detections exactly as before. **Notifications then come from
  FortiSIEM**, not from the playbook (the playbook's email and Send Syslog no longer run for AIA events): FortiSIEM
  collects the AIA query events through its FortiEDR integration and its class notification policies mail / page as for
  every other AIA incident **[ASSUMPTION: your FortiSIEM receives FortiEDR security events without a playbook syslog
  action - e.g. the FortiEDR API event collection. Test before relying on it: with the trigger unticked, run the AIA-01
  test command on a lab device and confirm the FortiSIEM incident and its mail. If it does not arrive, AIA FortiEDR events
  are visible only in the FortiEDR Event Viewer: do not enable the cap's trigger-off on that tenant until a notification
  path is in place - escalate]**.

## 5. AIA-SEQ High → FortiEDR isolation

The sequence incident is raised by **FortiSIEM** (`AIA-SEQ High: 3 distinct steps on one host in 60 min`, routed through
`AIA-High-Endpoint`). FortiEDR cannot be told by FortiSIEM to change an event's classification, so a sequence High does
**not** trigger the Malicious playbook. Two ways to isolate:

1. **Default: a person.** The FortiSIEM page carries the host; the analyst isolates it in FortiEDR (Inventory →
   Collectors → the device → Isolate, or from the Investigation View): one click, any class C / D / E in Full; class A /
   B by the matrix (A human-approved, B one click).
2. **Optional: FortiSIEM remediation via the FortiEDR API [ASSUMPTION: FortiSIEM ships a FortiEDR isolate remediation for
   your version, or the district adds one through its FortiEDR API integration - not verified; shipped disabled].** If
   enabled, it runs **only** from the `AIA-SEQ` incident, **only** in Full, **only** when the incident's host resolves to
   exactly one CMDB class among **C, D, E** (`<ONECLASS>`, `../fortisiem/aia_rules_fortisiem.md` Conventions; a
   conflicted, untagged or A/B host = notify only), **never** for a host in CMDB `AIA-Hosting` (Role hosting = alert only,
   2026-12-13), and it records the action in the incident (who, what, why, undo).
   Keep it off if the FortiEDR events reach FortiSIEM with the syslog arrival time instead of the activity time (the
   FortiSIEM rule's [ASSUMPTION]): a 15-min query schedule could then join steps more than 60 min apart.

## 6. Notifications (native only)

- **Playbook Notifications**: Emails (SMTP under Administration → Export Settings, recipients in Distribution lists)
  and **Send Syslog** on every AIA playbook, both modes. FortiEDR has no severity: route by Collector Group (playbook)
  and classification - class A playbook mails the on-call list (a class A Medium pages), the others the SOC mailbox.
- **Syslog** (Administration → Export Settings → Syslog): security events to FortiSIEM over TCP/TLS (FortiSIEM's
  FortiEDR integration, app name `enSilo`; 6514/TCP recommended). FortiEDR Cloud may send from any egress IP of its
  cluster: allow-list them. Syslog configured in both the Hoster view and the organization sends two copies.
- FortiSIEM's Notification Policies route the AIA-SEQ / AIA-03 incidents by CMDB class (`../fortisiem/README.md`).
- **Under the hosting cap (review 16): FortiSIEM is the notification path for every AIA FortiEDR event** - the AIA
  queries run with Trigger Playbook Actions unticked, so the playbook notifications above no longer run for them (§ 4).
- No webhooks, no custom connector scripts (SPEC: native notifications only).

## 7. What FortiEDR can't do natively (SPEC gaps)

| SPEC item | Status on FortiEDR |
|---|---|
| **Sequence** (≥ 3 distinct steps / 60 min) | No sequence, threshold, join or group-by in custom detections; eXtended Detection runs Fortinet's rules only. Joined in **FortiSIEM** over the step events (§ 5). Latency: one query period (15 min) + syslog |
| Regex step predicates | Lucene wildcards only: token boundaries are approximated; the AIA-01 **random-hex marker** is not expressible (VERIFY still comes from AIA-02v when the line runs whoami / hostname); the AIA-04b **quote-aware destination parser** is replaced by the page's File Create event (or certutil's command line ending in the page) |
| **AIA-06** (impairment after a step, 30-min anchor) | Not expressible (single-event queries). The lineage IMPAIR form is AIA-02i; host-scoped impairment (EDR killers, BYOVD drivers) is FortiEDR's own Execution Prevention / tamper protection (T0) |
| Grandparent of a file writer | Not available: a page written by a decoder two levels below the worker is DECODE through certutil's process event only |
| Class A / B automatic kill; kill tree (B) | Only the optional AIA-03 Terminate Process (Target Process; not class-scoped; process usually gone after 15 min). No kill tree |
| File quarantine (A–D High) | None documented (Delete file is permanent: never used) |
| Automated IP block | Playbook "Block address on Firewall" has no expiry / unblock: **never used**. IP blocks stay on the FortiGate IPS / FortiSIEM path |
| Class conflict verified at action time | Not possible: the Collector Group is the class (one per device); CMDB conflicts → `AIA-Conflict` group (notify only), weekly FortiSIEM comparison |
| Isolation completeness | Collector isolation blocks **new** sessions only: **established sessions survive**, **inbound RDP and ICMP are never blocked**. After isolating, kill the attacker's live sessions by hand (or recycle the app pool), and close RDP at the FortiGate |
| Audit = Simulation | Simulation is documented for notifications only; Investigation / Remediation in Simulation is unverified - Audit also leaves those cells unticked |
| Event time of a scheduled query | One security event per run listing devices; its time is the run. FortiSIEM uses one event per raw data item at that item's activity time (review 12; [ASSUMPTION] row 5) - with First Seen only, a step repeated inside one run counts at its oldest occurrence and a valid sliding chain can be missed (false negative only) |

## 8. Undo

| Action | Undo |
|---|---|
| Isolate device with Collector | Inventory → Collectors (or the Investigation View) → **Remove isolation** |
| AIA-03 Terminate Process | none needed (the process is gone; it can run again) |
| A query that misfires | Threat Hunting → saved queries → **Set State: disabled** (keep it; Delete removes it) |
| Mode back to Audit | untick Isolate on `AIA-PB-C/D/E`, untick Terminate on AIA-03, playbooks to Simulation |
| Optional FortiSIEM isolate remediation | turn the remediation off in the `AIA-SEQ` notification policy; remove isolation as above |

## 9. Rollout checklist

- **Audit** (about 2 weeks): collection profile checked on every web-server group (not `Inventory`); queries saved and
  scheduled, Suspicious / Malicious set, Terminate unticked; playbooks in Simulation with only Notifications ticked;
  FortiSIEM receives the events (`AIA-SEQ-e*` step rules fire on the lab test). Count security events per query weekly.
- **Contain-light**: optional AIA-03 Terminate Process (Target Process) on; playbooks to Prevention with Isolate still
  unticked; `AIA-Conflict` stays in Simulation.
- **Full**:
  - FP rate per High (AIA-03; FortiSIEM AIA-SEQ) acceptable (your call).
  - The FortiSIEM "FortiEDR Device Name vs CMDB class" report has been empty for 2 weeks; every CMDB conflict sits in
    `AIA-Conflict`.
  - Isolate / Remove isolation tested on one class C/D test server; out-of-band access documented; the analysts know
    isolation leaves established sessions and inbound RDP / ICMP open.
  - Then tick **Isolate device with Collector** (Malicious) on `AIA-PB-C`, `-D`, `-E` only. Never on A, B, Notify or the
    default group. Never Delete file, never Block address on Firewall.
  - Optional (§ 5): the FortiSIEM isolate remediation, only after its [ASSUMPTION] is verified.

## 10. Research basis and [ASSUMPTION] list

Desk research 2026-12-13, public sources only: FortiEDR/XDR 7.2.5 Administration Guide (and the 7.2.0 PDF), the
FortiEDR syslog message reference, the FortiEDR FortiGate integration guide, FortiSIEM's external-systems guide, and
Fortinet staff posts on community.fortinet.com (a Fortinet source, not product documentation: treated as unverified).

| # | [ASSUMPTION] | Where it matters | Check |
|---|---|---|---|
| 1 | Field names seen only in Fortinet staff examples: `Type`, `Target.Process.Name`, `Target.Process.CommandLine`, `Source.Process.Parent.Path`, `Target.File.Path` | every query | the console's field autocomplete |
| 2 | Matching is whole-value and case-insensitive (no analyser / case rule documented) | every query | run a query with an upper-case term against a known event |
| 3 | 15-minute schedule is available (Fortinet's examples; docs list weekly / monthly) | latency of every step and of AIA-SEQ | Save Query → Repeat options |
| 4 | Investigation / Remediation actions do not run in Simulation | Audit | lab group test |
| 5 | The FortiEDR parser exposes the saved-query name (`reason` / `fname`); review 12: the syslog export sends one message per **raw data item** (`Raw Data ID`) and the parser maps that item's activity time to the event time (not First Seen alone, not the arrival) | FortiSIEM AIA-SEQ | one scheduled-query event with two matching activities in FortiSIEM ANALYTICS = two events at the two activity times |
| 6 | A FortiSIEM remediation can isolate a FortiEDR Collector via the API | § 5 optional path | your FortiSIEM version's remediation list |
| 7 | A Collector is in exactly one group (implied by the docs, not stated as a rule) | § 2 | Inventory |
| 8 | No file restore exists for Delete file; no unblock / expiry for Block address on Firewall | why both are never used | none needed |

## Test lab

`../../testlab/emulations/fortiedr_*.py` evaluate the Lucene text of this folder (a small Lucene interpreter with the
conservative whole-value, case-insensitive reading, `../../testlab/emulations/_fortiedr.py`) over the lab's process / file
events mapped to FortiEDR fields, with the 15-min schedule simulated (one event per run and device, First Seen kept; review 12: the FortiSIEM sequence takes every matched activity of the run at its own time).
`fortiedr_AIA-SEQ.py` is the FortiSIEM sequence rule over those step events plus the FortiSIEM web steps. Action model:
`../../testlab/action_model/fortiedr.yaml` (isolation on C/D/E for AIA-03 Malicious and the optional FortiSIEM AIA-SEQ
remediation, Full; the optional AIA-03 Terminate in Contain-light / Full; conflicts = `AIA-Conflict`, notify only).
Config invariant S12 checks this folder: Delete File and Community Query never, Block address on Firewall never, isolate
only on the C / D / E playbooks in Full, Terminate only on AIA-03 (Target Process), every query passes the Lucene lint.

## Review 9 (2026-12-13)

- **Precedence on every query (one event = one step):** AIA-01 (marker) now carries `NOT` of every step query above
  VERIFY, including the certutil-decode process form (`cmd /c echo TEST-END & ipconfig` = AIA-02r only; test lab atk43).
  `sc create|config` is matched as two tokens with any spacing, so a child line `sc  config WinDefend ...` is PERSIST
  like its `cmd /c sc config ...` parent, never a second step (IMPAIR; atk44).
- **File events are classified by the WRITER** (`Source.CommandLine` / `Source.Process.Name`, the same step predicates):
  a page written by a process that is itself KEY / PRIVESC / PERSIST / IMPAIR / DOWNLOAD is that action, and AIA-04b's
  DECODE file branch is suppressed when the writer's command line also downloads (atk45: one PowerShell `DownloadFile` +
  `FromBase64String` = DOWNLOAD only). On a file event the `Target.Process.*` fields are absent, so the former `NOT`
  clauses never applied.
- **KEY (AIA-03, Malicious):** `*machinekeysection*` or the internal member names count only together with a reflection
  verb (`*getmethod*`, `*getfield*`, `*getproperty*`, `*getmember*`, `*invokemember*`, `*bindingflags*`) on the same
  command line; `MachineKeySectionMonitor.exe --health` is no longer Malicious (no isolation, no Terminate).
- **Sequence (FortiSIEM):** the FortiEDR step incidents also anchor FortiSIEM AIA-06 (host-scoped IMPAIR) at their First
  Seen time (atk49); the FortiSIEM host identity is the CMDB device's full name, an ambiguous short Device Name / IIS
  reporting device does not join (atk47); the 7200-s late-catch copy is withdrawn. Default response to the sequence is
  still the FortiSIEM alert + an analyst's isolation (DEPLOY Phase 3 table).


## Host kill chain + per-host windows (2026-12-13)

Design decisions A / B and the NETRECON addition (SPEC "Host kill chain + per-host windows (2026-12-13)").

- **Windows (A):** FortiEDR queries are single-event; the 15-min schedule only delivers each step event (each raw data
  item at its activity time - review 12; was First Seen) and is not a window. The sequence and every window run in FortiSIEM, per host (FortiEDR Device Name →
  CMDB device), sliding (`../fortisiem/aia_rules_fortisiem.md` ### AIA-SEQ; S13 entries `testlab/window_keys/fortiedr.py`).
- **FINGERPRINT (B): FortiEDR itself cannot see it** - it has no web log. In a FortiEDR + FortiSIEM deployment the FortiSIEM
  `AIA-Fingerprinted` watch list (24 h) and `AIA-SEQ-fp High` supply it - since 2026-12-13 **targeted probing only, form
  (a) exploit-shaped** (AIA-08w answered 500 and the feeder `AIA-SEQ-fx`; AIA-07 / 09 / 10 no longer feed it; the
  narrow-source form (b) and its tunable `FP_MAX_SERVERS` are not used, as in FortiSIEM: lab atk60 accepted Medium);
  without IIS logs in FortiSIEM, FortiEDR-only districts reach High only with three post-exploit steps (another reason to
  ingest IIS logs).
- **NETRECON:** new query **`AIA-02n Medium`** (command form under the worker: `net ... /domain`, `nltest`, `dsquery`,
  `Get-AD*`, PowerView, `nmap` / `adfind` / `portqry`, ping / Test-Connection loops, `_ldap._tcp`; Suspicious, notify),
  ranked between WRITE and RECON (`AIA-01`, `02v`, `02r` carry `NOT (NETRECON)`). **Not built natively:** the network-burst
  form (FortiEDR network-event field names are undocumented and a scheduled query cannot count distinct destinations) and
  the spray form. The FortiSIEM sequence over FortiEDR counts `AIA-14f` (FortiGate east-west scan from the server) and
  `AIA-14a` (4625 / 4771 spray from the server) as NETRECON steps - never the endpoint step - and the FortiEDR `02n` step as
  an endpoint step. Test lab: atk56 High at +139 s (FortiGate burst + FortiEDR VERIFY / RECON), atk57 High at +87 s (DC
  spray), atk53 High at the RECON step, atk01 at +900 s.
- **Named mutations:** `testlab/named_mutations/fortiedr.py` (watch-list 24 h, 14f / 14a never the endpoint step, 02n in
  the FortiSIEM feeder set, the `NOT (NETRECON)` precedence clause, the NETRECON predicate).

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". FortiEDR already had the structural split (review 10); it is now explicit:
- **`AIA-03` (Malicious) = KEY PROVEN:** only `Target.Process.Name:aspnet_regiis.exe` with a decrypt / export switch
  under the worker - the only AIA query that drives Collector isolation (C/D/E playbooks, Full) or the optional Terminate
  (Target Process).
- **`AIA-03s` (Suspicious) = the FortiEDR form of KEY EXPRESSION:** notify only, Terminate never, never Malicious (S12 /
  S14 in the test lab). It **continues to feed the FortiSIEM AIA-SEQ as the KEY step** (feeder `AIA-SEQ-eKEY`), consistent
  with every other platform's KEY EXPRESSION: the sequence still needs 3 distinct steps with at least one EDR step, and
  only then can it reach isolation (by a person, or the optional FortiSIEM remediation).
- Deviation: on the other platforms KEY EXPRESSION pages at High; FortiEDR's wildcard approximation stays Suspicious
  (Medium) because Lucene cannot even prove the PowerShell context precisely.

**Known limits (residual risk, documented):** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

## Review 12 (2026-12-13): repeated steps at each occurrence

`../../docs/SPEC.md` "Cross-platform rules". A scheduled query's security event aggregates every match of a device
in its 15-min look-back; when FortiSIEM timed the step at the event's **First Seen** only, a step repeated inside one run
counted at its oldest occurrence (VERIFY at min 0 and 12 = one step event at min 0), so the sliding FortiSIEM window
ending at a later step (min 65) lost a valid 53-min chain (12..65) - the same oldest-event flaw as the SentinelOne
scheduled rule. The FortiSIEM feed now takes one event per **raw data item** at its own activity time
(`../fortisiem/aia_rules_fortisiem.md` "FortiEDR step rules", [ASSUMPTION] § 10 row 5); with each occurrence present, the
FortiSIEM sliding window is exact. Test lab: atk63 / atk64 now reach `AIA-SEQ` at +3900 s on `emu:fortiedr` (both missed
before the fix), atk65 (only 3-step set spans 65 min) stays Medium. Incident guidance: AIA-03 (Malicious, KEY PROVEN) =
key compromise, rotate; AIA-03s (Suspicious, KEY EXPRESSION / SEARCH approximation) = verify, rotate when confirmed or
unresolved.

## Role hosting = alert only (design decision 2026-12-13)

Hosting devices stay in their own Collector Group and playbook (existing protection unchanged). FortiEDR cannot cap AIA
actions per device, so while any hosting device exists the AIA actions are off district-wide: `AIA-03` saved as
**Suspicious** with Terminate unticked (§4); AIA containment only through the FortiSIEM remediation, which excludes CMDB
`AIA-Hosting` (§5). Detections unchanged. Test lab S17 (district-wide cap).

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).
