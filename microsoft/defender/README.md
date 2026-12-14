# Microsoft Defender XDR

**Description:** custom detection rules for each kill-chain step, the host sequence rule and key extraction, with response actions scoped by device group (a strict default variant and an optional near-real-time variant).

**Prerequisites:** Defender for Endpoint on the web servers; device tags or groups for asset classes A–E.

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. See **How to integrate**
> below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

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

1. In the Microsoft Defender portal, open **Hunting → Advanced hunting** and paste one rule's query.
2. Run it over a short window first (in production: evaluate the last few hours with each rule's full lookback, keep
   every correlated input complete and narrow only the alert targets, within the capacity budget in
   PRODUCTION-PILOT.md step 2), widen towards 7–30 days only when that is safe, and review the results
   before saving anything.
3. Choose **Create detection rule**:
   - set the frequency given in the rule header;
   - map the entities listed there;
   - **select no response actions** (leave isolate, collect package and quarantine unticked).
4. **Restrict the query itself to test devices.** Add a filter on `DeviceName` (or a test device tag) to the query, so
   alerts come only from lab web servers. Device-group scope on the rule controls which devices response actions can
   affect, not which devices the query matches. Also scope the rule to the test device group.
5. Route alerts with **Settings → Microsoft Defender XDR → Email notifications** to a test mailbox.
6. Record each rule's alert count per week. That evidence is what a later promotion decision is based on.

## Contents

This folder holds the Defender XDR part of the AI-agent intrusion detection and
response pack. The spec is `../../docs/SPEC.md`. Districts deploy it in their own tenant. Nothing here has been run against a
tenant: run each query in Advanced hunting before you turn it into a rule. Authored 2026-12-12.

| File | What it is |
|---|---|
| `aia_custom_detections.kql` | 12 custom detection rules (AIA-01, 02, 03, 04a, 04b, 06, **AIA-SEQ** (2026-12-13), 08a, 08b, 11, 11o, 12), the AIA-CONF class-conflict check (review 2), the AIA-SCORE and AIA-03n hunting queries. Each rule has a header with its confidence, frequency, severity, MITRE technique, entities, response actions and device-group scope |
| `README.md` | This guide: asset classes, rule creation, the response variant choice (§3a: Strict default / Near-real-time), T0 prevention, notifications, and what Defender can't do natively |

Defender can't see web request logs. AIA-05 (web), 07, 09, 10, the web views AIA-03w / AIA-08w and the AIA-13 and tempo
boosters therefore live only on the web-log platforms (`../sentinel/` W3CIISLog, `../../crowdstrike/`, `../../fortinet/fortisiem/`,
`../../sigma/`, `../../analyzer/`), and so does the per-source-IP score. AIA-03 and AIA-08 here are the EDR views.

**High = sequence (design decision 2026-12-13, `../../docs/SPEC.md` "High = sequence"; details in §3b).** Only two Defender rules carry
device actions now: **AIA-SEQ** (≥ 3 distinct risky steps on one device inside a sliding 60 min) and **AIA-03** (KEY PROVEN since review 11:
the aspnet_regiis.exe image under the worker; the PowerShell key expression is AIA-03e, High page only). AIA-01, 02, 04a, 04b and 06 are Medium **step signals**: they page / notify and
feed AIA-SEQ, and never isolate or quarantine.

## 1. Prerequisites

- Defender for Endpoint Plan 2 (or Defender for Servers Plan 2) on the web servers. Device groups, custom-detection
  device actions and live response all need it.
- You need the Security Administrator role, or a unified RBAC role with "manage security settings", to create custom
  detections and indicators.
- On Windows Server, turn on network protection for IP indicators: `Set-MpPreference -EnableNetworkProtection Enabled`
  and `Set-MpPreference -AllowNetworkProtectionOnWinServer 1`.
- For AIA-11 through watchlists only: the Sentinel workspace must be onboarded to the unified Defender portal.

## 2. Asset classes A–E: device tags, device groups, criticality

The SPEC classes are A (identity/core), B (critical single-instance), C (redundant or low-impact internet-facing),
D (internal non-critical server) and E (endpoint). **Untagged devices are class B.**

**Step 1: tag devices.** Use exactly `AIA-Class-A` … `AIA-Class-E`. There are three ways:
- Device inventory: select the devices, then **Manage tags**. For bulk changes, use the same dialog's CSV option.
- Dynamic tagging: **Settings > Microsoft Defender XDR > Asset rule management > Create rule**. Set conditions on
  device name, domain or OS, with the action "add device tag `AIA-Class-X`". Use this to keep tags right as servers change.
- Registry tag on the device: `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\DeviceTagging`,
  value `Group` = `AIA-Class-A`. The sensor reports it on its next check-in.

**Step 2: create device groups.** Go to **Settings > Endpoints > Permissions > Device groups > Add device group**.

| Rank | Group | Membership rule | Automation level (AIR) |
|---|---|---|---|
| 1 | `AIA-Conflict` | Tag Equals `AIA-Conflict` | Semi – require approval for **any** remediation |
| 2 | `AIA-Class-A` | Tag Equals `AIA-Class-A` | Semi – require approval for **any** remediation |
| 2b | `AIA-Hosting-B` (2026-12-13; ranked immediately above `AIA-Class-B`) | Tag Equals `AIA-Hosting-B` | **the same AIR level as `AIA-Class-B`** (review 12: never a different one) |
| 3 | `AIA-Class-B` | Tag Equals `AIA-Class-B` | Semi – require approval for core folders (or stricter) |
| 3b | `AIA-Hosting-C` (immediately above `AIA-Class-C`) | Tag Equals `AIA-Hosting-C` | **the same AIR level as `AIA-Class-C`** (review 12: never a different one) |
| 4 | `AIA-Class-C` | Tag Equals `AIA-Class-C` | District choice |
| 4b | `AIA-Hosting-D` (immediately above `AIA-Class-D`) | Tag Equals `AIA-Hosting-D` | **the same AIR level as `AIA-Class-D`** (review 12: never a different one) |
| 5 | `AIA-Class-D` | Tag Equals `AIA-Class-D` | District choice |
| 5b | `AIA-Hosting-E` (immediately above `AIA-Class-E`) | Tag Equals `AIA-Hosting-E` | **the same AIR level as `AIA-Class-E`** (review 12: never a different one) |
| 6 | `AIA-Class-E` | Tag Equals `AIA-Class-E` | District choice |
| last | Ungrouped devices (default) | (built in) | Same as class B |

- **Warning:** if this tenant has no device groups yet, creating the first one switches Defender for Endpoint to role-based
  access. Users without a role then lose access. Assign roles first.
- **Class conflicts fail closed (review 2).** A device in more than one class, in ANY combination (A+C, C+D, D+E …),
  gets no automated action: notification only. `AIA-Conflict` is ranked first and no instance scoped to it has an action
  (§3: an alert-only "X" instance on every High rule; the A instance of the Medium/Low rules). The hourly **AIA-CONF**
  custom detection (`aia_custom_detections.kql`, alert only, sev High) finds devices with two class tags, or a tag that
  disagrees with their group; tag each one `AIA-Conflict` until its owner settles the class, then remove the wrong class
  tag and `AIA-Conflict`. Device-group rules can't express "two class tags" and the NRT rules can't join `DeviceInfo`, so
  between a mistaken second tag and the `AIA-Conflict` tag the device sits in its highest-ranked class group: that is
  why A/B stay ranked above C/D/E (below), why AIA-CONF pages, and why Full needs 7 days of AIA-CONF silence (§7).
- A device belongs to only one group: the highest-ranked one it matches. **Keep A and B ranked above C, D and E**
  (review 1): a device that carries a C/D/E tag by mistake as well as an A or B tag then lands in the A/B group, so a
  conflicting tag can never put an A/B server into an isolating instance (fail closed). Find conflicts weekly:
  `DeviceInfo | where Timestamp > ago(1d) | summarize arg_max(Timestamp, DeviceManualTags, MachineGroup) by DeviceId, DeviceName
  | extend Tags = extract_all(@"(AIA-Class-[A-E])", tostring(DeviceManualTags)) | where array_length(set_union(Tags, Tags)) > 1`.
- Untagged devices land in "Ungrouped devices (default)". Every rule's class-B instance includes that group, which is
  what makes untagged = B.
- **Role hosting = alert only (design decision 2026-12-13).** Shared / student web hosting servers (users legitimately
  upload and run code; coursework calling `shell_exec` looks exactly like a web shell; a compromised student account is a
  ready-made web shell) get **no device action of any kind**, in any mode or variant, whatever their class. Tag them
  `AIA-Hosting-<class>` **as well as** their class tag (`AIA-Hosting-C` + `AIA-Class-C`; the inventory `Role` column says
  `hosting`). Two independent locks: (1) the ACTION GATE returns `VerifiedClass` "H" for a device with an `AIA-Hosting*`
  tag or group, which no `-ACT-` instance carries (Strict and the gated AIA-SEQ / A-B copies of NRT); (2) the groups
  `AIA-Hosting-B` / `-C` / `-D` / `-E`, each ranked **immediately above its own class group** (review 9), take a hosting
  device out of its class group, so the NRT Continuous C/D/E instances of AIA-03 never see it. Tag `AIA-Hosting-<X>` for
  **every** class tag `X` the device carries: a device lands exactly where it would without hosting, one step up into that
  class's hosting twin (a B+C hosting device lands in `AIA-Hosting-B`, as a B+C device lands in B), so conflict routing,
  scope, severity and title are those of its non-hosting self; only actions are removed. **Detection stays class-specific (review
  2026-12-13):** `AIA-Hosting-X` goes into the scope of **exactly the instances that include `AIA-Class-X`**, so a hosting
  device raises exactly the alerts, severity and `[ClassX]` title its real class gets, never more (a hosting E device is
  never pulled into the server-only AIA-11o / AIA-12 instances; `AIA-Hosting-B` follows Ungrouped and `AIA-Class-B`).
  The one exception is an instance that can act: AIA-03's Continuous C / D / E instances (NRT variant) - give AIA-03 three
  alert-only twins `AIA-03-HC` / `-HD` / `-HE` (same query, frequency, severity and title as the C / D / E instance, no
  action) scoped to `AIA-Hosting-C` / `-D` / `-E`. Never add an `AIA-Hosting*` group to an `-ACT-` instance. A class A
  hosting device stays in `AIA-Class-A` (paging unchanged; its `-ACT-A` copy is stopped by the gate; tag it
  `AIA-Hosting-A` for the gate). **AIR (review 12): each hosting group copies the
  automation level of the group its devices come from** (`AIA-Hosting-B` = `AIA-Class-B` / Ungrouped's level, and so on), so
  Defender's own automated investigation and remediation on a hosting device is exactly what it was - the AIA cap comes only
  from the ACTION GATE ("H": never an `-ACT-` instance) and from creating no block indicators. If one class holds devices with
  different AIR levels (district groups of your own), make one hosting group per (class, AIR level), each a copy of that
  level, ranked immediately above the group it mirrors.
  **What Role hosting does not change:** Role hosting stops AIA's own automated actions. It does not change Defender's own automated investigation and remediation (AIR): if the device's group allows automatic remediation, AIR can still quarantine files on a hosting server, exactly as before. Districts that want no automatic remediation on student or shared servers decide that in their own AIR settings, as a separate change outside AIA. Prevention you
  already run (AV
  real-time, ASR, EDR block mode, indicators) is the district's own and is not changed by the pack.
- AIR remediation quarantines files on its own. The SPEC allows no automatic action on A beyond the matrix, hence the
  approval levels in the table.

**Step 3: set asset criticality.** Go to **Microsoft Security Exposure Management > Critical asset management**. Defender
already rates some devices "Very high" through predefined classifications (domain controller, AD CS, AD FS, Entra
Connect). Tag those devices `AIA-Class-A` too. Then add custom classifications:

| Classification rule | Criticality |
|---|---|
| Device tag equals `AIA-Class-A` | Very high |
| Device tag equals `AIA-Class-B` | High |
| Device tag equals `AIA-Class-C` | Medium |
| Device tag equals `AIA-Class-D` or `AIA-Class-E` | Low |

Criticality ranks incidents and attack paths in the portal. The rules don't read it: the class reaches each rule through
its **device-group scope**. A `DeviceInfo` tag join would work too, but it would stop the NRT rules from running
continuously.

## 3. Create the custom detection rules

Each AIA rule becomes several **instances**: copies of the same query, each scoped to one class's device groups, with that
class's severity and response actions. Response actions are fixed per rule, so this is how the class × confidence matrix is
expressed natively.

For each instance:
1. Open **Investigation & response > Hunting > Advanced hunting** and paste the query body: the lines after `// QUERY:` up
   to the next `// ---- RULE`. Run it over 30 days and review the hits.
2. Click **Create detection rule**.
3. **Details:**
   - Name: `AIA-01-B Marker-token command under a web worker`.
   - Frequency: from the header. Use **Continuous (NRT)** where the header says so, otherwise **Every 1 hour**.
   - Alert title: `AIA-01 [ClassB][High] … on {{DeviceName}}`. The title must start with `AIA-nn`, because AIA-06 and the
     score query match on that prefix.
   - Severity, category and MITRE technique: from the header.
   - Description and recommended actions: start the description with the line `AgenticDetect-Toolkit v0.1.2-test, rule
     AIA-xx. AIA = AI-agent attack: an intrusion run by an AI agent (an LLM-driven attack tool) rather than a person typing
     commands.` (readers don't know the acronym), then copy the header's Response and Tuning lines.
4. **Impacted entities:** Device = `DeviceId`. Also User = `AccountName` (process rules) or `InitiatingProcessAccountName`
   (file rules).
5. **Actions:** set them from the profile table below and the current rollout mode. **Never** tick disable user, force
   password reset, restrict app execution or anything that deletes.
6. **Scope:** **Specific device groups**, using the groups for that instance (header "Scope" line).
7. **Review > Submit.**

Instances per rule:

| Rule | Frequency | Confidence | Instances | Quarantine file allowed? |
|---|---|---|---|---|
| AIA-01 | Continuous | Medium (VERIFY step signal, 2026-12-13) | A + X (sev High), rest (sev Medium) | No (no device action) |
| AIA-02 | Continuous [ASSUMPTION: case() accepted in NRT; else 1 h] | Medium (step signal: VERIFY / RECON / DOWNLOAD / PRIVESC / PERSIST / IMPAIR) | A + X (sev High), rest (sev Medium) | No (no device action) |
| AIA-03 | Continuous | **High** (KEY PROVEN: the aspnet_regiis.exe image; review 11) | A, B + Ungrouped, C, D, E, X | No |
| AIA-03e | Continuous | **High** (KEY EXPRESSION, review 11): **page only** - no device action on any instance, no `-ACT-` copy | A, B + Ungrouped, C, D, E, X | No |
| AIA-04a | Continuous | Medium (WRITE step signal) | A + X (sev High), rest (sev Medium) | No (the page is quarantined through AIA-SEQ) |
| AIA-04b | Continuous | Medium (DECODE / WRITE step signal) | A + X (sev High), rest (sev Medium) | No |
| AIA-06 | 1 h | Medium (IMPAIR step signal) | A + X (sev High), rest (sev Medium) | No (no device action) |
| **AIA-SEQ** | 1 h | **High** (≥ 3 distinct steps / 60 min) | A, B + Ungrouped, C, D, E, X | **Yes, FILE-SAFE rows only**: `SHA1` = the page a WRITE / DECODE step of the sequence wrote; the quarantining `-ACT-` copies append `\| where isnotempty(SHA1)` (never on X) |
| AIA-08a | 1 h | Medium | A + X (sev High), rest (sev Medium) | No |
| AIA-08b | Continuous | Medium | A + X (sev High), rest (sev Medium) | No (AV already acted) |
| AIA-11 | 1 h | Low (inbound / other) | A + X (sev Medium), rest (sev Low) | No. Optional; Indicators come first |
| AIA-11o | 1 h | Medium (server-initiated outbound) | A + X (sev High), B, C, D (sev Medium); **not Ungrouped, not E** | No. Block only a validated candidate (§4) |
| AIA-12 | Continuous | Medium | A + X (sev High), server groups B–D (sev Medium); not E | No |
| AIA-14 (2026-12-13) | 1 h | Medium (NETRECON step signal: AD-enumeration command under the worker, internal scan / LDAP burst, auth spray) | A + X (sev High), rest (sev Medium) | No (no device action, never an IP block) |
| AIA-CONF | 1 h | (check) | one instance, all groups incl. Ungrouped (sev High) | No action |

X = the `AIA-Conflict` device group (review 2): an **alert-only** instance, severity High, title token `[ClassX]`.
That's about 51 rule instances. If that's too many you may merge **C and D** (only those two device groups, never
Ungrouped, never A or B) into one instance with the D actions plus Collect package. Keep **E** its own instance (E = isolate
only, no quarantine, SPEC matrix), and before you tick any action on a merged instance open its **Scope** and check that
the device-group list is exactly `AIA-Class-C`, `AIA-Class-D` (review 1: a merged scope that picked up Ungrouped
devices or an A/B group would auto-isolate a critical server).

**Response profiles** (High-confidence rules) by rollout mode:

Defender ships **two modes only: Audit and Full** (design decision, 2026-12-12). Contain-light isn't offered on Defender, because
response actions are fixed per rule instance and a third mode would add about 20 more instances.

| Instance | Audit | Full |
|---|---|---|
| A | none | quarantine file (FILE-SAFE rules). An analyst isolates from the device page (target < 15 min) |
| B + Ungrouped | none | quarantine file. Isolation is one click for the analyst |
| C | none | **isolate device** + collect investigation package + quarantine file (FILE-SAFE rules only) |
| D | none | **isolate device** + quarantine file (FILE-SAFE rules only) |
| E | none | **isolate device** (no quarantine) |
| X (`AIA-Conflict`) | none | **none** (class conflict: page only, an analyst decides) |

- **Isolation is ticked only on the C, D and E instances**, never on A or B (Ungrouped = B). Review 1.
- **Quarantine file is ticked only on the AIA-SEQ FILE-SAFE copies** (rows with a non-empty `SHA1` = the page the sequence
  wrote), and only on the A–D instances. Never on AIA-03 (the SHA1 is cmd/powershell/w3wp) and never on the step signals
  (2026-12-13: AIA-04a / AIA-06 quarantine moved to AIA-SEQ).
- **Device actions exist only on AIA-SEQ and AIA-03** (2026-12-13). The step signals AIA-01, 02, 04a, 04b and 06 are
  Medium: alert / page only, in every mode and variant.

Class A keeps automatic process kill where the platform has one (CrowdStrike custom IOA Block, design decision 2026-12-12).
Defender custom detections have no kill-process action, so on Defender class A gets file quarantine plus the analyst page.

**Class A automatic actions, stated precisely (approved SPEC matrix; review 4 re-review).** Class A High =
**automatic** kill process (where the platform has it) and **automatic file quarantine** of the dropped page, plus a
page. The class A **human-release** rule applies to **IP blocks** (a class A block never expires and only a person
releases it) and **isolation is human-only** on class A. File quarantine is not covered by the human-release rule: it
is reversible (Action center > Undo) and only ever touches the dropped file on FILE-SAFE rules. A review that reads
"human release" as covering quarantine is misreading the matrix; the AIA-04a-ACT-A quarantine stays.


- **Action gate (review 3; the Strict variant, default - §3a has the Near-real-time variant): classification
  verified at action time.** No per-class instance above carries its
  device action directly. Each action (quarantine, isolate, collect package) lives on an extra **`<rule>-ACT-<class>`**
  instance: the same query run **Every 1 hour** with the `ACTION GATE` block of `aia_custom_detections.kql` appended and
  `__AIA_INSTANCE_CLASS__` set to its class letter, scoped to that class's device group (B: plus Ungrouped). The gate
  joins `DeviceInfo` and returns the row only when the device carries exactly one `AIA-Class-*` tag (none = B), no
  `AIA-Conflict` tag, and its device group agrees. The NRT and hourly class instances in the table above become
  **alert only** (they keep the seconds-scale page). Why: device-group membership is exclusive but a mistaken second
  class tag (C+D, D+E …) left the device in its highest-ranked class group for up to an hour before AIA-CONF moved it,
  and an NRT instance could isolate it meanwhile. Trade-off: Defender device actions arrive within the hour; seconds-scale
  stops come from T0 prevention (§4) and, where deployed, Falcon IOA. ACT instances: AIA-SEQ A, B, C, D (quarantine,
  FILE-SAFE rows only) and C, D, E (isolate); AIA-03 C, D, E (isolate) - about 10 instances; merge C+D only as allowed above.
- Medium and Low rules carry **no device action in any mode**. They only notify.
- Undo isolation: device page > **Release from isolation**.
- Undo quarantine: **Action center > History**, select the action, **Undo** (restores the file).
- Every action is logged in the Action center with who, what and when.
- Collect investigation package only reads data.

## 3a. Choose your response variant (design decision 2026-12-12)

Defender ships **two response variants; the district chooses one. The default is Strict.** Detection, notification, T0
prevention (§4), the `AIA-Conflict` group and the AIA-CONF check are the same in both. Only the place where the device
actions (isolate, quarantine file, collect package) sit changes.

| | **Strict** (default) | **Near-real-time (ranked groups)** ("NRT") |
|---|---|---|
| Device actions sit on | the hourly `<rule>-ACT-<class>` instances with the ACTION GATE (§3): exactly one class tag, no `AIA-Conflict` tag, device group agrees | the **Continuous (NRT) class instances** of **AIA-03** (KEY) for classes **C, D and E** (2026-12-13: AIA-03 is the only Continuous rule with a device action). Every action of the hourly AIA-SEQ stays on gated `-ACT-` instances (an hourly rule gains no speed without the gate) |
| Containment time (isolate / quarantine) | up to about 1 h (next run of the ACT instance) | seconds to minutes (NRT) for an AIA-03 key read on C/D/E; AIA-SEQ (isolate, quarantine) still up to about 1 h |
| Prevention (AV, ASR, EDR block mode, indicators) | immediate | immediate (unchanged) |
| Class verified at action time | yes (ACTION GATE joins `DeviceInfo`) | no: the device-group **ranking** decides (NRT rules cannot join `DeviceInfo`) |
| Device with two class tags, before anyone tags it `AIA-Conflict` | notify only, any combination | lands in its **safest** class: groups are ranked `AIA-Conflict` > A > B > C > D > E, so a device in A or B plus anything lands in A/B: **no isolation** (A/B carry no NRT action). A C/D/E-only mix is **isolated** by AIA-03 like its top-ranked class: C+D or C+E → C (isolate + collect package), D+E → D (isolate). AIA-SEQ stays gated (notify only on a conflict). The variants differ only in that a C/D/E conflict with a key read is acted on, and the collect package follows the landing class |
| Device tagged `AIA-Conflict` | notify only (X instance) | notify only (X instance; the group is ranked first) |
| AIA-CONF (hourly) | alert only, page | alert only, page: a person fixes the tag |
| Extra action instances | about 10 `-ACT-` (AIA-SEQ A–D quarantine, C/D/E isolate; AIA-03 C/D/E isolate) | about 7 `-ACT-` (AIA-SEQ only) |

**Deviation (Defender only, NRT variant only).** The SPEC rule "any class conflict = notification only" (review 2
rule 4, round 3 rule 2) is **relaxed for conflicts made only of classes C, D and E**: such a device can be isolated by the
AIA-03 (KEY) instance of the class it lands in (2026-12-13: no NRT quarantine any more), from the mistaken second tag until it is tagged
`AIA-Conflict`. A conflict that involves A or B stays notification only (A/B are never isolated by a conflict). Strict,
and every other platform, keep "conflict = notify only". The test lab models this relaxation explicitly
(`../../testlab/action_model/defender.yaml`, `invariant_relaxations`) and tests both variants.

**Prerequisites to switch to NRT** (all of them; record who signed off and when):
1. The tags are verified: **no device with two class tags** in the AIA-CONF alerts / the §2 conflict query **for 2 weeks**
   (14 consecutive days), with Strict running.
2. The **C+D conflict test** (§7, `../../docs/DEPLOY.md` promotion checklist) passed under Strict.
3. Ranking checked (§2): `AIA-Conflict` 1, A 2, B 3, then C, D, E; every C/D/E instance's scope lists only its own class
   group (never Ungrouped, A or B).

**Switch Strict → NRT:**
1. On the Continuous instances `AIA-03-C`, `-D` and `-E`, tick the Full-mode actions from the §3 profile table
   (C: isolate + collect package; D, E: isolate).
2. Turn **off** (don't delete) `-ACT-C`, `-ACT-D` and `-ACT-E` of AIA-03. Keep every `-ACT-` instance of AIA-SEQ.
3. Test on lab devices: tag one `AIA-Class-C` + `AIA-Class-D` and run the AIA-03 test command (a lab worker child that
   reads `[System.Web.Configuration.MachineKeySection]`) under a lab worker: it pages and **is isolated** (expected in
   NRT); release it. Tag one `AIA-Class-B` + `AIA-Class-C`: it pages, **no isolation, no
   quarantine**. AIA-CONF lists both. Remove the extra tags.

**Undo NRT → Strict:** untick the device actions on the C/D/E NRT instances first (the conflict relaxation ends at once;
containment pauses until the next step), turn the `-ACT-C/-D/-E` instances back on, then re-run the C+D conflict test
(page, no action). No re-tagging is needed either way.

## 3b. High = sequence (design decision 2026-12-13)

`../../docs/SPEC.md` "High = sequence (2026-12-13)" is the definition; on Defender:

| Rule | Step(s) | Confidence | Device action |
|---|---|---|---|
| AIA-01 | VERIFY (marker / sentinel echo) | Medium | none (page on A / X) |
| AIA-02 | VERIFY (`whoami` / `hostname`), RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR - one step per event, column `Step` | Medium | none |
| AIA-03 | KEY PROVEN (the aspnet_regiis.exe image under the worker, `-pd/-pdf/-px`; review 11) | **High alone** | isolate C/D/E (+ collect package C), gated; NRT variant: Continuous C/D/E |
| AIA-03e | KEY EXPRESSION (a PowerShell key expression; review 11) | **High, page only** | none in any variant (a KEY step for AIA-SEQ) |
| AIA-04a | WRITE (page written into a web root) | Medium | none (ASR blocks it at T0 in Full) |
| AIA-04b | DECODE (decode into the parsed page destination) or WRITE (echo / Set-Content into it) | Medium | none |
| AIA-06 | IMPAIR (impairment within 30 min after any step signal of the device) | Medium | none (AV / tamper protection / ASR are the T0 stops) |
| AIA-14 | NETRECON (2026-12-13: command form under the worker, DeviceNetworkEvents burst, IdentityLogonEvents spray) | Medium | none |
| **AIA-SEQ** | ≥ 3 **distinct** steps on one device in a **sliding 60 min** (one step per event; a page written by a decoding / downloading process is that DECODE / DOWNLOAD step only; host-scoped impairment counts as IMPAIR only after another step of the device) | **High** | the matrix High cell through the ACTION GATE in **both** variants: isolate C/D/E (+ collect package C), quarantine the page (FILE-SAFE rows, A–D) |

- **What isolates now:** an AIA-SEQ alert (third distinct step, hourly) or an AIA-03 KEY PROVEN read (review 11; never AIA-03e), on a C/D/E device, in
  Full, verified by the gate (NRT variant: AIA-03 on its Continuous C/D/E instance). One or two risky actions never isolate.
- **Precedence** (one event = one step): KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY
  (2026-12-13; FINGERPRINT, the lowest step, does not exist on Defender - see below). The
  step regexes are identical in AIA-02 and AIA-SEQ and in the Sentinel copies (`../../testlab/emulations/_kql.py` STEP_*).
- **AIA-03 is tightened** (round-8 finding): bare key-name substrings (`MachineKeyMonitor.exe --health`) and whole-file
  `type web.config` reads no longer fire it; the first is in the AIA-03n hunting query, the second is a RECON step.
- **No web steps on Defender** (no request log): in-process (case-ordered) in-process chains need the Sentinel AIA-SEQ.
- Test lab: `defender_AIA-SEQ.py`; safety invariant S11 (a High device action needs AIA-SEQ with ≥ 3 distinct steps or
  AIA-03 KEY, checked against ground truth).

## 3c. Creating the detections without an import (v0.1.2-test)

**Defender XDR custom detection rules cannot be imported from a file** (no ARM template, no import button; the Sentinel
"Deploy to Azure" templates in `../sentinel/deploy/` do not cover Defender). Each instance is created by hand in
**Advanced hunting > Create detection rule** (§3), so a later pack version never overwrites your edits - and never
updates them either: re-apply changed query text yourself.

**Order** (each step only adds; Audit = no response action ticked anywhere):
1. Device tags and device groups first (§2): `AIA-Class-A` … `AIA-Class-E`, `AIA-Conflict`, and the role tags
   `AIA-Role-Scanner` / `AIA-Role-Management` / `AIA-Role-DC`. An instance can only be scoped to a group that exists.
2. `AIA-CONF` (the class-conflict check), so a double-tagged device is caught before anything else runs.
3. The step signals, alert only: `AIA-03` (KEY PROVEN), `AIA-03e`, `AIA-04a` first (the same starter idea as Sentinel
   stage 1), then `AIA-04b`, `AIA-01`, `AIA-02`.
4. `AIA-06` (it anchors on the step-signal alerts of step 3, so those must exist) and `AIA-14`.
5. `AIA-SEQ` (hourly), then the optional ones (`AIA-08a`, `AIA-08b`, `AIA-11`, `AIA-11o`, `AIA-12`).
6. Only at **Full**, and only after the rollout checklist (§7): the `<rule>-ACT-<class>` instances with the ACTION GATE.

**Placeholders to fill before you save.** Defender cannot read the Sentinel watchlists: use the same values you put in
`AIA_Config` / `AIA_Allowlist`, one placeholder per value, and keep the two in step by hand.

| Placeholder | In | Value |
|---|---|---|
| `__AIA_WEBROOT_n__` | AIA-04a, AIA-04b, AIA-SEQ | extra site roots (`AIA_Config` `WebRoot`; `../sentinel/preflight/aia_find_webroots_defender.kql` suggests them from Defender data) |
| `__AIA_EXCLUDE_CMS_FOLDER_n__` | AIA-04a, AIA-SEQ | CMS upload / page folders, full path (`CmsExclude`) |
| `__AIA_DEPLOY_TOOL_n__` + `__AIA_EXCLUDE_DEPLOY_FOLDER_n__` | AIA-04b, AIA-SEQ | approved deployment program + its staging folder (`DeployTool` + `DeployFolder`) |
| `__AIA_INTERNAL_NET_n__` | AIA-14, AIA-SEQ | extra internal ranges (`InternalNet`) |
| `__aia_allow_host_n__` | AIA-01, AIA-02, AIA-04a, AIA-04b, AIA-14, AIA-SEQ | the `AIA_Allowlist` Host entries (lower-case short names) |
| `__AIA_INSTANCE_CLASS__` | the ACTION GATE of each `-ACT-<class>` instance | that instance's class letter |

A placeholder you do not need can stay as it is (the literal `__..__` text matches nothing). **Never replace one with an
empty value**: an empty entry would widen a web root or an exclusion to everything. Use the same validation as the
Sentinel side (pre-flight 2, `../sentinel/preflight/`): a real folder below a drive or share, no wildcards, no `..`.

**Scope = device groups, not a pilot column.** The Sentinel `Pilot` column has no effect here: scope each instance to
its class's device groups (§3, "Scope"); for a pilot, a pilot-only device group or a final `| where DeviceName in~ (...)`
line on a pilot copy.

## 4. T0: prevention (before any rule fires)

**The pack's Audit mode blocks nothing** (review 1). The AIA-specific controls below are set to their audit/warn form
while the district is in Audit and switched to Block when it moves to Full. Controls the district already runs (AV, EDR in
block mode, tamper protection) are baseline hygiene and are not changed by the AIA rollout.

| Control | Where | Pack Audit mode | Pack Full mode | AIA |
|---|---|---|---|---|
| EDR in block mode | Settings > Endpoints > Advanced features | baseline (unchanged) | baseline (unchanged) | all |
| Cloud-delivered protection, Block at First Sight | Defender AV policy (Intune / GPO / Security settings management) | baseline (unchanged) | High or High+ | 04, 06 |
| Tamper protection | Settings > Endpoints > Advanced features | baseline (unchanged) | On | 06 |
| ASR: **Block Webshell creation for Servers** | ASR policy, GUID `a8f5898e-1dc8-49a9-9878-85004b8a61e6` | **Audit** | Block | 04 |
| ASR: Block abuse of exploited vulnerable signed drivers | GUID `56a863a9-875e-4185-98a7-b882c64b5ce5` | **Audit** (or Warn) | Block | 06 |
| ASR: Block credential stealing from LSASS | GUID `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` | **Audit** (or Warn) | Block | 02 |
| Network protection (servers included) | AV policy, see §1 | **Audit** | Block | 11, 12 |
| Indicators: IPs / URLs from the AIA lists (whole feeds) | Settings > Endpoints > Indicators | Action **Audit** (alert only, "Generate alert" on) | **Audit** (alert only): feeds are never blocked wholesale (review 2) | 11, 12 |
| Indicators: one validated attacker IP from one alert | same | none | Block, 7-day expiry (class A target: none), only after the checks under "Matrix block IP" | 11o, all A–D High/Medium |

If an ASR rule or indicator is already in Block for other reasons, leave it: the rule here is that the AIA rollout does not
*add* blocking before Full.

**Role hosting (`AIA-Hosting*` devices, design decision 2026-12-13): the pack adds no blocking there in any mode.** Scope the
pack's Full-mode Block settings above (the AIA rows that change from Audit to Block / High: Block at First Sight level, the
three ASR rules, network protection) to **exclude** the `AIA-Hosting*` devices: they stay at the pack's Audit form. Whatever
was already in Block on those devices before the pack stays as it was (the pack never weakens existing protection). No
"one validated attacker IP" block indicator is created from an alert on an `AIA-Hosting*` device - inbound or outbound (an
AIA-11o connection **from** a hosting server: blocking the listed remote would cut that server's own traffic).

The webshell ASR rule: Microsoft documents it for servers running the Exchange role. Whether it covers a plain IIS or
PHP server is **unverified**, so test it in audit mode on one web server and check the ASR report before you depend on it.
AIA-04a covers the gap either way.

**Indicators for AIA-11: whole feeds stay Audit in every mode (review 2).** Load the published lists as IP
indicators with Action **Audit** and "Generate alert" on, in Audit **and** in Full. A feed is a list of other people's
observations: blocking all of it would skip the single-attacker-IP check, the allowlist and the 7-day expiry the SPEC
requires (Low inbound hits and unclassified rows included). The lists are referenced here, not copied:
- NemesIIS list: the NemesIIS project's `iocs/blocklist_ip.txt` and `monitor_ip.txt`, both **Audit** (alert only).
  Categories and attribution are in `nemesiis_related_ip_iocs.csv` and that folder's `README.md`.
- ARTEX feed: `current/artex_blocklist_fortinet.txt` from the ARTEX block-list feed page (bare IPs after five `#`
  header lines), **Audit** (alert only). Per-IP context is in `artex_blocklist.csv`.
- Import: **Indicators > IP addresses and URLs/Domains > Import**, a CSV with columns `IndicatorType, IndicatorValue,
  ExpirationTime, Action, Severity, Title, Description, RecommendedActions, RbacGroups, Category, MitreTechniques,
  GenerateAlert`. Set `Action` to `Audit`, `Title` to `AIA-11 <list name>` so the alerts carry the AIA prefix, and
  `ExpirationTime` to the list's review date; re-import when the feed changes. The tenant limit is 15,000 indicators.
- **Block indicators are per candidate, never per feed** (Full only): one IP, from one alert, after the checks below,
  Action **Block**, `ExpirationTime` = now + 7 days (class A target: no expiry, released by a person).
- **Limitation:** network protection blocks **outbound** connections from the device (C2, payload download). It doesn't
  block inbound exploit requests. Inbound blocking belongs on the edge firewall (FortiGate/PAN EDL from the same files).

**Matrix "block IP" in Defender** (A–D on High/Medium) is manual from the alert, Full mode only. Block an IP only when
**all** of these hold (review 2, SPEC rule 2): the alert names exactly one attacker address in its role (the remote
client of a web/edge request, or the listed remote host of AIA-11o); it is a valid public unicast address (not RFC 1918, CGNAT,
loopback, link-local, multicast, reserved, documentation 192.0.2/24 / 198.51.100/24 / 203.0.113/24, benchmarking
198.18/15 or IETF 192.0.0/24; review 3); the evidence is less than 7 days old (expiry = the newest supporting
event + 7 days, never "now + 7 days"); the alert is not inbound AIA-11 (Low: never blocked); it is not one of your servers, load balancers, reverse proxies or NAT egress addresses; it is not
on the allowlist; and the target is not a class-conflict (`AIA-Conflict`) device. Then open the IP entity, choose
**Add indicator > Block**, and set the expiry to 7 days after the newest supporting event (class A target: no expiry,
human release). Release it later by hand. **Review 5 (lifecycle, also for these manual blocks):** tag every AIA
block indicator `AIA-Block` and put the target device / IP and the newest supporting event in its description; after
every change to the class tags (and on entering Audit, when every `AIA-Block` indicator is removed or set to Audit) list
the `AIA-Block` indicators and remove any whose target is now conflicted, class E only, or (for an expiring one) class A.
A released indicator is never re-created from evidence at or before its release: re-block only on a newer supporting
event. Custom detections
can't create IP indicators as a response action. For an automated block, use the optional Sentinel playbook
(`../sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json`).

## 5. Notifications (native only)

Go to **Settings > Microsoft Defender XDR > Email notifications > Incidents > Add incident notification rule**.

| Rule | Severity | Device groups | Sources | Recipients |
|---|---|---|---|---|
| AIA page | **High** | All (including Ungrouped) | Defender for Endpoint (detection source: Custom detection) + Microsoft Sentinel | On-call distribution list / SMS gateway |
| AIA notify | **Medium** | All | same | SOC mailbox |
| Low | no rule | | | Digest: review daily with the incident queue filter Tags `AIA-Digest` / severity Low |

- Turn on "Notify only on the first occurrence of the severity in an incident" to avoid repeat mail.
- **Role hosting (review 6):** keep the device-group filter at **All**. If you narrow a rule to class groups, add the
  `AIA-Hosting-<class>` group next to every `AIA-Class-<class>` it names, or a hosting device's alerts reach nobody.
- Notification rules filter by **severity, device group and service/detection source**, not by tag or title (as far as we
  know; check your portal). So the rules put class × confidence into **severity**:
  - High confidence → High on every class.
  - Medium → High on A, Medium elsewhere.
  - Low → Medium on A, Low elsewhere.
- Alert-level rules also exist, under **Settings > Endpoints > Email notifications > Alerts**, with the same severity and
  device-group filters. Use one model, not both.

## 6. What Defender can't do natively (SPEC gaps)

| SPEC item | Status in Defender |
|---|---|
| Auto **block IP** from a detection (A–D, High/Medium) | No such custom-detection action. Manual indicator (§4), the optional Sentinel playbook, or the firewall |
| **Kill process / kill process tree** (A, B High) | No kill-process action in custom detections. "Quarantine file" stops processes of *that file* only, which is unsafe on cmd/powershell/w3wp. Use isolation (C–E) or live response (`processes`, `remediate`) by an analyst |
| **Recycle app pool** (B High) | Not native. Live response with an approved script (`appcmd recycle apppool /apppool.name:<pool>`), run by an analyst. Uploading the script to the live response library is a district decision |
| One **rollout-mode switch** | There's no shared parameter. The mode is which actions are ticked on each instance (§3 profile table). Use the checklist below when you change it |
| Isolation "human-approved within 15 min" (A) | Native isolation is either automatic (rule action) or manual. "Approval" here means the page plus an analyst clicking Isolate |
| Email **digest** for Low | Notification rules don't batch. Use a daily queue review (tag `AIA-Digest`) |
| Notification filter **by tag/title** | Not in the notification rules. Severity encodes it instead (§5) |
| AIA-05, 07, 09, 10, AIA-13 booster, per-IP score | No web request logs in Defender. Sentinel only |
| **Web steps in AIA-SEQ** (2026-12-13) | No web log: Defender's AIA-SEQ counts EDR steps only. An in-process chain (NemesIIS inline code: marker and MapPath run inside w3wp, no process) reaches High here only with three EDR steps; the Sentinel AIA-SEQ adds web steps logged by the same server (§3b) |
| One AIA-SEQ alert per sequence in NRT | AIA-SEQ needs a union and a self-join over 60 min (4h lookback covers the window), so it is hourly in both variants: containment from a sequence arrives within about 1 h; T0 prevention (§4) stays immediate |
| Tempo booster in the score | Same. The Defender score query is per host, from alerts only |

## 7. Rollout checklist

- **Audit** (about 2 weeks):
  - All instances are created with no actions; notifications are on.
  - Each week, count alerts per rule and class (`AlertInfo | where Title startswith "AIA-" | summarize count() by Title`).
  - Fix exclusions: CMS folders for AIA-04a (the FULL folder path: bounded prefix since 2026-12-13, never a term), VB Web Forms compilers for AIA-08a, approved LLM integrations for AIA-12.
  - Copy the `AIA_Allowlist` **Host** entries into the `__aia_allow_host_n__` lists of AIA-01, AIA-04a and AIA-04b, and
    your site roots outside inetpub/wwwroot into `__AIA_WEBROOT_n__` (AIA-04a, AIA-04b). Approved deployment tools
    (`__AIA_DEPLOY_TOOL_n__`, e.g. `msdeploy.exe`) and release staging folders (`__AIA_EXCLUDE_DEPLOY_FOLDER_n__`) go in
    AIA-04b.
  - Create the `AIA-Conflict` group (rank 1) and the AIA-CONF rule; tag every device it lists `AIA-Conflict`.
  - The §4 AIA controls stay in Audit (ASR Audit, indicators Audit/alert only, network protection Audit).
- **Full** (straight from Audit on Defender):
  - FP rate per High rule (AIA-SEQ, AIA-03) is acceptable: your call, e.g. fewer than one FP per rule per week.
    Review the Medium step signals too: two benign steps on one device (a health check running `whoami` and `ipconfig`)
    stay Medium; a third distinct step in 60 min makes AIA-SEQ High.
  - The asset-class tags are complete. Check that Ungrouped holds only devices you accept as B.
  - Quarantine and undo have been tested on a test page (an EICAR `.aspx` in a lab web root).
  - Isolate and release have been tested on one class C/D test server, and the console or out-of-band access path for an
    isolated server is documented.
  - The on-call rota acknowledges the High page.
  - AIA-CONF has returned nothing for 7 days, and every `AIA-Conflict` device has an alert-only X instance on each High
    rule (review 2: a class conflict of any combination fails closed).
  - Then, per class (review 1: never "every instance"):
    - **Quarantine file** only on the AIA-SEQ FILE-SAFE rows (non-empty `SHA1` = the page the sequence wrote) on the **A, B, C and D** `-ACT-` instances
      only - not on E (E = isolate only), never on AIA-03 and never on the step signals.
    - **Isolate device** (and Collect package for C) on the **C, D and E** instances only. Never on A or B (Ungrouped = B).
    - Re-open each instance's **Scope** and confirm its device groups match the header; a C/D/E instance must not list
      Ungrouped, AIA-Class-A or AIA-Class-B.
    - Actions only on the **`-ACT-<class>` instances with the ACTION GATE** (review 3); the per-class instances stay
      alert only. **Conflict test before Full:** tag a lab device `AIA-Class-C` **and** `AIA-Class-D`, run the AIA-01 test
      command under a lab worker, and confirm the alert pages but no ACT instance fires (no isolation, no quarantine) and
      AIA-CONF lists the device. Remove the extra tag.
  - Switch the §4 AIA controls from Audit to Block (ASR rules, network protection). AIA **feed** indicators stay Audit;
    only individually validated candidates are blocked (§4).
  - **Response variant: Strict** (default). Near-real-time only after its §3a prerequisites (2 weeks without a
    two-class-tag device, C+D conflict test passed); switch and undo steps are in §3a.

## Provenance

| AIA rule | Derives from |
|---|---|
| AIA-01 | NemesIIS Defender hunt 9 + marker clause of hunt 10; ARTEX H4 worker list |
| AIA-02 | ARTEX H4; NemesIIS Defender hunts 1, 2, 10 (process lists), windowed per SPEC |
| AIA-03 | NemesIIS Defender hunt 10 |
| AIA-04a / 04b | NemesIIS Defender hunts 4 and 13; ARTEX H4 (certutil) |
| AIA-06 | New (public EDR-killer / ProgramData RAT reporting), anchored on High endpoint AIA-01..04 alerts |
| AIA-08a / 08b | NemesIIS Defender hunts 11 and 8 (compiler exclusions); hunt 6 (alerts on IIS hosts) |
| AIA-11 / 11o | ARTEX H6 and the ARTEX_AI watchlist hunts; NemesIIS `iocs/`; direction split from tuning |
| AIA-12 | ARTEX H5 and H7 |

## AIA-01 test notes

Run in Advanced hunting against a lab host (never production) before enabling the rule:

- **Must fire:** `cmd.exe /c echo 5f1c9a2e & whoami & echo 5f1c9a2e` and `cmd.exe /c whoami & echo NEMESIIS-END` started
  by `w3wp.exe` (a lab test page, or `cmd /c echo AIA-TEST-START & hostname & echo AIA-TEST-END`).
- **Must NOT fire:** `cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe" in.docx out.pdf & echo Done`
  (benign batch wrapper an app pool runs), and similar `echo Starting … echo OK` wrappers.
- Full attack/benign vectors, checked against every platform's copy of the regex: `../../testlab/aia01_marker_check.py`.

## Changes 2026-12-12 (integration pass)

| Change | Why |
|---|---|
| **AIA-01 marker regex replaced.** Only sentinel-like tokens count, each after `echo` / `Write-Output` / `Write-Host` and next to a delimiter: UPPER/digit/underscore tokens of 4+ chars ending `-END`, `_END`, `:OK`, `:FAIL`; `…END-<hex>`; `ENDNMSS`; `NEMESIIS…`; `__X_DONE__`-style; mixed hex tokens of 4+ chars (digit and letter); plus `whoami & echo X & set /a`. The generic `echo X & cmd & echo Y` clause is gone | The generic clause fired on a benign app-pool batch wrapper (`echo Converting & conv.exe … & echo Done`, testlab bn11). All sample attack lines still match |
| **AIA-11 split by direction.** AIA-11 (inbound / other) stays Low; new **AIA-11o** (a server-group device connects OUT to a listed IP) is Medium, sev High on class A, not scoped to class E | Tuning: a server opening a connection to listed infrastructure (download cradle / callback) was only a "digest" under Low |
| **AIA-SCORE:** `AIA-11o` weighted 20 (Medium), `AIA-11` 5; either counts as High (40) when the device also has a High AIA alert | Same recommendation; SPEC "High if paired with 01-06" |
| Tempo booster (min 5 events, not added when AIA-07 is the only core behaviour), AIA-07 at 5 shaped requests / 3 builds, AIA-05 web tokens, AIA-09 root-page rule, AIA-03w / AIA-08w | Tuning. **Not expressible in Defender** (no web request table); implemented in the Sentinel W3CIISLog rules, LogScale, FortiSIEM, Sigma and the analyzer |

## Changes 2026-12-12 (review 1)

Findings of an offline review and how they were applied:

| Change | Why |
|---|---|
| **§3 instances:** isolation only on C/D/E, never A/B/Ungrouped; quarantine only on FILE-SAFE rules and A–D (not E); the C+D+E merge replaced by an optional C+D merge with a scope check; rollout checklist now per class | The old text merged C, D and E with the C actions and said "Quarantine file on the FILE-SAFE rules for every instance" (incl. E, contrary to its profile); a merged scope that picked up Ungrouped would isolate class B |
| **§2 class exclusivity:** A and B ranked above C/D/E so a conflicting tag lands in A/B (fail closed); weekly conflict query | SPEC "Cross-platform rules" |
| **§4 Audit blocks nothing:** AIA ASR rules, network protection and AIA indicators in Audit (alert only) during the pack's Audit mode, Block from Full | The prevention section enabled blocking controls and Block indicators regardless of mode |
| **AIA-06** joins every anchor to every impairment event within 30 min | It compared impairment only with the device's earliest anchor in the 4 h lookback: an anchor at 10:00 hid impairment at 12:05 after a second exploitation at 12:00 |
| **AIA-11o** keeps devices with a positive A–D group/tag only (DeviceInfo join) and is not scoped to Ungrouped | An untagged workstation (untagged = B for response) became "server outbound" (test lab atk13) |
| **AIA-04a** web roots only (`__AIA_WEBROOT_n__` for other site roots) and the host allowlist `__aia_allow_host_n__` (also AIA-01) | Production/test-lab parity: the emulation always suppressed allowlisted hosts and the rule did not; a worker writing a script page outside any site root is not this behaviour |
| **AIA-01** verbs matched in any case (`WRITE-OUTPUT`, `ECHO`, `SET /A`); token constraint unchanged | `WRITE-OUTPUT NEMESIIS-END` evaded the partly case-sensitive verb pattern |
| **AIA-SCORE hunting query:** weight capped by the title's confidence token | Sentinel AIA-05 / AIA-03w are now Medium for a single request and High only when corroborated |

What Defender still can't express natively: web-request behaviours (above), per-source-IP scoring and tempo, an automatic IP
block as a custom-detection action (manual Indicator or the optional Sentinel playbook), process kill (no native action),
and "within N minutes of another alert" except through `AlertEvidence` joins on hourly rules (AIA-06).

## Changes 2026-12-12 (review 2)

Findings of an offline review and how they were applied:

| Change | Why |
|---|---|
| **AIA-04b** needs web-worker lineage on every branch (the worker or its child ran the decoder), a web-root destination on the command line, and excludes approved deployment tools / staging folders (`__AIA_DEPLOY_TOOL_n__`, `__AIA_EXCLUDE_DEPLOY_FOLDER_n__`) and allowlisted hosts. **AIA-04a**'s downloader/decoder branch (certutil, bitsadmin, curl … writing the page) needs the worker as that tool's parent | Finding S1: an administrator's `certutil -decode input.txt page.aspx` matched regardless of ancestry and, in Full, isolated a C–E server (test lab bn14) |
| **AIA-03**: every branch needs web-worker lineage (the reflection names used to match any process) | Cross-cutting rule 1: an admin key-hygiene script reading `MachineKeySection` was High (bn14) |
| **AIA-06**: anchors are High **endpoint** alerts only (AIA-01..04 `[High]`, Defender for Endpoint web-shell alerts); the ProgramData service branch needs unsigned evidence (`DeviceFileCertificateInfo` IsSigned false) | Cross-cutting rule 1 / finding S3 (same defect as Sentinel): a Medium web anchor plus a signed service install isolated a server |
| **Class conflicts fail closed (any combination):** top-ranked `AIA-Conflict` group, an alert-only X instance on every High rule (A instance of the Medium/Low rules), hourly **AIA-CONF** check, Full gated on 7 days of AIA-CONF silence | Finding S2: ranking A/B first protected A/B only; a C+D device landed in C and could be auto-isolated |
| **Indicators:** whole feeds (NemesIIS, ARTEX) stay **Audit** in every mode; Block only for one validated attacker IP from one alert (exactly one public remote attacker, not a server/LB/proxy/NAT, not allowlisted, not a conflict device), 7-day expiry (class A: human release) | Finding S6: Full blocked entire feeds, Low inbound and unclassified rows included, with the feed review date as expiry |

Still not expressible natively: the conflict check cannot run inside the NRT rules (no `DeviceInfo` join), so a device
with a mistaken second class tag sits in its highest-ranked class group until AIA-CONF (hourly) flags it and it is tagged
`AIA-Conflict`; A/B ranked first keeps A/B safe meanwhile. Unverified: whether a device-group rule can require two tags
at once (if your tenant can, add a "two class tags" condition to `AIA-Conflict`).

## Changes 2026-12-12 (review 3)

Findings of an offline review and how they were applied:

| Change | Why |
|---|---|
| **AIA-02:** three distinct stages in a **sliding** 120 s window ending at each stage event (self-join of the stage events, first window per device and 30 min), not `row_window_session` | Finding S4: sessions anchored on their first event split stages at 0 / 60 / 130 / 170 s into {discovery} and {credential, download} although [50 s, 170 s] holds three (test lab atk24). The review's own example (0 / 119 / 121 s) spans 121 s, so no 120 s window holds all three: it correctly does not fire (atk25) |
| **Action gate:** every device action moves to an hourly `-ACT-<class>` instance whose query ends with the `ACTION GATE` (`DeviceInfo`: exactly one class tag, no `AIA-Conflict` tag, device group agrees); the per-class instances are alert only | Cross-cutting rule 2: any automated action needs a conflict-free, exclusive classification verified at action time. Round 2 left an hour in which a mistakenly double-tagged device could be isolated by an NRT instance |
| **§4 manual block:** public unicast incl. documentation / benchmarking / IETF / multicast / reserved rejection, evidence < 7 days, expiry from the newest supporting event, inbound AIA-11 never | Cross-cutting rules 3 and 5 (Defender has no automated IP block; the manual one follows the same rules) |
| No change: AIA-01/03/04a/04b lineage (process ancestry, never an account or app-pool identity), AIA-06 anchors (actual High endpoint AIA-01..04 alerts whose predicates carry their exclusions, or MDE's own web-shell alert) | Checked against cross-cutting rule 1 (test lab bn17, bn18) |

Actual configured actions (test lab action model, `../../testlab/action_model/defender.yaml`): Full only (Defender has no
Contain-light); quarantine on AIA-04a and the AIA-06 FILE-SAFE rows for classes A–D, isolation on the High endpoint rules
for classes C–E; every one behind the action gate (class X = none); no automated IP block, no kill.

## Changes 2026-12-12 (response variants, design decision)

| Change | Why |
|---|---|
| **§3a: two response variants, Strict (default) and Near-real-time (ranked groups).** Strict = the review-3 design (device actions only on hourly gated `-ACT-` instances). NRT = actions on the Continuous C/D/E instances of AIA-01/03/04a/04b; A/B quarantine and AIA-02/06 stay gated; a multi-tag device lands in its safest class through the group ranking | Design decision 2026-12-12: districts choose between verified-at-action-time containment within the hour and seconds-scale containment that relies on the ranking. Default stays Strict |
| NRT relaxes "conflict = notify only" for **C/D/E-only** conflicts on Defender only, documented as a deviation with switch prerequisites (2 weeks without a two-class-tag device, C+D test passed) and switch / undo steps | The relaxation is the cost of NRT actions (NRT can't join `DeviceInfo`); A/B-involving conflicts stay notify only |
| Test lab: `../../testlab/action_model/defender.yaml` models both variants; `run_tests.py --defender-variant strict\|nrt\|both` (default both: `emu:defender` = Strict, `emu:def-nrt` = NRT); the relaxation is an explicit `invariant_relaxations` entry; new scenarios atk27 (B+C → NRT lands in B, no isolation) and atk28 (C+D → NRT isolates, Strict does not) | The lab must test both variants and keep the safety invariants (A/B never isolated, Audit acts on nothing, web-only never isolates) |

## Changes 2026-12-12 (review 4)

**Design decisions (2026-12-12) - decided, not open for review:**
- **Quarantine file on class C/D High** (FILE-SAFE rules: AIA-04a, the AIA-06 driver / unsigned-service / EDR-killer
  split) stays, alongside isolation.
- **Near-real-time variant:** A/B quarantine stays on the hourly gated `AIA-04a-ACT-A` / `-ACT-B` instances; only the
  C/D/E Continuous instances act ungated.
- **Class A quarantine stays** (approved matrix: class A High = kill the process, quarantine the file, page; the
  human-release rule covers IP blocks, isolation is human-only). See §3, "Class A automatic actions, stated precisely".

| # | Finding | Disposition |
|---|---|---|
| S1 | "Class A file quarantine is enabled, contrary to the class A human-release rule" | **REJECTED** (design decision): the SPEC matrix lists "kill the process, quarantine the file" for class A High; human release applies to IP blocks, isolation is human-only. Wording made precise here (§3), in SPEC (matrix notes) and DEPLOY §4 |
| class | Process joins need lifetime-unique IDs | Checked: Defender rules use MDE's own ancestry fields (`InitiatingProcess*`, `InitiatingProcessParent*`), no PID self-joins. No change |
| class | Worker identity verified | Checked: `java` / `javaw` count only with an app-server command line (`catalina`, `tomcat`, `jboss`, `wildfly`, `weblogic`, `websphere`). Test lab atk31 (Tomcat JVM shell, fires) / bn22 (Maven build, silent) |
| class | DEPLOY conflict guarantee | DEPLOY §3 / §4 / Phase 2 / Phase 3 now state the NRT C/D/E exception, test notify-only under Strict, and give the NRT C+D (isolated) and B+C (no action) expectations |

## Review 5 (2026-12-12)

| # | Finding | Disposition |
|---|---|---|
| class | Block lifecycle / release watermark | Defender creates no automated IP block (custom detections cannot add indicators; §4 blocks are manual). The manual `AIA-Block` indicators now carry their target and evidence time, are re-checked after every class-tag change, removed on entering Audit, and never re-created from evidence at or before a release (§4). Automated blocks for Defender tenants come from the optional Sentinel playbook (`../sentinel/README.md` §6) |
| class | Alias resolution | Defender device actions act on the alerting device itself (one `DeviceId`, its own tags), so there is no target-IP alias to resolve; unchanged |

## Review 6 (2026-12-12)

| # | Finding | Disposition |
|---|---|---|
| S1 | AIA-04b checked the write verb, a script-page extension and a web root independently: a worker running `cmd /c echo C:\inetpub\wwwroot\status.aspx` was a High page write and could isolate the device | **FIXED**: the page must be the **parsed output destination** - certutil `-decode`'s output argument, a `>` / `>>` target, `Set-Content` / `Out-File` / `Add-Content -Path` (or first positional), `File.WriteAllBytes` / `WriteAllText` / `AppendAllText`'s first argument - and a script page in a web root. A write the parser cannot see still fires AIA-04a from its file event (the corroborating file-create path). Test lab bn26 (pre-fix emulation fired 3 alerts), atk34 positive control |
| S2 | AIA-06 accepted any MDE alert titled "web shell", whatever its severity or confidence, as a High anchor | **FIXED**: the native anchor joins `AlertInfo` and needs `Severity` High, `Category` Execution / Persistence, and a title that is not `Possible ...` / `Potential ...` **[ASSUMPTION: MDE's web-shell alert categories]**; anchor confidence and provenance are carried (`AnchorConfidence`, `AnchorProvenance` = `aia-endpoint \| title` or `mde-native \| severity \| category \| AlertId \| title`). Test lab bn28 |
| class | Anchors = the full production predicate | AIA-06 anchors on the AIA-01..04 **alerts** themselves, so every exclusion applies; AIA-04a now also excludes Tomcat's `work\Catalina` compile output (LogScale / Falcon / Sigma already did) |
| class | Raw-event matching | Every Defender rule matches parsed columns (`ProcessCommandLine`, `FolderPath`, `FileName`); no whole-row match. No change |

## Review 7 (2026-12-12)

| # | Finding | Disposition |
|---|---|---|
| S1 | AIA-04b's round-6 destination parser read a `>` inside quotes as a redirection: `cmd /c echo ">C:\inetpub\wwwroot\status.aspx"` (prints text, writes nothing) was a High page write and could isolate a C-E device | **FIXED**: the destination regex is **quote-aware** - anchored at the start, the verb / redirection must be outside quotes (the prefix has balanced `"..."` / `'...'` strings, `^`-escapes skipped; a `powershell -c` / `-Command "..."` or `cmd /c "..."` wrapper is stripped and the script's `'...'` strings are skipped). Unresolvable quoting = no 04b High; the written page still fires AIA-04a from its file event. Test lab bn29 (pre-fix emulation fired, strict and NRT), atk34 positive control still High |

## Changes 2026-12-13 (High = sequence, design decision)

| Rule / file | Change |
|---|---|
| AIA-01, 04a, 04b | High → **Medium step signals** (VERIFY, WRITE, DECODE / WRITE); every device action removed (isolate, FILE-SAFE quarantine); 2 instances (A + X sev High, rest Medium) |
| AIA-02 | The 3-stages-in-120 s High is superseded by AIA-SEQ; the rule is now the step-signal rule "Risky step under a web worker" (one row per step event, `Step` column, SPEC precedence) |
| AIA-03 | KEY: only an actual key / config-secret read (`STEP_KEY`); bare key names → AIA-03n hunting, whole-file web.config reads → RECON; response note adds rotating connection strings |
| AIA-06 | Medium IMPAIR step signal; anchor = any AIA step-signal alert (Medium or High) or the MDE native High anchor; no device action |
| **AIA-SEQ** (new) | hourly union of process / page-write / anchored-impairment steps, sliding 60-min self-join (design decision 2026-12-13, was 30 min; the IMPAIR anchor stays AIA-06's 30 min; the 4h lookback holds the full window), `dcount(Step) >= 3`; gated device actions in both variants; FILE-SAFE quarantine of the page the sequence wrote |
| NRT variant | only AIA-03 acts on Continuous C/D/E instances (relaxation scope: isolate only) |
| Score | AIA-SEQ 40, AIA-03 40, step signals 20 |
| Test lab | `defender_AIA-SEQ.py` (new), 01/02/03/04/04b/06/SCORE updated, `action_model/defender.yaml` (actions only on AIA-SEQ / AIA-03; step signals notify_only) |


## Host kill chain + per-host windows (2026-12-13)

Design decisions 2026-12-13 (SPEC "Host kill chain + per-host windows"): A = every window per host on its own sliding
timeline, B = the host kill chain incl. a FINGERPRINT step, plus the NETRECON step.

| Item | Defender XDR |
|---|---|
| Per-host sliding windows (A) | Already per `DeviceId` with self-joins: AIA-SEQ 60 min (and the rolling 60-min de-dup), the AIA-06 / IMPAIR 30-min anchor, the new NETRECON bursts (5 / 10 min). **No fixed time bucket** remains in any rule (`bin()` was removed from AIA-SEQ in review 9; none elsewhere). Defender has no source-keyed web windows. Test lab S13: `../../testlab/window_keys/defender.py`. |
| FINGERPRINT (B) | **Not visible on Defender**: there is no web request log, and an hourly custom detection looks back only 4 h, so the 24-h FINGERPRINT lookback cannot be expressed. Defender's AIA-SEQ counts the post-exploit steps it sees; a chain such as "probes 18 h earlier + VERIFY + RECON" is Medium here and High on the Sentinel AIA-SEQ (which joins IIS logs). Another reason to ingest IIS logs into Sentinel. |
| NETRECON (new step) | (a) command form under the worker lineage (`net ... /domain`, `nltest`, `dsquery`, `Get-AD*`, PowerView, `nmap` / `adfind` / `sharphound`, ping / `Test-NetConnection` loops, `_ldap._tcp`) - a new `case()` line between WRITE and RECON in AIA-02 (which no longer reports it as RECON) and AIA-SEQ; (b) **DeviceNetworkEvents** burst from the device (EDR step): ≥ 20 distinct internal IPs or ≥ 15 ports on one internal IP in a sliding 5 min, or ≥ 30 LDAP connections from a **child** of the worker (the worker's own LDAP binds are excluded); (c) **IdentityLogonEvents** (Defender for Identity) spray: ≥ 10 distinct accounts failing in a sliding 10 min with the device as the source (`DeviceName`) - an **auth-log** step, never EDR evidence (AIA-SEQ now also requires `EdrSteps >= 1`). Internal = `RemoteIPType == "Private"` or `__AIA_INTERNAL_NET_n__`. Excluded: `__aia_allow_host_n__` and the device tags `AIA-Role-Scanner` / `AIA-Role-Management` / `AIA-Role-DC` (tag backup / monitoring / SCCM / scanner servers and DCs before Full). |
| AIA-14 (new rule) | `// ---- RULE AIA-14`: the NETRECON step signal (Medium, hourly, notify / page only, no device action, never an IP block: the source is our own server). Instances like AIA-01. |
| Promotion test | DEPLOY Phase 2: an internal scan from a test C server after `whoami` + `ipconfig` under the worker = AIA-SEQ High at the 20th distinct address (lab atk56); a spray from the server (lab atk57) = High through IdentityLogonEvents if Defender for Identity is deployed. FINGERPRINT promotion tests apply to Sentinel only. |
| [ASSUMPTION] | `IdentityLogonEvents.DeviceName` = the source device of a failed logon (MDI); `ConnectionAttempt` / `ConnectionRequest` action types exist for blocked / unanswered attempts in your MDE version. |

Test lab: `defender_AIA-14.py`, `defender_AIA-SEQ.py` (NETRECON steps; scenarios atk50 straddling an hour boundary, atk52 two
hosts never combine, atk56 port sweep, atk57 spray, bn33 / bn34 no step); named mutations in
`../../testlab/named_mutations/defender.py` (thresholds, auth never EDR, per-device join, NETRECON precedence).

## Review 9 (2026-12-13)

- **One event = one step across branches (AIA-SEQ):** the host-scoped IMPAIR branch drops process events ProcSteps already
  classified (`join kind=leftanti (ProcSteps | project DeviceId, ReportId)`): `sc config WinDefend` under the worker is
  PERSIST only, never PERSIST + IMPAIR (test lab atk44). A page written by a process whose own command line is a higher
  step (KEY / PRIVESC / PERSIST / IMPAIR, besides DECODE / DOWNLOAD) is that action, never also WRITE (`_kql.WRITER_ABOVE`).
- **AIA-01 precedence:** the marker rule carries `ABOVE_VERIFY` - a marker on a line that is also RECON / DOWNLOAD / ... is
  that step's AIA-02 signal only (atk43).
- **KEY:** a bare `MachineKeySection` name is no longer KEY: a reflection verb (GetMethod / GetField / GetProperty /
  GetMember / InvokeMember / BindingFlags) must accompany the class / member names (AIA-02, AIA-03, AIA-SEQ, AIA-03n).
- **Alert de-dup:** AIA-SEQ reports only newly eligible window ends (`WindowIngested > ago(1h)`, `ingestion_time()`),
  the first per device, and none until 60 min after the device's last AIA-SEQ alert (AlertInfo / AlertEvidence) - once
  per device per **rolling** 60 min; the fixed `bin(Timestamp, 60m)` bucket is gone. **[ASSUMPTION]** a custom
  detection's alert Timestamp is the result row's Timestamp; `ingestion_time()` in advanced hunting.

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". A command-line regex cannot separate executed code from a quoted string:
`w3wp -> powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"` reads nothing, yet it was AIA-03 High
and Full could isolate C-E. Now:
- **AIA-03 = KEY PROVEN:** `FileName =~ "aspnet_regiis.exe"` (the process image, never a command-line string) with
  web-worker lineage (initiating process or its parent) and `-pd` / `-pdf` / `-px` on its own command line. Same instances
  and actions as before (Strict: `-ACT-C/D/E` isolation behind the gate; NRT: Continuous C/D/E).
- **AIA-03e = KEY EXPRESSION (new rule, 6 Continuous instances, sev High, page):** the PowerShell key expression, not an
  output-only literal. **No device action on any instance in either variant, and no `-ACT-` copy.** It is a KEY step for
  AIA-SEQ (the sequence query is unchanged) and scores 40 in the hunting score (title prefix `AIA-03e` -> `AIA-03`).
- Create the AIA-03e instances like AIA-03's, alert only; in the NRT variant tick actions on `AIA-03-C/-D/-E` only.
- Promotion test (`../../docs/DEPLOY.md` Phase 3 "Key tier test"): KEY EXPRESSION alone = High page, nothing isolated;
  `aspnet_regiis -pdf` under the lab worker = AIA-03 High + isolation in Full on C-E.

**Known limits (residual risk, documented):** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

## Changes 2026-12-13 (v0.1.2-test "easy import", part A: Microsoft) - Defender unchanged, by design

The Sentinel rules now take their pilot scope (`AIA_AssetClass` column `Pilot`) and their site values (`AIA_Config` keys
`WebRoot`, `CmsExclude`, `DeployTool`, `DeployFolder`, `InternalNet`) from watchlists at query time, so a district imports
the Sentinel files unedited (`../sentinel/README.md` §11). **Defender XDR custom detections cannot read Sentinel
watchlists**, so nothing here changes:
- **Pilot scope stays the device scope of each rule instance**: the device group the instance is scoped to (or a
  `| where DeviceName in~ (...)` line on a pilot copy). The `Pilot` column has no effect on Defender; keep the two lists
  in step by hand when you pilot both platforms.
- **Site values stay placeholders in the query**: `__AIA_WEBROOT_n__` (AIA-04a, AIA-04b), `__AIA_EXCLUDE_CMS_FOLDER_n__`
  (AIA-04a, AIA-SEQ), `__AIA_DEPLOY_TOOL_n__` / `__AIA_EXCLUDE_DEPLOY_FOLDER_n__` (AIA-04b, AIA-SEQ),
  `__AIA_INTERNAL_NET_n__` (AIA-14, AIA-SEQ), `__aia_allow_host_n__`, as described in §7. Fill them with the same values
  you put in `AIA_Config` / `AIA_Allowlist`. A Defender rule is created in the portal (no fixed-ID import), so the
  edits are not wiped by a Sentinel re-import.
- **Titles** already carry the exact rule (`AIA-03` = KEY PROVEN, `AIA-03e`, `AIA-04a`, `AIA-04b`, `AIA-08a`, `AIA-08b`,
  `AIA-11o`); Sentinel now matches them except that its KEY PROVEN rule is titled `AIA-03a`. The `startswith "AIA-"`
  counts and the hunting score's `^(AIA-\d\d|AIA-SEQ)` parse are unchanged.


## Role hosting = alert only (design decision 2026-12-13)

Tag `AIA-Hosting-<class>` + device groups `AIA-Hosting-B` / `-C` / `-D` / `-E` (§2): the ACTION GATE returns "H" (no `-ACT-`
instance acts), each group sits only in the alert-only scopes its real class has (AIA-03 C/D/E: alert-only twins), and the pack's Full-mode Block settings exclude it (§4). Detections unchanged. Test lab S17.

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).

Review 12: each `AIA-Hosting-<class>` group has the same AIR automation level as the group its devices
come from - Defender's own automation on a hosting device never changes (§2).
