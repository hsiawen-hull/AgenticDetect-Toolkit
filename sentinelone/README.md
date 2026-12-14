# SentinelOne

> **New here? Start with [QUICKSTART.md](QUICKSTART.md)**: a plain, step-by-step walkthrough that is safe to follow in production.

## The effective workflow

**SentinelOne sees the server; your SIEM is the focal point for the full kill chain.** SentinelOne records what
happens on the web server and can contain it, but it has no web-request log. Targeted probing of the host, and requests
that may have reached code inside the web server process without starting a new one, are only visible in IIS logs
(as request evidence, not proof of execution). Completing the
host kill chain therefore needs a SIEM that holds SentinelOne alerts and IIS logs together. **This release does not
yet ship that SIEM-side correlation for SentinelOne alerts** (the Sentinel, LogScale and FortiSIEM sequences read their
own vendor's endpoint events); it is planned. Until then, run the web rules (for example the [Sigma](../sigma/) rules)
in your SIEM alongside the SentinelOne alerts, and correlate per host by hand.

1. **Onboard the telemetry.**
   - Install the SentinelOne agent (Singularity Complete, for STAR rules) on every web server.
   - Enable Data Lake access for the scheduled detection.
   - Set up **syslog** from SentinelOne to your SIEM, and send **IIS W3C logs** and **firewall** logs to the same SIEM.
2. **Tag your assets once.** Classes A–E become dynamic groups, and the same classes go into your SIEM's asset list.
   Untagged servers are treated as class B (critical, a person decides).
3. **STAR rules watch the server.** One single-event rule flags each risky step under the IIS worker, plus key
   extraction.
4. **SentinelOne correlates what it can see.**
   - STAR correlation rules catch a multi-step chain inside one Storyline (one process tree) quickly.
   - A scheduled PowerQuery detection catches three distinct steps on one host within an hour across process trees.
5. **Your SIEM holds the rest.** SentinelOne alerts arrive by syslog next to the IIS and firewall evidence. A shipped
   correlation that joins them per host is planned; until then the analyst joins them per host.
6. **Response follows the asset class.**
   - After validation, Network Quarantine (reversible) is configured only on the **High STAR rules** (the multi-step
     Storyline correlation and key extraction), scoped to class C–E groups. Classes are **ranked dynamic groups**
     (A > B > C > D > E): SentinelOne places an agent in exactly one group, the highest-ranked one that matches, so a
     server that also qualifies for A or B lands there and is never quarantined. This ranking is SentinelOne's
     documented exception to the "more than one class = no automated action" rule. Other single-step alerts never quarantine
     (key extraction is the one single-event High), and the scheduled PowerQuery detection is alert-only (it pages but cannot quarantine).
   - Identity and critical servers are never isolated or contained automatically; a person decides (narrower actions such as a
     process kill or file quarantine may still apply, per the [response matrix](../docs/RESPONSE-MATRIX.md)).
   - Site notifications (email / syslog) route the alerts.
   - The analyst follows the "first 15 minutes" steps in [docs/DEPLOY.md](../docs/DEPLOY.md).

```mermaid
flowchart LR
  subgraph WebServer["Web server"]
    AG[SentinelOne agent]
    IIS[IIS W3C logs]
  end
  FW[Firewall / WAF]
  AG --> STAR[STAR rules and<br/>Storyline correlation]
  AG --> DL[Data Lake<br/>scheduled PowerQuery]
  STAR -. "Network Quarantine: High STAR rules only,<br/>C/D/E groups, after validation" .-> AG
  STAR --> AL[Alerts and site notifications]
  DL --> AL
  AL -- "syslog" --> SIEM[Your SIEM<br/>web rules; per-host join planned]
  IIS --> SIEM
  FW --> SIEM
```

## Product details

This folder shows how the toolkit uses the **SentinelOne Singularity** platform to detect and respond to AI-agent-driven
intrusions against Windows / IIS / ASP.NET web servers.

| Capability | Role in this toolkit |
|---|---|
| **STAR custom rules** (single-event) | One rule per risky kill-chain step on the web server (verification, recon, page writes, decoding, downloads, privilege escalation, persistence, defence tampering), plus key extraction |
| **STAR correlation rules** on the **Storyline** | Fast detection of a multi-step chain within one process tree. Storyline groups related activity the agent records under the web server, which suits this model; the scheduled detection and other log sources are planned to help with activity outside the agent's visibility |
| **Scheduled PowerQuery** detections in the Data Lake | Broader "any three distinct steps on one host within the window" coverage, as an alert only (no quarantine) |
| **Dynamic groups** | Asset classes, so each response is scoped to the right systems |
| **Network Quarantine** | Reversible containment for lower-impact (C–E) systems, on High rules only, after validation |
| **Site notifications** (email / syslog) | Native alert routing |

**Design notes:**
- Responses are kept **reversible**: network quarantine can be released.
- Identity and critical servers are never isolated or contained automatically; a person decides.
- New rules start as drafts and alert-only, and are promoted only after each site validates them.

**Prerequisites:** Singularity Complete (STAR); Data Lake access for scheduled queries; dynamic groups for
asset classes.

Product names are trademarks of their owners. This is independent community work; it is not affiliated with or
endorsed by SentinelOne. Feature names and behaviour should be checked against your product version.

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. See **How to integrate**
> below.

> **Linux web servers: keep them out of automated response for now.** This test release is built for Windows/IIS; on
> Linux web servers (PHP-FPM, Tomcat) some rules also fire on normal WordPress updates, template caches and CI tools.
> Until the Linux rules ship, **don't enable any AIA automated action for a scope that contains Linux hosts**, and treat
> their AIA alerts as watch-only. Do this by leaving AIA actions off for those scopes, never by moving hosts or
> changing their existing policies, and check that existing automation can't act on those alerts. **How:** the AIA Network Quarantine runs on the class C–E rule copies scoped to dynamic
> groups: if such a group contains Linux agents, keep Network Quarantine off on that copy (alert only).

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

1. **STAR custom rules** (single-event and correlation): create each one with the query language set **explicitly**
   to S1QL 2.0. **Scheduled sequence detections** are separate: they are PowerQuery scheduled queries in the Data Lake,
   created where your console manages scheduled detections. The rule file says which type each rule is.
2. **In a lab**, scope each rule to a **test group** only. **In a production pilot**, don't create or move servers
   into groups (that can change their policies and routing): scope rules in the query (for example by endpoint name)
   if the rule type allows it, otherwise keep them as searches.
3. Keep **Treat as Threat** off and **Network Quarantine** off.
4. Leave new rules in **Draft**, use **Simulate** where available to estimate volume, then enable them alert-only.
5. Allow about an hour for a new rule to activate. Events before activation aren't evaluated.
6. Notifications: **don't change existing site or account notification settings** (they carry your production
   alerts). In a lab, set them to a test recipient. In a production pilot, first verify that **every existing notification route
   excludes the AIA alerts** (otherwise they could page on-call); if you can't verify that, keep the rules as searches.
   Then add a separate pilot-only route if your console supports one without altering existing recipients, or read
   pilot alerts in the console.
7. Review alerts and record false positives per rule.

## Contents

**AIA = AI-agent attack:** an intrusion run by an AI agent rather than a person (AgenticDetect-Toolkit).

This folder holds the SentinelOne part of the AI-agent intrusion detection and
response pack. The spec is `../docs/SPEC.md`. Districts deploy it in their own console (account / site). Nothing here has
been run against a console: run each body in Event Search, create the rule as **Draft**, Simulate it, then activate.
Authored 2026-12-13. Items marked **[ASSUMPTION]** are unverified (list in § 9) and must be checked on your console.

| File | What it is |
|---|---|
| `aia_star_rules.md` | 18 STAR rules: single-event (S1QL 2.0) AIA-01, 02v/r/d/x/p/i, 03, 04a, 04b; correlation AIA-06a/06b, **AIA-SEQ-c1/c2/c3**; scheduled PowerQuery **AIA-SEQ-ep/sl** and the AIA-SEQ-cap health check. Each with its settings, paste-in body and per-class copies |
| `import/` | v0.1.2-test easy import: generated STAR rule API bodies (Draft, alert only, Treat as Threat / Network Quarantine off) and a dry-run-by-default loader; see `import/README.md` |
| `README.md` | This guide: asset classes (ranked dynamic groups), rule copies, response per mode, notifications, undo, what S1 can't do natively, rollout, research basis |

S1 has no web-request log: AIA-05, 07, 09, 10, the web views AIA-03w / 08w, AIA-11 / 11o / 12 (network / LLM API) and the
AIA-13 / tempo boosters live on the web-log platforms (`../microsoft/sentinel/`, `../crowdstrike/`, `../fortinet/fortisiem/`, `../sigma/`,
`../analyzer/`). AIA-08 (reached the code, AV verdict) is S1's own threat engine. The rules here are the EDR steps and the
sequence.

**High = sequence (design decision 2026-12-13, `../docs/SPEC.md`).** Only two rule families carry a response: **AIA-03** (KEY, an
actual machineKey / config-secret read) and the **AIA-SEQ correlation rules** (≥ 3 distinct risky steps on one worker
storyline in 60 min). Their **C / D / E copies** network-quarantine the endpoint in **Full**. Everything else pages /
notifies. The scheduled AIA-SEQ rules (any 3 of the 9 steps) are **alert only**: S1 scheduled rules cannot carry a
response.

## 1. Prerequisites

- **Singularity Complete** (STAR custom rules; the published figure is up to 100 STAR rules, more as packs - this pack
  uses about 45 rule copies, § 3). **Scheduled Detections** must be enabled for the console (Settings → Account →
  Detection / SDL add-ons; otherwise the API returns `4000010 "scheduled rules toggle not enabled"`).
- Deep Visibility collecting process and file events on the web servers (agent policy default). Retention is 14 days
  on Complete: Simulate and hunting see no further back.
- RBAC to save a rule with Active Response: `Endpoints: Disconnect from network`, `Endpoint Threats: Mark suspicious`,
  `Endpoint Threats: Mark threat` (without them the save returns HTTP 403), plus `STAR Custom Rules: manage`
  **[ASSUMPTION: last one from a third-party doc]**. Undo needs `Endpoints: reconnect to network`.
- Out-of-band access to every class C / D / E server (console, hypervisor, iLO) **before** Full: a network-quarantined
  server keeps talking to the S1 console but nothing else.

## 2. Asset classes A–E: tags and ranked dynamic groups

The SPEC classes are A (identity/core), B (critical single-instance), C (redundant or low-impact internet-facing), D
(internal non-critical server), E (endpoint). **Untagged = B.**

1. **Tag endpoints** with exactly `AIA-Class-A` … `AIA-Class-E` (Unified Tags / Endpoint Tags: Sentinels → select →
   Actions → Manage Tags, or `POST /web/api/v2.1/agents/actions/manage-tags`).
2. **Create five dynamic groups** in each site, one per class, filter "tag = `AIA-Class-X`" **[ASSUMPTION: tags are a
   dynamic-group filter criterion - a third-party KB says so]**, ranked:

| Rank | Group | Filter | Policy |
|---|---|---|---|
| 1 | `AIA-Class-A` | tag `AIA-Class-A` | the site's policy (unchanged) |
| 1b | `AIA-Class-Hosting-B` (2026-12-13; ranked immediately above `AIA-Class-B`) | tag `AIA-Hosting-B` | unchanged |
| 2 | `AIA-Class-B` | tag `AIA-Class-B` | unchanged |
| 2b | `AIA-Class-Hosting-C` (immediately above `AIA-Class-C`) | tag `AIA-Hosting-C` | unchanged |
| 3 | `AIA-Class-C` | tag `AIA-Class-C` | unchanged |
| 3b | `AIA-Class-Hosting-D` (immediately above `AIA-Class-D`) | tag `AIA-Hosting-D` | unchanged |
| 4 | `AIA-Class-D` | tag `AIA-Class-D` | unchanged |
| 4b | `AIA-Class-Hosting-E` (immediately above `AIA-Class-E`) | tag `AIA-Hosting-E` | unchanged |
| 5 | `AIA-Class-E` | tag `AIA-Class-E` | unchanged |
| last | Default Group | (built in) | unchanged = class B |

- **An agent belongs to exactly one group: the highest-ranked dynamic group that matches** (S1 API documentation). Keep A
  and B ranked **above** C, D and E: a device that carries an A or B tag plus a C/D/E tag by mistake lands in A/B, whose
  copies never quarantine (fail closed for A/B). Pinned groups override dynamic ones - do not pin AIA devices.
- **Deviation (SentinelOne only, like Defender's Near-real-time variant):** the SPEC rule "any class conflict =
  notification only" is **relaxed for conflicts made only of classes C, D and E**: a device tagged, say, C and D lands
  in `AIA-Class-C` and its AIA-03 / AIA-SEQ correlation copies can network-quarantine it, from the mistaken second tag
  until a person fixes it. A conflict that involves A or B stays notification only (A/B are never quarantined). There
  is no per-rule class check at action time in S1 (rule scopes key on groups, not tags). The test lab models this
  relaxation explicitly (`../testlab/action_model/sentinelone.yaml`, `invariant_relaxations`, variant `ranked`).
- **Hardening (optional):** if your console's dynamic-group filter can require two class tags at once, add a rank-0
  group `AIA-Conflict` (filter: any two `AIA-Class-*` tags) with only alert copies: then every conflict is notify only
  **[ASSUMPTION: multi-tag filter]**. Either way run the weekly conflict check: Sentinels → filter by tag, export, and
  list devices with two `AIA-Class-*` tags; fix the tag.
- **Role hosting = alert only (design decision 2026-12-13).** Shared / student web hosting servers (users upload and run code;
  coursework calling `shell_exec` looks like a web shell; a compromised student account is a ready-made one) carry the
  tag `AIA-Hosting-<class>` **as well as** their class tag (`AIA-Hosting-C` + `AIA-Class-C`). The dynamic groups
  `AIA-Class-Hosting-B` / `-C` / `-D` / `-E` are each ranked **immediately above its own class group** (review 11), and a
  hosting device is tagged `AIA-Hosting-<X>` for **every** class tag `X` it carries: it lands exactly where it would without
  hosting, one step up into that class's hosting twin (a B+C hosting device lands in `AIA-Class-Hosting-B`, as B+C lands in
  B; a C+D one in `AIA-Class-Hosting-C`), so routing equals its non-hosting behaviour and it never sits in a C/D/E group whose
  copies may quarantine; a hosting A device stays in A (alert only there anyway).
  **Detection stays class-specific (review 2026-12-13):** `AIA-Class-Hosting-X` is added to the scope of
  **exactly the copies that include `AIA-Class-X`** (B: with the Default Group), so a hosting device raises the same alerts
  and severity as its real class, never more - except the copies that can act (the C / D / E copies of `AIA-03` and
  `AIA-SEQ-c1/c2/c3`): for those create alert-only twins `<rule>-H<X>` (the C / D / E copy's settings with
  `networkQuarantine` false, `treatAsThreat` `UNDEFINED`) scoped to `AIA-Class-Hosting-X`. **Never** scope a hosting group
  into a copy with `networkQuarantine: true`. (`import/s1_loader.py` takes one site or group id per run: load the copies
  once more per hosting group.) The weekly tag check also lists `AIA-Hosting*` devices that sit in a C/D/E group (a stop
  before Full).
- Policies: the AIA groups keep the site's existing threat policy. The pack never changes Detect / Protect modes (it
  never uses Treat as Threat, § 4), so a group's policy mode does not affect the AIA rules.

## 3. Create the rules

Every rule's settings, body and copies are in `aia_star_rules.md`. For each copy:
1. Event Search (S1QL 2.0 / PowerQuery): paste the body, run it over the last 14 days, review the hits.
2. Create the rule with the API template of `aia_star_rules.md` (or the console editor), `queryLang` 2.0, status
   **Draft**, the copy's scope (`filter.groupIds`), `treatAsThreat` **`UNDEFINED`**, `networkQuarantine` **false**.
3. **Simulate** (single-event rules; 7-day estimate), then set **Active** (activation can take about an hour; events
   before Active are never evaluated).

| Rule | Copies | Rule copies |
|---|---|---|
| AIA-01, 02v, 02r, 02d, 02x, 02p, 02i, 04a, 04b, 06a, 06b (Medium) | A (severity High: a class A Medium pages) + rest (B–E + Default, Medium) | 22 |
| AIA-03 (KEY, High) | A, B + Default, C, D, E | 5 |
| AIA-SEQ-c1, c2, c3 (High) | A, B + Default, C, D, E each | 15 |
| AIA-SEQ-ep, sl (High, scheduled) and AIA-SEQ-cap (health) | one each, scoped to the site **[ASSUMPTION: a group scope on an SDL-based scheduled rule is promoted to the site - SentinelOne's notes]** | 3 |

About 45 rule copies. Scheduled rules may be capped at 50 per scope (third-party claim).

## 3a. High = sequence on SentinelOne

`../docs/SPEC.md` "High = sequence (2026-12-13)" is the definition; on S1:

| Rule | Step(s) | Confidence | Response (Full) |
|---|---|---|---|
| AIA-01 | VERIFY (marker / sentinel echo) | Medium | none (page on A) |
| AIA-02v/r/d/x/p/i | VERIFY (whoami / hostname), RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR | Medium | none |
| AIA-03 | KEY | **High alone** | Network Quarantine, C / D / E copies |
| AIA-04a / 04b | WRITE / DECODE (or WRITE) | Medium | none |
| AIA-06a / 06b | IMPAIR (impairment within 30 min after a step on the endpoint) | Medium | none |
| AIA-14c | NETRECON command form under the worker (2026-12-13) | Medium | none |
| AIA-14i / 14p / 14l | NETRECON network burst (scheduled, alert only; not a sequence step on S1) | Medium | none |
| **AIA-SEQ-c1/c2/c3** | three contiguous precedence groups matched on one worker storyline in 60 min (= 3 distinct steps) | **High** | Network Quarantine, C / D / E copies |
| **AIA-SEQ-ep / sl** | any 3 of the 9 steps per endpoint / storyline in a 60-min lookback, every 5 min | **High** | **alert only** (page; a person decides) |

- **Correlation vs any-3-of-9.** A correlation rule is a fixed conjunction of sub-queries; "any 3 of 9" cannot be one.
  The three correlation rules cover the step triples seen in real intrusions and public reporting (discovery →
  staging → objective: marker → recon → download → decode page → key; marker → MapPath → WriteAllBytes → key page;
  upload shell → recon → key → download); every other combination (for example DOWNLOAD + PERSIST + IMPAIR, no discovery step) reaches High
  only through the scheduled rules, which page but cannot quarantine.
- **One event = one step.** Each sub-query carries the `!(...)` clauses of the steps ranked above its group, so one
  event satisfies at most one sub-query; three matched sub-queries are three distinct steps.
- **IMPAIR in the sequence = lineage form only.** The host-scoped form (AIA-06) needs a 30-min anchor that cannot be
  expressed inside a correlation or the scheduled query; it stays the Medium AIA-06 alert (conservative).
- **No web steps** (no request log). An in-process chain (NemesIIS inline code: marker and MapPath run inside w3wp)
  reaches High on S1 only with three EDR steps: deploy the Sentinel / LogScale / FortiSIEM AIA-SEQ beside it.
- Test lab: `../testlab/emulations/sentinelone_AIA-SEQ.py`; safety invariant S11 (a High host action needs AIA-SEQ with
  ≥ 3 distinct steps or AIA-03 KEY, checked against ground truth).

## 4. Response by rollout mode

| Copy | Audit | Contain-light | Full |
|---|---|---|---|
| A | alert (page) | alert (page) | alert (page); **isolation is a person's decision** (target < 15 min) |
| B + Default | alert | alert | alert; Network Quarantine is the analyst's **one click** |
| C | alert | alert (isolation needs a human) | **`networkQuarantine: true`** on AIA-03 and AIA-SEQ-c1/c2/c3 |
| D | alert | alert | **`networkQuarantine: true`** on AIA-03 and AIA-SEQ-c1/c2/c3 |
| E | alert | alert | **`networkQuarantine: true`** on AIA-03 and AIA-SEQ-c1/c2/c3 |
| Hosting (groups `AIA-Class-Hosting-<class>`: the copies its class has, acting copies as alert-only twins) | alert | alert | alert (Role hosting = alert only, 2026-12-13: never quarantined) |

- **Audit** = every copy at `treatAsThreat` `UNDEFINED`, `networkQuarantine` false (Draft → Simulate → Active, about
  two weeks). **Contain-light** = the same on S1: the matrix's automatic kill / quarantine have no safe per-rule form
  here (below), and isolation needs a human in this mode. **Full** = `networkQuarantine: true` on the **C, D and E**
  copies of AIA-03 and of the three AIA-SEQ correlation rules only.
- **Never "Treat as Threat"** (`treatAsThreat` `Suspicious` / `Malicious`), in any mode, on any copy: it turns the match
  into a Threat handled by the endpoint's **threat policy** - in Protect mode that is kill, quarantine, **remediate** or
  **rollback** (VSS) chosen by the policy, not the rule, and remediate / rollback have no undo. The pack's safety rule
  "no automated action deletes data" excludes it. (Test lab config invariant S12.)
- **Class A / B "kill process (tree)"** (SPEC matrix, High): **not natively available on S1 as a safe per-rule action** -
  the only per-rule kill is Treat as Threat. On S1, class A / B High = page / notify (A: a person isolates; B: one-click
  isolation); the class A automatic kill of the matrix is covered by the Falcon IOA and Defender guidance only. A
  district may kill the reading process by hand (Threat / Storyline → Kill) after review.
- **File quarantine** (matrix A–D High): same reason (it is a Treat-as-Threat policy action). The page a sequence wrote
  is in the alert's storyline; quarantine it by hand from the Threat view (undo: un-quarantine).
- **Network Quarantine** isolates the endpoint (the agent keeps its console channel). Every action is in the Activity
  log (who, what, when).
- Never automatic, on any class: disabling accounts, deleting files, rollback, remediate.

## 5. Notifications (native only)

Settings → Notifications, **per site or account** (no group level in the API), each notification type to **email**,
**syslog** or both; recipients under Settings → Recipients.
- Turn on the STAR / custom-rule alert notification for the AIA sites (High → on-call list, Medium → SOC mailbox)
  **[ASSUMPTION: a severity threshold and a "Custom Rule Alert" trigger exist in the UI - third-party claim; if your
  console cannot split by severity, send all STAR alerts to the SOC mailbox and page on the `AIA-SEQ` / `AIA-03` names
  from your syslog receiver]**. Class A Medium pages because the A copies run at severity High.
- Syslog (Settings → Integrations) to the district SIEM carries every alert for the SIEM's own routing.
- Scheduled rules do not send webhooks directly; the pack uses none (notifications are native only).
- Some integrations read only Threats; STAR alerts without Treat as Threat are **Alerts** (STAR Rule Alerts). Point
  downstream tools at Alerts.

## 6. Undo

| Action | Undo |
|---|---|
| Network Quarantine | Sentinels → the endpoint → Actions → **Connect to Network** (`POST /web/api/v2.1/agents/actions/connect`, permission `Endpoints: reconnect to network`) |
| Network Quarantine, endpoint cut off from the console too | on the host: `sentinelctl unquarantine_net -k <passphrase>` (passphrase from the console; someone at the host) **[ASSUMPTION: vendor-partner KB]** |
| A rule that misfires | `PUT .../cloud-detection/rules/disable` (keep it; deletion is permanent) |
| Manual file quarantine by an analyst | Threats → un-quarantine (`/threats/mitigate/un-quarantine`) |
| Mode back to Audit | set `networkQuarantine` false on every C / D / E copy of AIA-03 and AIA-SEQ-c1/c2/c3 |

## 7. What SentinelOne can't do natively (SPEC gaps)

| SPEC item | Status on S1 |
|---|---|
| Class A / B automatic **kill process** and **file quarantine** (High) | Only through Treat as Threat (policy-driven, includes remediate / rollback with no undo): **never used**. A / B = page; kill / quarantine by a person. Class A kill is covered by Falcon / Defender guidance only |
| "Any 3 of 9" sequence with containment | Correlation rules are fixed conjunctions: only the three correlation triples quarantine; the scheduled any-3-of-9 rules page only (no inline response on scheduled rules; Hyperautomation is not shipped) |
| Sliding 60-min window everywhere | Correlation: sliding. Scheduled (review 9 + 12): 75-min lookback (window + schedule + 10-min lag), newest 10 min ignored, and (review 12) a window ending at each candidate step event of the run's 5-min slice (a join of the slice's window ends with the key's step events, [end - 60 min, end], latest occurrence per step, reported when the end brings the distinct count to 3). The round-9 residual (a key whose step events span > 60 min although a 60-min sub-window holds three steps was not reported) is closed [ASSUMPTION: PowerQuery `join` in a scheduled rule, ~30,500-character query; § 9 row 13] |
| Scheduled-rule completeness | Silent under-count above about 1,000 intermediate rows: the query is bounded (ten window ends per key, at most ten joined rows per step event) and **AIA-SEQ-cap** (review 12: generated from the shipped AIA-SEQ-ep text, parity-checked by the test lab) alerts at 800 step events / joined rows **and** (review 9) when a run's qualifying results reach 80 of the `| limit 100` cap ("coverage degraded": fail closed to a person, who runs the query without the limit) |
| One alert per endpoint per 60 min across the AIA-SEQ rules | review 9: correlation = once per storyline per window; scheduled = slice check; cross-rule = the AIA-SEQ notification grouped per endpoint per rolling 60 min [ASSUMPTION]; Network Quarantine stays per copy and per endpoint (idempotent) |
| Host-scoped IMPAIR as a sequence step | The AIA-06 30-min anchor is not expressible in a correlation sub-query or the scheduled query: only the lineage IMPAIR form counts in AIA-SEQ; AIA-06 stays Medium |
| AIA-06 unsigned-service branch, Defender `TamperingAttempt` | No service-install event type documented for Deep Visibility; S1 anti-tamper protects its own agent |
| Grandparent lineage | No grandparent field: lineage = actor or actor's parent on the Process Creation event (the new process's grandparent); a page written by a decoder two levels below the worker is seen through its process event |
| Class conflict verified at action time | Not possible (rule scopes key on groups, not tags): ranked dynamic groups, A/B first; C/D/E-only conflicts relaxed (§ 2) |
| Cool-off per endpoint | Cool-off is per rule (third-party): off on the High rules (a suppressed alert gets no mitigation), 60 min on Medium |
| FINGERPRINT (2026-12-13 host kill chain) | Not visible: S1 has no web-request log, so the web probing of the host (AIA-07 / 08w / 09 / 10) cannot be a sequence step here - an S1-only chain needs three post-exploit steps. Ingest IIS logs into Sentinel / LogScale / FortiSIEM for the FINGERPRINT-aware sequence |
| NETRECON burst / spray as sequence steps (2026-12-13) | The burst (AIA-14i/p/l) is a scheduled PowerQuery over many events - neither a correlation sub-query nor the per-event `let step` chain can count distinct destinations - so it alerts (Medium) but does not complete AIA-SEQ on S1; the auth-spray form needs the DC's logon-failure log, which this pack does not read on S1. The command form (AIA-14c) is a sequence step. LDAP burst from a worker child: `src.process.parent.name` on IP Connect [ASSUMPTION] |
| Sliding 5-min NETRECON burst window | Scheduled rule: a fixed 5-min lookback evaluated every minute per endpoint (**ALERT-ONLY APPROXIMATION**, no time bucket): a burst whose 5-min span does not end on a run may be missed, never over-matched [ASSUMPTION: 1-min run interval accepted] |
| Web steps, AIA-05/07/09/10/11/12/13, per-IP score, IP blocks | No web / network-request rules here: the web-log platforms. No automated IP block on S1 (Firewall Control is not used by the pack) |
| Notification filter by class | Notifications are per site / account: class A Medium pages through the A copies' severity High |
| `queryLang` | Sent explicitly as 2.0 [ASSUMPTION: a third party says new consoles reject it] |

## 8. Rollout checklist

- **Audit** (about 2 weeks): all copies Draft → Simulate → Active with `treatAsThreat` `UNDEFINED`, `networkQuarantine`
  false; notifications on. Each week count alerts per rule (Alerts → filter STAR). Fill the placeholders
  (`__aia_allow_host_n__`, web roots, deployment tools / folders, CMS folders). Check that `AIA-SEQ-cap` never fired.
- **Full** (after Audit; Contain-light adds nothing on S1):
  - FP rate per High rule (AIA-03, AIA-SEQ-c1/c2/c3, AIA-SEQ-ep/sl) acceptable (your call, e.g. < 1 per rule per
    week). Two benign steps on one worker stay Medium; a third distinct step in 60 min is High.
  - Tags complete; the Default Group holds only devices you accept as B; dynamic-group ranks A, B, C, D, E checked;
    no device with two class tags for 2 weeks.
  - **C+D conflict test** on lab endpoints (S1 differs from the "conflict = notify" rule, § 2): tag one lab endpoint
    `AIA-Class-C` + `AIA-Class-D`, run the AIA-03 test command (a lab worker child that reads
    `[System.Web.Configuration.MachineKeySection]`): it lands in C, alerts and **is network-quarantined** (expected);
    reconnect it. Tag one `AIA-Class-B` + `AIA-Class-C`: it lands in B, alerts, **no quarantine**. Remove the tags.
  - Network Quarantine and Connect to Network tested on one class C/D test server; out-of-band access documented.
  - Then set `networkQuarantine: true` on the **C, D and E copies of AIA-03 and AIA-SEQ-c1/c2/c3 only** - re-open each
    copy's scope and confirm it lists only its own class group (never Default, A or B). Never Treat as Threat.

## 9. Research basis and [ASSUMPTION] list

Desk research 2026-12-13 (public documentation only; SentinelOne's Help Center is login-gated): SentinelOne Mgmt API
operation text and the engineering notes in SentinelOne's own GitHub org (`Sentinel-One/ai-siem`, plugins
`s1-secops-skills`, "tenant-validated" but not formal product documentation), SentinelOne blog / S1 University, and
third-party integration documents (marked below).

| # | [ASSUMPTION] | Where it matters | Check |
|---|---|---|---|
| 1 | `queryLang: "2.0"` is accepted (one third party says newer consoles reject the field) | every rule | create one rule via API; if refused, use the console editor |
| 2 | `tgt.file.path` holds the driver path on `Driver Load` | AIA-06 | one Driver Load event in Event Search |
| 3 | The custom correlation entity key name (`customEntity`) | AIA-06a/06b | copy from a console-made correlation rule |
| 4 | PowerQuery `let` conditional accepts S1QL filter operators | AIA-SEQ-ep/sl/cap | run the query in Event Search; fallback in `aia_star_rules.md` |
| 5 | Cool-off is per rule, not per endpoint (third party) | why cool-off is off on High rules | none needed (the pack does not rely on it) |
| 6 | Unified tags are a dynamic-group filter criterion (third-party KB); a multi-tag filter for `AIA-Conflict` | § 2 | build the groups in a lab site |
| 7 | A group scope on an SDL-based scheduled rule is promoted to the site | AIA-SEQ-ep/sl | the scheduled rules are site-scoped anyway |
| 8 | Notification severity threshold / "Custom Rule Alert" trigger (third party) | § 5 | Settings → Notifications |
| 9 | `STAR Custom Rules: manage` permission name (third party); `sentinelctl unquarantine_net` (partner KB) | § 1, § 6 | your RBAC role list |
| 10 | Scheduled rules: 5-min run interval accepted (must divide 1,440), 50 rules per scope cap (third party), ~1,000 intermediate-row cap | AIA-SEQ-ep/sl | console limits page |
| 11 | Storyline = the web worker's storyline for its whole child tree (S1 storyline model; the lab approximates it with the worker process) | AIA-SEQ-c* | Event Search: children of w3wp share `src.process.storyline.id` |
| 12 | `matchInOrder: true` silently misses a late-ingested anchor | AIA-06 (Medium only) | none (accepted) |
| 13 | review 12: PowerQuery `\| join ends = (...), steps = (...) on <keys>`, `now()` / duration arithmetic (`end - 60m`), `\| columns` and a ~30,500-character query are accepted in a **scheduled** rule (no length limit is documented for scheduled PowerQuery; the 8,192-character limit is the correlation sub-query's) | AIA-SEQ-ep/sl, AIA-SEQ-cap | run each body in Event Search; if refused, keep the two scheduled rules disabled (never fall back to a lookback-wide span check), run the `steps` sub-query as a person's 5-min view and rely on the correlation rules (`aia_star_rules.md` AIA-SEQ "Window") |

## Test lab

`../testlab/emulations/sentinelone_*.py` evaluate the S1QL bodies of this folder (a small S1QL 2.0 interpreter with the
documented case / regex semantics, `../testlab/emulations/_s1.py`) over the lab's process / file / driver events mapped to
Deep Visibility fields; the correlation and scheduled engines are simulated (windows, run interval, streaks). Action
model: `../testlab/action_model/sentinelone.yaml` (Network Quarantine on C/D/E AIA-03 / AIA-SEQ-c* in Full, landing class
= ranked group, the C/D/E-only relaxation). Config invariant S12 checks this folder: `treatAsThreat` is `UNDEFINED`
everywhere, `networkQuarantine: true` only in the Full column of a C / D / E copy of AIA-03 or AIA-SEQ-c*, and every body
passes the S1QL lint (parses, every regex ≤ 1,000 bytes, no S1QL 1.0 tokens, correlation sub-queries ≤ 8,192 chars).

## Host kill chain + per-host windows (2026-12-13)

Design decisions 2026-12-13 (`../docs/SPEC.md` "Host kill chain + per-host windows"); what changed on S1:
- **Per-host windows (A).** Already true on S1 and verified: the correlation rules key on the storyline (`agent.uuid` +
  storyline: never merges endpoints) with a sliding 60-min window; the scheduled any-3 rules key on `agent.uuid` (/
  storyline) with a window ending at each candidate step event (review 12; was an oldest-vs-newest span check); AIA-06 keys on the endpoint (30 min, in order). No `timebucket()` or
  other fixed bucket anywhere. The new AIA-14 burst rules are per `agent.uuid` over a 5-min lookback run every minute: an
  **alert-only approximation** of the sliding 5 min (it never drives Network Quarantine). Reviewed window entries:
  `../testlab/window_keys/sentinelone.py` (S13).
- **FINGERPRINT (B):** not visible on S1 (no web logs) - see § 7. Isolation still needs an EDR step (every S1 step is
  one).
- **NETRECON:** the command form (`AIA-14c`; `net ... /domain`, `nltest`, `dsquery`, `Get-AD*`, PowerView-style, scanners,
  ping / Test-Connection loops, `_ldap._tcp`) ranks between WRITE and RECON in every rule body (AIA-02r / 02v / AIA-01
  exclude it: one event = one step) and is a sequence step (discovery group of AIA-SEQ-c1 / c3, the scheduled `let step`
  chain; c2 keeps its groups because its first sub-query would exceed 8,192 characters). The burst forms are AIA-14i
  (>= 20 internal addresses), AIA-14p (>= 15 ports on one internal address), AIA-14l (>= 30 LDAP connections from a
  child of the worker), all Medium, alert only, never Network Quarantine, never an IP block. Fill
  `__AIA_INTERNAL_PREFIX_n__` with your internal prefixes and put scanners, monitoring / backup / management servers,
  SCCM / Intune and the DCs in `__aia_allow_host_n__` / `__aia_allow_ip_n__`.
- Test lab: `sentinelone_AIA-14.py` (new); atk56 = AIA-14i at the first run after the 20th address, AIA-SEQ accepted as
  not reachable on S1 (two EDR steps + a burst); bn33 / bn34 nothing; named mutations
  `../testlab/named_mutations/sentinelone.py` (thresholds, 5-min lookback, per-endpoint keying, child-only LDAP,
  NETRECON precedence).

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". **`AIA-03` = KEY PROVEN** (`tgt.process.name in:anycase ('aspnet_regiis.exe')`
- the process image, never a command-line string - with the decrypt / export switch and worker lineage): its C / D / E
copies keep `networkQuarantine: true` in Full. New **`AIA-03e` = KEY EXPRESSION** (the PowerShell key expression, not an
output-only literal): High, pages, `networkQuarantine` **false on every copy in every mode**, `treatAsThreat` `UNDEFINED`
(S12 / S14). Both are the KEY step of the correlation and scheduled AIA-SEQ rules (unchanged).

**Known limits (residual risk, documented):** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

## Review 12 (2026-12-13): sliding window per window end; health checks from the shipped text

`../docs/SPEC.md` "Cross-platform rules". (1) **AIA-SEQ-ep / sl** no longer compare the oldest with the newest
step event of the whole lookback (VERIFY at min 0 and 12, RECON 30, WRITE 65 was a valid 53-min chain hidden by the
retained min-0 VERIFY): they join the candidate window ends of the run's 5-min slice with the key's step events and
evaluate [end - 60 min, end] at each end (latest occurrence per step; reported when the end brings the distinct count to
3; still alert only). The correlation rules (c1 / c2 / c3) were already sliding and are unchanged. Query size: about
30,500 characters (§ 9 row 13). (2) **AIA-SEQ-cap** parts 1a / 1b / 2 are generated from the shipped AIA-SEQ-ep text (the
former health queries carried the pre-round-10 KEY predicate and an older page-write branch); the test lab's S12c
compares the shipped cap blocks with the shipped sequence block on every run (mutation-tested), and all three parts now
run with the sequence rules (every 5 min, lookback 75 min). (3) Incident guidance (`../docs/DEPLOY.md` § 7 and the AIA-03 /
AIA-03e response notes in `aia_star_rules.md`): **AIA-03 = KEY PROVEN**
(aspnet_regiis image) is treated as key compromise - rotate machineKey and connection strings; **AIA-03e (KEY EXPRESSION)
and AIA-02k (KEY SEARCH)** are verified first (an executed read, or a printed / searched string?), treated as a potential
exposure, and rotated when confirmed or unresolved.

## Role hosting = alert only (design decision 2026-12-13)

Tags `AIA-Hosting-<class>` + dynamic groups `AIA-Class-Hosting-B` / `-C` / `-D` / `-E`, each ranked immediately above its own class,
scoped exactly like their class but only into alert-only copies (§2, §4): never Network Quarantine. Detections unchanged. Test lab S17.

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).

Review 11: each `AIA-Class-Hosting-<class>` group is ranked immediately above its own class group (tag
`AIA-Hosting-<X>` for every class tag `X`), so a hosting device routes exactly as without hosting (§2).
