# FortiSIEM

**Description:** rules for each kill-chain step and the host sequence (including steps fed by FortiEDR), CMDB groups for asset classes, notification policies, and FortiGate remediation with expiry.

**Prerequisites:** IIS logs, Windows/Sysmon events or FortiEDR events, and FortiGate logs into FortiSIEM.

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

1. Create **CMDB device groups** for the asset classes and put **test devices only** in them.
2. Create each rule under **Resources → Rules → New**, using the event types, conditions, aggregation and time window
   in the rule file, or import the rule export when one is provided.
3. Notifications: create a **new** Notification Policy, scoped only to the AIA rules' incidents, with **email or
   syslog only** to a test or pilot recipient. **Never edit an existing Notification Policy** or its recipients; if a
   separate policy can't be scoped that way, review pilot incidents by hand.
4. **Don't enable remediation** (no FortiGate block scripts) during testing.
5. For FortiEDR-fed sequence rules, confirm that FortiEDR events arrive and that device names map to CMDB devices.
6. Review incidents and record false positives per rule.

## Contents

This is the FortiSIEM / FortiGate part of the
AIA (AI-agent intrusion) detection-and-response pack. Spec: `../../docs/SPEC.md`. Districts deploy it in **their own**
FortiSIEM. Nothing here has been imported yet. Items marked **[ASSUMPTION]** must be checked on your version first.

## Files

| File | Layer (SPEC) | What it holds |
|---|---|---|
| `aia_rules_fortisiem.md` | T1 correlate / T2 / T3 | Rules for AIA-01..13 in rule-editor terms (sub-pattern filters, aggregate, group-by, window, relationship, incident attributes, severity), boosters, the score rules and the score report |
| `aia_response_fortisiem.md` | T1 block / T2 notify | CMDB class groups A–E, allowlist / infrastructure groups, the FortiGate remediation setup, Notification Policies per class × confidence, rollout, audit and undo |
| `../fortigate/fortigate_t0.md` | T0 prevent | Custom IPS signatures, the IPS sensor (Audit form without quarantine; promotion form where only rate signatures quarantine, 7-day expiry), what's possible for agent tempo, PAN equivalent |

Format: plain filter text, Event Data Model 7.5.1 attribute names. There is
no XML import file. The reason is in `aia_rules_fortisiem.md`.

## Coverage

| AIA | FortiSIEM rule(s) | Log source needed | Derived from |
|---|---|---|---|
| 01 | AIA-01 / 01g **Medium** step signal (VERIFY; 2026-12-13) | Sysmon 1 / 4688 + command line (FortiEDR optional) | NemesIIS FSM 2, 3. ARTEX H4 |
| 02 | AIA-02v/02r/02d/02x/02p/02i **Medium** step signals (VERIFY by whoami, RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR); the ten three-stage High rules are superseded by AIA-SEQ (2026-12-13) | Sysmon 1 / 4688 | NemesIIS FSM 2. ARTEX H4; review 1 |
| 03 | AIA-03a **High = KEY** (process; 2026-12-13: an actual key / config-secret read, `<STP_KEY>`; bare key names = `AIA-03n Hunt`), 03b (PowerShell 4104 after a worker-lineage shell), **AIA-03w** web view: 03c1 Medium (one key/connection-string page-code request answered 200) / 03c High (≥ 2 distinct secret/command requests in a sliding 30 min, ≥ 1 secret) | Sysmon / 4688, PowerShell logging, IIS | NemesIIS FSM 4, 9; review 1 |
| 04 | AIA-04a / 04c (WRITE), 04b / 04b2 (DECODE) **Medium** step signals (2026-12-13; web roots only, `<APPWRITE>` / `<DEPLOYID>` / `<DEPLOYPATH>` exclusions, worker lineage) | Sysmon 11, Sysmon 1 | NemesIIS FSM 11 |
| 05 | single command-bearing request = Medium: 05a1 (header), 05a-ips, 05e1 (exec page code 200/500), 05f1 (command parameter); High: 05 (≥ 2 distinct secret/command requests in a sliding 30 min, ≥ 1 command), 05a-ips2, 05d optional. Hunting reports only: 05b (base64-looking parameter at tempo), 05c (upload-folder page), 05x (encoded letters in page code) | IIS (+custom fields), FortiGate IPS | ARTEX H2. New; review 1 |
| 06 | AIA-06 **Medium** IMPAIR step (anchor = any step incident of the host, endpoint or `AIA-SEQ-w*`, FOLLOWED_BY impairment, 30 min; 2026-12-13, the 06 High / 06w split is gone), 06s Medium standalone (not a step); service branch needs `<UNSIGNED>` | Sysmon 1/6, System 7045 + a signature source, Defender, incidents | new; review 2 |
| SEQ | **AIA-SEQ High** (≥ 3 distinct `aiaStep` values over the step incidents of one host in a sliding 60 min, ≥ 1 endpoint step) + web step rules `AIA-SEQ-w<STEP>` (code-ran IIS requests tied to the reporting server) + FortiEDR step rules `AIA-SEQ-e<STEP>` (2026-12-13: FortiEDR scheduled-query events, host = Device Name → CMDB) | incidents, IIS, Sysmon, FortiEDR syslog | SPEC "High = sequence" 2026-12-13 |
| 07 | AIA-07a (IIS, ≥ 5 in 15 s), 07b (IPS, ≥ 5 in 15 s), **07c / 07d** (≥ 3 distinct full WinSxS build paths in 5 min, stem / query) | IIS, FortiGate / PAN IPS | NemesIIS FSM 1, 7 |
| 08 | AIA-08 (AND NOT child), **AIA-08w** web view (inline-code request answered 200/500, no exec/secret code) | Sysmon 11/1, Defender, IIS | NemesIIS FSM 5, 6 |
| 09 | AIA-09 (approximation, notify-only: ≥ 50 distinct 4xx and < 13 non-4xx in 5 min, then an exploit-like 200, never `/`) | IIS | ARTEX H3 / `artex_iis_hunt.py`; review 1 |
| 10 | AIA-10 | IIS | ARTEX H1 |
| 11 | AIA-11 Low (inbound), AIA-11n Low (non-server host → listed IP), **AIA-11o Medium** (positive A–D server → listed IP, blocks the destination), optional 11+ High | firewall / IIS | ARTEX H6. NemesIIS FSM 8 |
| 12 | AIA-12 | FortiGate traffic / web filter / DNS, Sysmon 22 | ARTEX H5 |
| 13 | booster only | IIS | ARTEX H3 |
| score | AIA-SCORE-60a–d, 30a–c + score report (tempo booster `AIA-T` ≥ 5 in 15 s, never added to AIA-07 alone) | incidents | SPEC weights |

## Changes 2026-12-12 (integration pass)

| What | Before | After | Why |
|---|---|---|---|
| AIA-01 MARKER regex | generic "echo X & cmd & echo Y" (any two words ≥ 6 chars), `(?i)` | only sentinel-like tokens after `echo`/`Write-Output`/`Write-Host`, next to a delimiter: UPPER/digit/`_` tokens ≥ 4 chars ending `-END`/`_END`/`:OK`/`:FAIL`, `…END-<hex>`, `ENDNMSS`, `NEMESIIS…`, `__X_DONE__`, mixed hex ≥ 4 chars; plus `whoami & echo X & set /a`. Case-sensitive; `"` written as `\x22` | the old form fired on a benign app-pool batch wrapper (`echo Converting & conv.exe … & echo Done`) |
| Score: tempo booster | ≥ 10 in 30 s, added whenever any core behaviour fired | `AIA-T` ≥ 5 in 15 s; **not added when AIA-07 is the only core behaviour** (score rule 30b uses `M7` = Medium without 07) | rec. 1: double-counting put every commodity exploit scanner at 35 ("agent activity") |
| AIA-07 | ≥ 10 shaped requests in 30 s | ≥ 5 in 15 s (07a/07b), **or** ≥ 3 distinct `_4.0.<build>_` paths in 5 min (new 07c) | rec. 2: single-target agents sent 5-12 shaped requests; build iteration is agent/kit behaviour at any pace |
| AIA-08w (new, Medium) | EDR only | IIS inline-code request answered 200/500 without exec or secret code; patch owner is emailed too | rec. 3: first successful probe flagged at 0 s instead of hours later |
| AIA-03w (03c, High) | NemesIIS hunt 9 filter | code shape + `MachineKey`/`ValidationKey`/`DecryptionKey`/`ConnectionStrings`/`web.config`, 200; rotate machineKey **and** connection-string credentials | rec. 4 |
| AIA-05 web (new 05e) | `WScript.Shell`/`Process.Start`-style only | + `AppDomainAppPath`, `Directory.GetFiles/GetDirectories`, `Server.MapPath`, `File.ReadAllText/WriteAllBytes/Delete`, `Request.Headers(`; status 200 **or 500** | rec. 5 |
| AIA-09 follow-up | any 200 on an exploit-like path | 200 still required, never on `/` or the default page; backup/config/upload-script/exec-shaped follow-ups count | rec. 6 |
| AIA-11 | one Low rule, either direction | inbound = Low (`AIA-11`); server-initiated outbound to a listed IP = **Medium `AIA-11o`**, blocks the destination + notifies | rec. 7 |
| FortiGate T0 `AIA.Exploit.Tempo` | `--rate 10,30` | `--rate 5,15` | rec. 2 |

## Changes 2026-12-12 (review 1)

Offline review of `fortinet/fortisiem/` (nine findings) plus the pack-wide rules in `../../docs/SPEC.md`, "Cross-platform rules". Test lab: `emu:fortisiem` emulations updated to match (RULE_TEXT drift 0).

| # | Finding (file) | Disposition | What changed |
|---|---|---|---|
| 1 | Audit sensor set `action pass` **and** `quarantine attacker` (`../fortigate/fortigate_t0.md`) | **Fixed** | Audit sensor form has no quarantine lines; a separate promotion form adds block + quarantine to the rate entry only |
| 2 | Address-group blocks have no expiry; a weekly review stood in for it (`aia_response_fortisiem.md`) | **Fixed** | FortiSIEM `[R]` / `[D]` ship **disabled for B–D** until an expiring mechanism is verified (test procedure given); class A keeps the no-expiry block (SPEC); the IPS quarantine is the expiring automatic block; review demoted to hygiene |
| 3 | A single `WinSxS` / `HttpContext.Current` URI match quarantined for 7 days (`../fortigate/fortigate_t0.md`) | **Fixed** | `AIA.Exploit.NemesIIS.Shape` is log-only in every mode; only `AIA.Exploit.Tempo` (≥ 5 in 15 s) quarantines; vendor CVE entry drops the request without quarantining the source |
| 4 | Any non-empty `X-C` / `X-Cmd` header blocked (`../fortigate/fortigate_t0.md`) | **Fixed** | header value must carry a command; single hit log-only (FortiSIEM 05a-ips Medium); new `AIA.WebShell.HeaderCmd.Rate` (≥ 2 in 60 s) quarantines |
| 5 | AIA-02 counted distinct executables, not stages (`aia_rules_fortisiem.md`) | **Fixed** | five stage sub-patterns (STG_DISC/CRED/DL/PERS/EVADE, the Defender/Sentinel lists) and ten three-stage rules, 120 s; `whoami`+`hostname`+`ipconfig` is one stage |
| 6 | AIA-04a matched script writes anywhere outside Temporary ASP.NET Files | **Fixed** | `fileName REGEXP "<WEBROOT>"` plus `<APPWRITE>` (app-generated page folders) and `<DEPLOYID>` (deployment identities) exclusions |
| 7 | AIA-07c took any three stems with a build-like number; missed builds in the query | **Fixed** (partly) | BUILD is the full `WinSxS…aspnet_webadmin…_4.0.<build>_` shape; new 07d counts the query. Counting the normalised build needs a parser-extracted attribute (documented option); the stem count still over-counts payloads with random markers (atk04 accepted) |
| 8 | AIA-09 dropped the 80 % ratio and cadence, 10-min window, any script page as the hit | **Fixed** (approximation documented) | 300 s window; `NOT Ok` (< 13 non-4xx) as the ratio stand-in; exploit-like follow-ups only (no plain script / upload page); cadence not expressible, so AIA-09 is **notify-only** (no `[R]`) and marked approximate in the score |
| 9 | `CODE` case-sensitive: `end+sub` / `__CTRL` bypassed 03c / 05e / 08w | **Fixed** | CODE `(?i)`; MARKER verbs case-insensitive (all platforms); testlab atk12 re-cased + URL-encoded variants pass |

Cross-cutting (SPEC review 1 rules applied here):

| Rule | Change |
|---|---|
| Web High needs corroboration; path-only not an alert | 03c1 / 05a1 / 05e1 / 05f1 Medium for a single command- or secret-bearing request; 03c / 05 High need ≥ 2 command/secret requests from one source in 30 min (`<CMDREQ>`); 05c (upload-folder page answered 200) is a hunting report; new 05f1 command-parameter rule keeps the ARTEX upload shell covered (testlab bn12 benign, atk06 still detected) |
| URL encoding | no decode function in FortiSIEM filters (documented); `ENCALNUM` (encoded letter/digit inside inline page code) counted as exec evidence (superseded in round 2: hunting only) |
| Web-only never contains | 03c/05/07/08w/09 incidents block (where enabled) and notify; never drive EDR isolation or a kill |
| Attacker IP only, fail closed | `[R]` only on rules whose `srcIpAddr` is the request's remote client; new `AIA-Internal-Nets` in the allow-above-deny policy and the IPS exempt list, so a mis-attributed internal/server address is never blocked |
| Classes exclusive, conflict fails closed | one `AIA-Class-*` group per device; C/D/E policies exclude A/B members; daily `AIA class conflicts` report |
| AIA-11o positive class | `AIA-Servers` = positive A–D members only (untagged = B is response-only); new `AIA-11n` Low for a non-server host → listed IP (never blocked); testlab atk13 |
| Score | each behaviour counted once at its highest confidence in the report (AIA-02 triples, 05e1+05 pair); AIA-09 marked approximate |

Rejected: none of the nine. Remaining documented limits: no URL decode in FortiSIEM filters; AIA-09 cadence; 07c
distinct-path counting (testlab atk04 accepted); 05b needs three base64 requests in 10 s (testlab atk02 accepted).

## Changes 2026-12-12 (review 2)

Second offline review of `fortinet/fortisiem/` (seven findings, F1-F7 in report order) plus the pack-wide round-2 rules
(`../../docs/SPEC.md`). Each finding was re-verified against the file. **7 fixed, 0 rejected.** Test lab: `emu:fortisiem`
updated (RULE_TEXT drift 0); alerts now carry their actual confidence and evidence class (`via`).

| # | Finding (file) | Disposition | What changed / why |
|---|---|---|---|
| F1 | Conflicts: only A/B excluded from C/D; E policy unexcluded; C+D / C+E / B+E conflicts reach remediation or isolation (`aia_response_fortisiem.md`) | **Fixed** | Every action policy names exactly one class and excludes the other four **and** `AIA-Class-Conflict`; E policy excluded too; new `AIA-NP-Conflict` = notification only in every mode; without an exclude list, no actions until the daily conflict report is empty (and a non-empty report removes them) |
| F2 | Three long base64 `p` values = command evidence; quarantine 7 d (`../fortigate/fortigate_t0.md`, AIA-05b) | **Fixed** | `AIA.WebShell.ParamB64` log-only in every mode (moved to entry 3); `AIA-05b High` → `AIA-05b Hunt` (no incident, no `[R]`): FortiSIEM cannot decode, encoded app state looks identical |
| F3 | AIA-06 anchored on any worker shell / page write; any ProgramData service = impairment | **Fixed** | Anchor = real AIA-01..05 incident (incident-event sub-pattern); only endpoint High anchors give AIA-06 High, web-only anchors give `AIA-06w Medium` (notify, no host action); anchor rule name carried; 7045 branch needs `<UNSIGNED>` (off without a signature source); 06s driver branch needs `<UNSIGNED>` |
| F4 | Remediation blocks the incident's `srcIpAddr` blindly; only listed internal/partner ranges protected | **Fixed** | `[R]` only on `… [block]` rule copies carrying `<BLOCKABLE>` (not internal/own server, not `AIA-Proxies`, not a site in `AIA-Proxied-Sites`, not allowlisted) grouped by `srcIpAddr` alone = exactly one validated remote-client address per incident; everything else notifies. Allow-above-deny stays as backstop |
| F5 | IPS quarantine (finite expiry) applies to sources attacking class A | **Fixed** | Class A servers on their own policy + `AIA-Inbound-Web-ClassA` sensor (block request, no quarantine); class A source blocks only via the human-release address-group `[R]` or by hand; class A addresses exempt as sources. New quarantine prerequisites: exemptions verified, real attacker source visible (no CDN/LB/NAT in front, else quarantine stays off), class A routed, expiry tested |
| F6 | Two secret-only requests miss 03c High (`Cmd COUNT >= 2` needed command content) | **Fixed** | One corroboration set `<WEBREQ>` = `<SECRETREQ> OR <CMDREQ>` (one IIS event = one request, counted once), ≥ 2 per `srcIpAddr` in a sliding 1800 s; 03c needs ≥ 1 secret, 05 High ≥ 1 command; single-rule fallback documented. Testlab atk14 (secret + command → both High) |
| F7 | Any encoded alnum next to a CODE token = exec evidence → High + block | **Fixed** | `ENCALNUM` removed from `<CMDREQ>` and 05e1; new `AIA-05x Hunt` report; such requests stay at the 08w shape alert (Medium). atk12 still High via its plain-token requests |

Cross-cutting round-2 rules applied beyond the findings:

| Rule | Change |
|---|---|
| Host High needs worker lineage | 04b: `<LINEAGE>` (worker parent or app-pool identity), web-root destination, `<DEPLOYPATH>` exclusion; FileCreate branch needs the app-pool `user`. 03b: 4104 block must follow a worker-lineage shell on the host (procId match where parsed). Testlab bn14 (admin certutil / FromBase64 / MachineKeySection script) quiet |
| Confidence + evidence carried | rule sets split `AIA-High-Endpoint` / `AIA-High-Web` / `AIA-Medium` / `AIA-Low` / `AIA-Block`; only endpoint High may feed EDR containment; Conventions list each rule's evidence class |
| Class A Medium pages | `AIA-NP-A-Medium` pages in every mode (to be tested before promotion) |
| AIA-09 sequence | the follow-up 200 must come after the 50 distinct 4xx paths (`FOLLOWED_BY`); an earlier page visit never counts (testlab bn16) |
| Score | `06w` added to the Medium sub-patterns (`M`, `M7`) |

Test lab notes: atk02's ACCEPTED reason for `emu:fortisiem` AIA-05 still cites "05b needs COUNT
>= 3"; the miss is now because 05b is hunting-only (base64 never alerts on FortiSIEM). Remaining limits: no URL /
base64 decode; AIA-09 cadence; 07c distinct paths (atk04 accepted); the TAMPER `sc create … binPath= ProgramData`
command clause stays (a worker/any process creating such a service right after an endpoint High anchor).

**AIA-01 test notes** (run in Audit on a lab host from a child of the web worker - since review 3 the app-pool identity alone is not lineage - then check the incident list):
- must fire: `cmd.exe /c echo 5f1c9a2e & whoami & echo 5f1c9a2e`
- must NOT fire: `cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe" in.docx out.pdf & echo Done`

The full vector list (12 attack, 7 benign, plus 6 mixed-case attack and 3 mixed-case benign since review 1) is checked against this file's `MARKER` line by
`../../testlab/aia01_marker_check.py`.

**Not expressible in FortiSIEM** (approximated, or left to LogScale / the analyzer):
- Median gaps: AIA-07 and `AIA-T` use "≥ 5 in 15 s" (a mean-rate test); a bursty sender with a slow median also fires.
- "Tempo not added to AIA-07 alone" is done by rule combination (`M7`), not arithmetic; the score report applies it by
  hand. 07a/07b/07c are separate rule names for one behaviour, so 30a/60c can over-count by 20.
- AIA-09's 80 % 4xx ratio (fixed-count stand-in: < 13 non-4xx next to ≥ 50 distinct 4xx) and low-variance gaps
  (not expressible); so FortiSIEM AIA-09 is notify-only and marked approximate in the score report.
- URL decoding: no decode function in a rule filter **[ASSUMPTION]**; `+` / `%20` spaces and encoded `<%` are
  matched. Since review 2 an encoded letter/digit (`ENCALNUM`) is **not** exec evidence (hunting report 05x);
  exec / secret tokens spelled only with encoded letters are not seen by 03c / 05 (08w still sees the shape).
- Base64 decoding: none, so a base64-looking `p` / `cmd` value is a hunting signal only (05b Hunt, FortiGate
  `AIA.WebShell.ParamB64` log-only); the EDR or a decoding platform confirms the shell.
- Distinct *stages* (AIA-02) are ten rules (one per stage triple); distinct *builds* (07c) are distinct paths unless
  the parser extracts the build into its own attribute.
- AIA-11o blocks a **destination**: the built-in FortiOS block script acts on `srcIpAddr`; a "Block Destination IP"
  script is an **[ASSUMPTION]**, otherwise the block is manual (`aia_response_fortisiem.md` § 2).
- 7-day expiry on address-group blocks: not native, so **FortiSIEM automatic blocking ships disabled for B–D**; the
  IPS quarantine (native expiry) is the automatic block.

## Changes 2026-12-12 (review 3)

Third offline review of `fortinet/fortisiem/` (six findings, FS1-FS6 in report order) plus the DEPLOY finding on the
FortiGate quarantine (D1, as it applies to `../fortigate/fortigate_t0.md`) and the pack-wide round-3 classes (`../../docs/SPEC.md`). Each
finding was re-verified against the file. **7 fixed, 0 rejected.** Test lab: `emu:fortisiem` updated (RULE_TEXT drift
0; every emulation lists its production `RULES`; alerts carry `rule` and `block_ok`); new
`../../testlab/action_model/fortisiem.yaml` models the configured `[R]` / `[D]` and IPS-quarantine actions.

| # | Finding (file) | Disposition | What changed / why |
|---|---|---|---|
| FS1 | App-pool identity treated as worker lineage (`<APPPOOL>` in 01, 02, 03a, `<LINEAGE>`, 04b FileCreate) | **Fixed** | `<LINEAGE>` = worker parent (or grandparent image where the parser has it); grandchildren only through a process-ID join to a worker shell (`<LINEAGE-JOIN>`, `AIA-01g`, `04b2`). Identity-only matches = `AIA-LIN Hunt` report (no incident, no action). Testlab bn17 (tasks under `NETWORK SERVICE` / app-pool identity, no worker) now quiet; it fired 01/02/03a/04b before |
| FS2 | 03b script-block join host-only (procId optional) | **Fixed** | `Host.procId = Script.procId` required, inside the shell's 120 s; without the 4104 process ID 03b is not built (`AIA-03b Hunt` only). Testlab bn18 (admin MachineKeySection script 40 s after an unrelated worker shell) quiet |
| FS3 | No-exclude-list fallback acts while the last daily conflict report was empty | **Fixed** | Exclusivity is evaluated by the policy's Affected Items when the incident is created (action time); without exclude support no policy carries `[R]` / `[D]` / a containment trigger in any mode. The report stays as hygiene only |
| FS4 + D1 | IPS quarantine gated only on class A; a C+D destination behind the promoted sensor is quarantined 7 d | **Fixed** | Only one policy carries the quarantining sensor: WAN → `AIA-QZ-Dest` (positive single-class B/C/D servers, checked when added; removed before any class change; daily cross-check stops quarantine on a mismatch). Class A, untagged, ambiguous and conflicted destinations sit behind `AIA-Inbound-Web-LogOnly`. Promotion needs a C+D conflict replay with an empty Quarantine Monitor (DEPLOY checklist). Testlab atk20 |
| FS5 | Block eligibility = negative group checks only (multicast, reserved, documentation … pass) | **Fixed** | `<PUBLIC>` added to `<BLOCKABLE>`: `srcIpAddr` present, one address literal, outside `AIA-Non-Public` (every IANA special-purpose range, IPv4 and IPv6); eligibility defaults to false (only `[block]` copies, now grouped by `srcIpAddr, hostName`). `AIA-Non-Public` also in the IPS exempt list. Testlab atk21 (240.0.0.7) |
| FS6 | Inbound AIA-11 (Low) in `AIA-Block` | **Fixed** | Removed; inbound 11 and 11n are never blockable. AIA-11o `[D]` only through the new `AIA-11o [block]` copy (`<PUBLIC>` on `destIpAddr`, not internal / proxy / allowlisted, one destination per incident) and the class-exclusive policies: class A → `AIA-Block-Hold`, B-D → verified expiring mechanism, conflict → notify |
| — | Class A lifecycle, expiry from evidence (classes 4, 5) | **Fixed** | Class A `[R]` / `[D]` only into `AIA-Block-Hold` (deny policy, human Unblock), never the IPS quarantine or banned-IP list. B-D expiry must count 7 d from the incident's newest event; the verification replays a 6-day-old and an 8-day-old event (else B-D stays off). The IPS quarantine starts at the live hit |

Cross-cutting round-3 checks with no defect on FortiSIEM:
- **AIA-06 anchor** already an incident of the full rule (AIA-04a's web-root / `<APPWRITE>` / `<DEPLOYID>` /
  Temporary-ASP.NET exclusions included); text made explicit. `AIA-06s` (no anchor) is now **Medium** (was High
  without an anchor) and joins the AIA-Medium set and the score `M` / `M7` patterns.
- **AIA-09** `FOLLOWED_BY` already needs the 50th distinct 4xx path before the 200 (testlab bn19: 404, 200, 49 × 404
  = no AIA-09); wording now says "after the sweep has completed".
- **Corroboration windows** (03c / 05 High) are sliding 1800 s per source; each incident is one window.
- **AIA-02** stays a sliding 120 s (testlab atk24 fires, atk25 0/119/121 s does not).

## Prerequisites

- **IIS W3C logs** from every web server (FortiSIEM agent or syslog), with `c-ip`, `cs-uri-stem`, `cs-uri-query`,
  `sc-status` and `cs(User-Agent)`. Add **custom fields** for `X-C` / `X-Cmd` request headers if you want AIA-05a.
  Without IIS logs, AIA-03c, 05, 07a/c, 08w, 09, 10 and 13 return nothing, and **that doesn't mean you're safe**.
- **Sysmon** (events 1, 6, 11, 22) or **Security 4688 with command-line auditing** on servers via the FortiSIEM agent.
- **PowerShell script-block logging** (4104) for AIA-03b. **System 7045** and **Defender operational** logs for
  AIA-06 / 08.
- **FortiGate** traffic + IPS logs (PAN threat logs work too), and **inbound SSL inspection** for the T0 signatures.
- **FortiEDR** (optional): its scheduled step queries (`../fortiedr/`) reach FortiSIEM as security events over syslog and
  feed `AIA-SEQ` through the `AIA-SEQ-e<STEP>` step rules (2026-12-13); its own Collector-Group playbooks provide
  isolation (`../fortiedr/README.md` § 4-5).
- A FortiSIEM credential for the FortiGate (HTTPS + API token), for remediation.

## Deployment

1. Build the CMDB groups and Resources groups (`aia_response_fortisiem.md` § 1). Fill `AIA-Allowlist` **first**.
2. Load the FortiGate custom signatures and the `AIA-Inbound-Web` sensor in its **Audit** form (pass + log, no
   quarantine: `../fortigate/fortigate_t0.md`).
3. Build the rules (`aia_rules_fortisiem.md`): paste the filters and set aggregate / group-by / window / incident
   attributes. Run each filter in **Analytics → Search** over 7 days first. An empty result on a source you don't
   collect isn't a pass.
4. Create the Notification Policies with **email only** (Audit).
5. Set up the remediation credential and test **block** and **unblock** against a documentation-range IP
   (`192.0.2.10`) from a test incident.
6. Schedule the digest and score reports.
7. Export the finished rules (RESOURCES → Rules → Export) and keep the XML with your change record.

## Rollout modes (one switch: remediation on or off)

| Mode | FortiSIEM | FortiGate |
|---|---|---|
| **Audit** (about 2 weeks) | rules + email policies only | Audit sensor: pass + log, **no quarantine** |
| **Contain-light** | **Block Source IP** on the class A High / Medium policies if wanted; on B–D only once an expiring block mechanism is verified (`aia_response_fortisiem.md` § 2) | promotion: rate signatures **block + quarantine attacker 7 d** on the WAN → `AIA-QZ-Dest` policy only (verified single-class B/C/D; class A, untagged and conflicted destinations stay log-only); vendor CVE entry drops the request; single-hit signatures stay log-only |
| **Full** | same (FortiSIEM can't isolate hosts). Isolation for C/D/E is switched on in the EDR (Falcon Fusion / Defender / FortiEDR), on EDR evidence only, never for A/B or a web-only incident | same |

## Notifications: native only

FortiSIEM **Notification Policy** actions only: email / SMS, SNMP trap, syslog where offered, plus the built-in
remediation script. No *HTTP(S) XML* posts, Kafka, or integration scripts. Routing is by rule name (confidence) ×
CMDB group (asset class), per the SPEC. Low-confidence results arrive as a daily scheduled-report digest.

## Limits (not achievable natively)

- **Review 11 residual risk:** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

- **IP blocks need a validated `srcIpAddr` in the incident.** Only the `… [block]` copies (`<BLOCKABLE>`: a public unicast address (`<PUBLIC>`, review 3), not internal,
  not a proxy / LB / NAT, not a proxied site, not allowlisted; one source per incident) carry `[R]`; the remediation
  script itself validates nothing. Process-only rules (01, 02, 03a/b, 04, 06, 08) know the host, not
  the attacker IP. The block comes from the paired IIS / IPS rule (03c, 05, 07, 08w; not the approximate 09) or from the analyst. AIA-11o blocks its
  `destIpAddr` (the listed host), never the server.
- **7-day expiry** on an address-group block isn't native, so B–D automatic blocking from FortiSIEM is off by default;
  the IPS quarantine expiry is the automatic, expiring block. A weekly review is hygiene, not an expiry.
- **Exact score arithmetic and "median gap"** aren't expressible in a rule. Rule combinations and count-per-window
  approximate them. The report gives exact numbers for triage.
- **Host isolation** isn't a FortiSIEM action.

## Undo

| Action | Undo |
|---|---|
| FortiGate address block | Incident → Actions → Remediate Incident → **Unblock** script, or remove the address from the group. Add it to `AIA-Allowlist` if it was a false positive |
| IPS quarantine | Quarantine Monitor → delete, or wait for the 7-day expiry |
| Any release by a person | also add the address to `AIA-Released` (release watermark: the `[block]` copies exclude it, so old evidence never re-blocks it) |
| Mode (to Audit) | remove the remediation action from the policies, set the sensor entries back to pass, **and revoke every existing AIA quarantine / block-group member** (`aia_response_fortisiem.md` § 7, exported first) |
| Noisy rule | deactivate the rule, or add `NOT` clauses. Clear its incidents with a reason |

Nothing in this pack deletes files, disables accounts, or wipes hosts.

**Status:** authored content, not tuned rules. Report errors or false positives to notifications@cccsecuritycenter.org.

## Changes 2026-12-12 (review 4)

| # | Finding | Disposition |
|---|---|---|
| F1 | IPS High counts log rows; the prefix matched `HeaderCmd` and `HeaderCmd.Rate` | **FIXED**: `attackName = "AIA.WebShell.HeaderCmd"` exactly; `AIA-05a-ips2 High` = `COUNT(DISTINCT ipsSessionId) >= 2` (no session attribute = not built, stays Medium). Same class: `AIA-07b` counts the one signature `AIA.Exploit.NemesIIS.Shape` (the old filter also matched `AIA.Exploit.Tempo` and vendor signatures); `../fortigate/fortigate_t0.md` adds a one-request / two-headers Audit test for the `.Rate` signature |
| F2 | PID join without lifetime (PID reuse) | **FIXED**: `<LINEAGE-JOIN>` and 04b2 join on the Sysmon **ProcessGuid**; 4688-only = not built; the 4104 script-block join (03b) is the hunting report `AIA-03b Hunt` (a 4104 event has only a PID; the termination boundary is not expressible) |
| F3 | 04b2 certutil without a decode operation | **FIXED**: the joined certutil must carry `-decode` / `-decodehex`, deployment paths and `<APPWRITE>` excluded |
| class | Worker identity | 04a writers = `<WEBWORKER_PAGE>` (no java): Sysmon 11 has no command line to verify a Tomcat JVM; java page writes = `AIA-04j Hunt` |
| class | Per-rule actions | `aia_response_fortisiem.md` § 3 has a per-rule action table (one row per `[block]` copy), which the test lab binds each action-model entry to |
| class | AIA-09 at completion | Checked: `( Probe AND NOT Ok ) FOLLOWED_BY Hit` needs the sweep before the hit and counts `Ok` over the whole window (stricter); notify-only approximation. No change |

## Changes 2026-12-12 (review 5)

| # | Finding | Disposition |
|---|---|---|
| F1 | Switching to Audit left existing FortiGate quarantines and address-group blocks active | **FIXED**: `aia_response_fortisiem.md` § 7 Audit transition (export `AIA-Active-Blocks`, sensor to pass, remove `[R]` / `[D]`, clear every listed AIA quarantine and block-group member, re-check empty); `../fortigate/fortigate_t0.md` "Audit transition"; DEPLOY test |
| F2 | A quarantine outlived the classification that authorised it (server removed from `AIA-QZ-Dest`, existing 7-day quarantines kept) | **FIXED**: blocks keep their association (address-object comment with incident + targets + evidence time; IPS quarantines via the IPS logs in `AIA-Active-Blocks`), and every class / inventory / `AIA-QZ-Dest` change runs the § 7 revalidation, which clears blocks without an eligible target |
| F3 | `<PUBLIC>` regex accepted `999.1.1.1` and malformed colon strings | **FIXED**: strict dotted-quad grammar (octets 0-255, no leading zeros) = the IPv4 parse; IPv6 cannot be parsed / classified in a rule, so it is never blockable (notify only) |
| F4 | Build enumeration counted distinct query / stem strings | **FIXED**: 07c / 07d count `COUNT(DISTINCT aspnetBuild)` (parser capture of the build); without the parser attribute only notify-only `-s` forms are built, no `[block]` copy. Test lab bn23 (and atk04's FortiSIEM acceptance is no longer needed) |
| class | Release watermark | New group `AIA-Released`, excluded by every `[block]` copy: a released address stays notify-only (FortiSIEM cannot compare event and release times) |
| class | Alias resolution / expiry per behaviour | Checked: a `[block]` incident is grouped by `srcIpAddr, hostName`, where `hostName` is the reporting server (not the client's Host header) and the CMDB device carries its name and every IP together; each `[block]` copy is one behaviour, so its expiry (`lastSeenTime`) is that behaviour's own. No change |

## Changes 2026-12-12 (review 6)

| # | Finding | Disposition |
|---|---|---|
| F1 | `<HDRCMD>` searched the whole raw IIS line (`rawEventMsg`): a search query or user agent with ` whoami` on a script page fired 05a1, its `[block]` copy and (twice) the corroborated 05 High | **FIXED**: 05a1 and `<CMDREQ>` match `httpCmdHeader` only - a custom-parser attribute holding the **value** of the logged `cs(X-C)` / `cs(X-Cmd)` / `cs(X-Command)` / `cs(X-Exec)` fields **[ASSUMPTION]** - with command content in that value. Without the attribute, 05a1 is not built and the raw-line form is the hunting report `AIA-05a-raw Hunt` (no incident, no block). Test lab bn24 (pre-fix emulation: 2 alerts) |
| F2 | `AIA-Active-Blocks` listed 7 days of quarantine logs as active: a cleared or expired quarantine stayed "active", so revalidation re-revoked it and the Audit empty-check could never pass | **FIXED**: the logs (`AIA-Quarantine-Evidence`) are intersected with the **current quarantine inventory** read from the FortiGate (`GET /api/v2/monitor/user/banned`, `diagnose user quarantine list` or the Quarantine Monitor export), keeping every target of the address; group members are read from the FortiGate too. Revalidation and the Audit empty-check use the intersection (`aia_response_fortisiem.md` § 7, `../fortigate/fortigate_t0.md`, DEPLOY Phase 2) |
| class | Page-write destination | 04b process branch: `command REGEXP "<DESTPAGE>"` (parsed output destination); 04b2 already proves the destination with the Sysmon 11 write. bn26, atk34 |
| class | Anchor = full predicate | 04a excludes `work\Catalina`; AIA-06 anchors on the 04a **incident**, so it inherits it. bn27 |
| class | Host score | Built from incidents (each AIA-05 / 03c High already corroborated per source); no cross-source corroboration. No change |

## Changes 2026-12-12 (review 7)

| # | Finding | Disposition |
|---|---|---|
| F1 | Web `[block]` copies grouped by `srcIpAddr, hostName`; the class came from the host name alone, so a name in C with its address also in D was blocked by the C policy | **FIXED**: `[block]` copies group by `srcIpAddr, hostName, destIpAddr` and carry `<ONECLASS>` (Conventions): the CMDB memberships of the host name and the destination address, combined, must be exactly one class A-D (both untagged = B); a missing alias or any conflict fails closed (notify only). New nested groups `AIA-Class-All`, `AIA-Class-Not-A..D` (`aia_response_fortisiem.md` § 1). IPS-sourced copies use `destIpAddr`, `AIA-11o [block]` the server `srcIpAddr`. Test lab atk36 (reproduced with a host-name-only class model: block on C; now class X, no block). [ASSUMPTION: `IN Group:` on IP attributes] |
| class | Quoted destination | `<DESTPAGE>` quote-aware (`"` written `\x22` as in MARKER). bn29 |
| class | Command tokens | `<HDRCMD>` / `<CMDPARAM>` whole command token; `q=` dropped from `<CMDPARAM>` (search boxes). bn30, atk35 |


## High = sequence (2026-12-13)

Design decision, SPEC "High = sequence (2026-12-13)" (the single definition; this platform mirrors it).

| Area | What changed | Why / limit |
|---|---|---|
| Step signals | AIA-01/01g (VERIFY), AIA-02v/r/d/x/p/i (VERIFY by whoami, RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR), AIA-04a/04c (WRITE), 04b/04b2 (DECODE), AIA-06 (host-scoped IMPAIR) are **Medium** (severity 6), rule set `AIA-Step`; each incident carries `aiaStep` and `[step=...]` in its title. One event = one step: every step filter carries `NOT <ABOVE:X>` (SPEC precedence KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > RECON > VERIFY) | was High: one marker command or one page write was an EDR containment trigger |
| AIA-02 | the ten three-stage High rules are gone (superseded by AIA-SEQ); one Medium rule per step | three distinct steps in 120 s are inside 60 min |
| AIA-03a = KEY *(history; superseded by review 11: AIA-03a is KEY PROVEN only, `<STEP:KEYPROVEN>` on the aspnet_regiis.exe image; the expression forms are AIA-03e, page only)* | `<STP_KEY>`: MachineKeySection reflection, `.ValidationKey` / `.DecryptionKey`, `GetSection("system.web/machineKey")`, `aspnet_regiis -pd/-pdf/-px`, `findstr` / `Select-String` for the `machineKey` / `connectionStrings` element of a `.config`; **High on its own**. `CREDKEY` (bare `machineKey` / `web.config` substrings) is the hunting report `AIA-03n Hunt`; whole-file `type web.config` is RECON | round-8 finding: `MachineKeyMonitor.exe --health` under the worker matched the bare alternation |
| AIA-06 | Medium IMPAIR step; anchor = any step incident of the host (endpoint or `AIA-SEQ-w*`); `AIA-06w` removed (merged); 06s standalone stays Medium and is not a step | SPEC: AIA-06 folds into the sequence |
| AIA-SEQ (new) | SubPattern `Steps` (step incidents, `COUNT(DISTINCT aiaStep) >= 3`) AND SubPattern `Edr` (≥ 1 endpoint step incident), same `hostName`, 3600 s sliding (design decision 2026-12-13: 60 min, was 1800 s; the AIA-06 IMPAIR anchor stays 1800 s) **[ASSUMPTION]**; severity 9; policy set `AIA-High-Endpoint` (with AIA-03a, the only rules an EDR containment may key on) | FortiSIEM has no host action of its own; isolation stays in the EDR's automation |
| Web steps | `AIA-SEQ-w<STEP>` rules (severity 1, no policy): a code-ran IIS request (200/500) tied to the **reporting device** (`reptDevName`, never the client `Host` header); a command handed to a shell (command header, command parameter, `Process.Start(` / `.Exec(` string) is classified with the host `<STEP:X>` filters, inline code with the in-code tokens (`SECRETW` = KEY, `WS_WRITE` incl. `DownloadFile(` = WRITE, `WS_DLCODE` = DOWNLOAD, `WS_RECON` incl. `MapPath` = RECON, the AIA-08w shape answered 200 = VERIFY; read-back of staged output = no step) | an all-web window never makes AIA-SEQ (the `Edr` sub-pattern) |
| Java lineage | `<LINEAGE>` = `<WEBWORKER_PAGE>` or `<JAVAAPP>` (district list of verified app-server JVM image paths, `^$` = none); a bare `java` / `javaw` parent is no longer lineage | Sysmon 1 has no parent command line (test lab bn31: a reporting service's `java.exe` running `cmd /c type web.config`) |
| Response | `AIA-Step` → notify (A: page) via the Medium policies, never `[R]`, never a containment trigger; AIA-SEQ / AIA-03a → `AIA-High-Endpoint` policies (page / SOC; containment in the EDR, Full mode, C/D/E only); IP blocks unchanged on the web `[block]` copies | SPEC matrix: Medium = notify / page + the validated single-attacker-IP block + T0 prevention |
| Score | H = `^AIA-(0[35]\w*|SEQ) High`, the step signals moved into M / M7 | the score never contains |

**Not expressible natively:** the step precedence is expanded into `NOT <ABOVE:X>` clauses per rule; distinct counting on
a constant incident attribute (`aiaStep`) **[ASSUMPTION]** (fallback without it: AND-ed step sub-patterns per
3-combination, only where grouped `OR` relationships exist); a sliding 60-min window (3600 s; design decision 2026-12-13, was 30 min) **[ASSUMPTION]** (a tumbling one
can split a sequence: review 9 - add the 20 / 40-min shifted 3600-s copies with the exact span check, else that copy is
alert-only; the former 7200-s late-catch copy is withdrawn because it admitted 0 / 35 / 70-min steps); URL decoding of web command values (needs a decoded parser
attribute, else the `+`-spaced form is no web step); verified Java app servers only by image path (`<JAVAAPP>`).
Test lab: `fortisiem_AIA-SEQ.py` (new), `fortisiem_AIA-01/02/03/04/06/SCORE.py` updated; in-process (case-ordered) atk37 reaches
AIA-SEQ on the WriteAllBytes step (+80 s), atk38 at +80 s, atk39 stays Medium, atk40 = AIA-03a High alone,
bn31 quiet. 60-min window: atk41 (0 / 20 / 40 min) High at +2400 s, atk42 (0 / 35 / 70 min) Medium; atk01 / atk04 now
reach AIA-SEQ (+3001.9 s / +2790.2 s).


## Review 9 (2026-12-13)

- **One event = one step:** the FortiEDR variant of AIA-01 carries `NOT <ABOVE:VERIFY>`; AIA-06's Tamper excludes a
  worker-lineage process event a step rule already counts as KEY / PRIVESC / PERSIST (`sc config WinDefend` = PERSIST
  only; atk44).
- **AIA-06 anchors:** the FortiEDR step incidents `AIA-SEQ-e*` anchor AIA-06 at their activity time in the 1800-s window
  (atk49: a FortiEDR VERIFY + a host-scoped driver impairment + RECON = AIA-SEQ High).
- **Window:** the 7200-s late-catch copy is withdrawn (it admitted 0 / 35 / 70 min); tumbling deployments add 20 / 40-min
  shifted 3600-s copies with an exact span check, else that copy is alert-only.
- **Identity / de-dup:** `hostName` = one CMDB device's full name; an ambiguous short reporting-device name never
  resolves (web steps do not count: atk47). One incident per host, notification / remediation on creation only, clear
  no earlier than 3600 s after the last trigger (once per host per rolling 60 min).

## Host kill chain + per-host windows (2026-12-13)

Design decisions A / B and the NETRECON addition (SPEC "Host kill chain + per-host windows (2026-12-13)").

| Area | What changed | Limit / [ASSUMPTION] |
|---|---|---|
| Per-host windows (A) | Every `Time window` row is declared **sliding per host** (or per source + host); the source-keyed web rules now group by the source **and** the logging server: AIA-07a/c/d (`srcIpAddr, hostName`; 07b IPS `srcIpAddr, destIpAddr`), AIA-09 Probe / Ok / Hit (`srcIpAddr, hostName`, same host in the relationship), AIA-05 High and AIA-03c High corroboration (`Any.hostName = Cmd.hostName` / `= Secret.hostName`), 08w (`srcIpAddr, hostName, httpStatusCode`), score rules (`srcIpAddr, hostName`). A source's requests to two servers never add up to a threshold; steps of two hosts never combine (atk52) | FortiSIEM evaluating windows continuously is **[ASSUMPTION]**. **Remaining bucketed construct:** the shifted 20 / 40-min AIA-SEQ copies for tumbling deployments - now `AIA-SEQ-late Medium`, an **ALERT-ONLY APPROXIMATION** (no `AIA-High-Endpoint` routing, never a containment trigger). No `bin` / bucket construct exists elsewhere |
| FINGERPRINT (B) | Fingerprint incidents of a server (`<FPRULES>` = AIA-07a-d, 08, 09, 10, plus 08w answered **500**; 08w answered 200 is the VERIFY marker probe) add the server (`hostName` = IIS reporting device, never the `Host` header; any source IP) to the watch list `AIA-Fingerprinted`, **24 h after the last addition**. New rule `AIA-SEQ-fp High` = watch-listed host + ≥ 2 distinct post-exploit steps + ≥ 1 endpoint step in a sliding 60 min (FINGERPRINT = one step however many probes; never the Edr step; a window ends only at a post-exploit step); routed with AIA-SEQ (`AIA-High-Endpoint`). Test lab atk53 (probes from X, exploit + recon from Y 18 h later): High at the RECON step; atk54 (30 h) and atk55 (one step) Medium; atk01 now completes at +900 s (probes + marker + header-command recon), was +3001.9 s | watch-list expiry and "add to watch list" rule action **[ASSUMPTION]**; the list is checked at the completing step, so it is up to 60 min stricter than "24 h before the first post-exploit step" (can only miss, never promote) |
| NETRECON | New step between WRITE and RECON (`STP_NETRECON` / `STP_NETRIMG`, `<STEP:NETRECON>`; `<ABOVE:RECON>` / `<ABOVE:VERIFY>` include it, so `net group ... /domain` / `nltest` are NETRECON only), new web step rule `AIA-SEQ-wNETRECON`. New **AIA-14** (Medium, `AIA-Step`, notify only, never `[R]` / `[D]`): 14c command under the worker; 14s ≥ 20 distinct internal destinations / 14p ≥ 15 ports on one internal host / 14l ≥ 30 LDAP connections from a child of the worker (Sysmon 3, 300 s, endpoint); 14f FortiGate east-west with the server as the source (≥ 20 destinations / copy 14fp ports, 300 s, network); 14a 4625 / 4771 ≥ 10 distinct accounts from one source host in 600 s (auth). Exemptions: `AIA-NetRecon-Exempt` (scanners, monitoring / backup / management, SCCM / Intune, DCs) + `AIA-Allowlist`. AIA-SEQ counts them (`<NETRULES>`); only 14c/14s/14p/14l are an Edr step (`<EDRNETRULES>`); they also anchor AIA-06. atk56 (encoded PowerShell SMB sweep) High at +139 s, atk57 (NTLM spray against the DC) High at +87 s; bn33 / bn34 quiet | Sysmon 3 `procGuid` for the 14l join, `destIpPort`, 4771 `::ffff:` unwrapping, source-IP → one CMDB device **[ASSUMPTION]** |
| Test lab | `fortisiem_AIA-14.py` (new), `fortisiem_AIA-SEQ.py` (NETRECON, FINGERPRINT, watch list), `_fortisiem.py` (Sysmon 3, 4625 / 4771, NETRECON precedence, evidence class of AIA-14), 02 / 03c / 05 / 06 / 07 / 08w / 09 updated; `window_keys/fortisiem.py` (S13 entries for every acting rule + AIA-SEQ + AIA-14), `named_mutations/fortisiem.py` (17: 24-h lookback, FINGERPRINT once / never Edr, feeder sets, per-host keying of SEQ / 07 / 05 / 03c / 09, NETRECON thresholds / window / exemption / precedence) | |

### FINGERPRINT = targeted probing (2026-12-13)

Design decision (SPEC "FINGERPRINT = targeted probing"): FINGERPRINT counts only for probing
TARGETED at the host - (a) exploit-shaped, or (b) from a source that probed at most `FP_MAX_SERVERS` = 2 servers of the
site. **FortiSIEM implements (a) only:** the `AIA-Fingerprinted` watch list records a host when the probe arrives, before
the source's later breadth is known, and an entry cannot be retracted when the source turns out to sweep 3+ servers - so
(b) here could only promote wrongly (`FP_MAX_SERVERS` not applicable). Feeders now: `<FPRULES>` = `^AIA-(08|SEQ-fx) ` -
the endpoint AIA-08 and the new single-event feeder **`AIA-SEQ-fx`** (`<EXPLOITSHAPE>` = the NemesIIS directive quote and
the inline-code / web-shell markers on `uriStem` / `uriQuery`, not answered 200 and not 500 with exec / secret code; any
source; severity 2, no notification policy, no `[R]`; action: add `hostName` to `AIA-Fingerprinted`) - plus AIA-08w
answered 500. AIA-07a/c/d, 09 and 10 incidents no longer feed the watch list (their own routing and `[block]` logic are
unchanged). Consequence: plain build enumeration from a narrow source is no FINGERPRINT on FortiSIEM / FortiEDR (lab
atk60: Medium here, accepted; High on Sentinel / LogScale). Lab: atk58 (sweeper of 3 servers: Medium), atk59
(exploit-shaped probe of 4 servers: High at the RECON step); named mutations: `<FPRULES>` re-broadened (2),
`EXPLOITSHAPE` broadened to build paths, the code-ran exclusion dropped, (b) claimed. **[ASSUMPTION]** a single-event
rule whose only action is "add to watch list" with no notification policy.

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". `AIA-03a` = **KEY PROVEN**: `<STEP:KEYPROVEN>` = `procName REGEXP "<STP_REGIIS>"`
(the `aspnet_regiis.exe` image, never a command-line string) `AND command REGEXP "<STP_KEYSW>"`, with `( <LINEAGE> OR
<LINEAGE-JOIN> )` - Sysmon carries no grandparent, so `w3wp -> cmd -> aspnet_regiis` needs the ProcessGuid join. It stays in
`AIA-High-Endpoint` (the only stand-alone KEY rule an EDR containment may key on). New `AIA-03e` = **KEY EXPRESSION**
(`<STEP:KEYEXPR>`: the PowerShell key expression, not `<STP_KEYLIT>`): High, rule set **`AIA-High-Page`** (the `AIA-NP-*-High`
policies page / email it), **never** `AIA-High-Endpoint`, never `[R]`. `<STEPRULES>` / `<EDRSTEPRULES>` / the AIA-06 anchor
now name `03[ae]`, so both count as the KEY step of AIA-SEQ. The FortiEDR feeder `AIA-SEQ-eKEY` (from FortiEDR `AIA-03s`)
keeps counting as the KEY step (KEY EXPRESSION, consistent with every platform); the sequence still needs 3 distinct steps
with at least one endpoint step.

## Role hosting = alert only (design decision 2026-12-13)

CMDB group **`AIA-Hosting`** (shared / student web hosting servers; the device also stays in its class group, so
notification routing and severity are unchanged) is excluded from every `AIA-NP-*-Block` policy (`[R]` / `[D]`) and the
optional FortiEDR isolate remediation, and is never in the FortiGate `AIA-QZ-Dest` group (no IPS quarantine, no request
drop): `aia_response_fortisiem.md` § 1 / § 3, `../fortigate/fortigate_t0.md`. Test lab S17.

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).

Review 4: the `[block]` copies also refuse a block **address** in `AIA-Hosting-Addresses` (every address
of every inventory alias of a hosting server, generated by `../../crowdstrike/gen_hosting_keys.py ... aia_hosting_addresses.txt`
with the marker `192.0.0.170/32`); the FortiGate quarantine sensor exempts the same list. No maintained list = no block.
