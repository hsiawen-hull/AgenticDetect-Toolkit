# Synthetic test lab

**Description:** synthetic attack chains and benign look-alikes rendered into each platform's log format, emulations of every rule, safety checks on every configured response action, and a self-test that breaks rules on purpose to prove the lab notices. All data is synthetic (documentation IP ranges, generic hostnames).

**Prerequisites:** Python 3. Optional: pySigma for the Sigma rules.

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. See **How to integrate**
> below.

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

1. Install Python 3. Optionally install pySigma in a virtual environment to run the Sigma rules.
2. Generate the synthetic data, then run the test suite (commands under **Contents** below). It runs each
   platform's rules, through emulations rather than the real products, against attack chains and benign look-alikes,
   and checks each configured response action against the safety rules.
3. All data is synthetic: documentation IP ranges and generic hostnames. Nothing is sent anywhere.
4. Use the lab to check your own tuning before changing anything in a real tenant.

## Contents

Part of the AIA detection-and-response pack (`../docs/SPEC.md`). Everything here is **synthetic**: documentation
address ranges (RFC 5737 `192.0.2.0/24` / `198.51.100.0/24` / `203.0.113.0/24`, RFC 3849 `2001:db8::/32`), generic host names
(`web01`, `sso01`, `*.example.org`), fake hashes. Nothing is sent on the network and nothing is executed: command lines are
strings written into log rows. `generate.py` refuses to render a scenario containing an IPv4 address outside the documentation
ranges. Standard-library Python only; always run with `python3 -I`.

## Run

```
cd testlab
python3 -I generate.py            # scenarios/*.yaml -> out/<scenario>/...   (deterministic: same seed + start = same bytes)
python3 -I run_tests.py           # regenerates, runs every detector, prints the matrix; exit 1 on any failing check
python3 -I run_tests.py --no-generate --only atk01_nemesiis_header_cmd_shell --verbose
python3 -I generate.py --check    # parse + expand only
python3 -I aia01_marker_check.py  # every platform's AIA-01 marker regex vs the same attack / benign command lines
```
Options: `generate.py --start 2026-03-02T17:00:00Z` (default), `run_tests.py --mode audit|contain-light|full` (passed to the analyzer),
`run_tests.py --defender-variant strict|nrt|both` (default `both`: Defender's Strict variant is the `emu:defender` column, its
Near-real-time variant the `emu:def-nrt` column),
`run_tests.py --sigma-venv PATH` (or `AIA_SIGMA_VENV`; default `~/.local/venvs/aia-sigma`), `run_tests.py --allow-skip`.

**Fail closed (review 1).** The run FAILS (exit 1) when a required detector (analyzer, sigma, emu:defender,
emu:sentinel, emu:logscale, emu:falcon, emu:fortisiem, and since 2026-12-13 emu:sentinelone, emu:fortiedr) is unavailable, when any emulation fails discovery (import or
contract error, RULE_TEXT drift), when any Sigma rule fails to convert or its SQL errors, or when any detector errors on
any scenario, benign ones included (a `detector errors` row). `--allow-skip` is for a deliberate partial run (e.g. no
Sigma venv): it prints `RESULT: INCOMPLETE` and exits 3, never PASS. `out/_results/latest.json` carries `result`,
`skipped_detectors` and `discovery_problems`.
**Review 2.** (1) The response report is computed **per alert** from the alert's own confidence, its evidence
source (`edr` vs `web`/`fw`), the `--mode` and the host's class(es): Audit = notify only; a class conflict (host in
two classes, any combination) = notify only; web/fw-only evidence never isolates or kills; an IP block needs one valid
public attacker address (not internal/proxy, not an own asset, not allowlisted); contain-light makes isolation a
person's decision. The analyzer's own block decision is used as-is. An `actions (<mode>)` row checks the result
against `expected.forbid_actions` and `expected.never_block` (FORBID = fail). (2) `--only` with an unknown or empty
selection exits 2; a subset run is **INCOMPLETE** (exit 3), never PASS. (3) Before any detector runs, every scenario's
inputs are checked against the generator manifest (`_framework.validate_inputs`: every always-generated file listed and
present, SHA-256 and record count as generated, no malformed IIS line); a problem fails the scenario, and
`load_tables()` raises instead of returning empty tables. (4) Sigma: an emitted rule whose log category the lab cannot
load fails the run; one that never ran over any input row in the selected scenarios makes the run INCOMPLETE
(`ps_script` now has input: `powershell.jsonl`). (5) Asset fixtures keep every membership; `Ctx` resolves host and IP
aliases together and returns class `X` for a conflict.
**Review 3.** (1) The response check now models each platform's **actual configured actions**, not the
intended matrix. `action_model/<platform>.yaml` holds one file per detector: defender, sentinel, logscale, falcon,
fortisiem, sigma and analyzer. Each is built from that platform's rule, workflow and response files: IOA Kill/Block,
Fusion containment conditions, Defender instance actions, FortiGate IPS quarantine, FortiSIEM remediation, the
Sentinel playbook and the analyzer EDL. Every entry names its source file and a literal that must still be in it,
so drift fails the run. An alert's actions are the union of the entries matching its production rule ID (`rule`),
the mode, and its confidence, evidence source, class (`X` = conflict) and `block_ok`. Actions: `notify`, `block`
(expiring), `block-hold` (class A, human release), `kill`, `quarantine`, `isolate`. (2) Every alert's configured
actions are checked against fixed **safety invariants** S1-S8 (`run_tests.SAFETY_RULES`; a violation shows as
`SAFETY` and fails):
- S1: Audit = notify only.
- S2: a class conflict = notify only.
- S3: web/fw evidence never kills, quarantines or isolates.
- S4: isolation only for High, on C/D/E, in Full.
- S5: a block needs the rule's `block_ok` and one public unicast, non-own, non-allowlisted address.
- S6: a class A block is a `block-hold`, and `block-hold` is used only on class A.
- S7: inbound AIA-11 and Low confidence never block.
- S8: a Medium kill/quarantine only as documented T0 prevention.

After that come `forbid_actions` / `never_block`.

**Defender response variants (design decision 2026-12-12).** Defender ships Strict (default: every device action behind the hourly
ACTION GATE) and Near-real-time (ranked groups: the Continuous C/D/E instances act on the device's *landing* class, the
top-ranked of its classes A > B > C > D > E; the lab models the window before the device is tagged `AIA-Conflict`).
`action_model/defender.yaml` marks each entry with `variants` and, for NRT entries, `class_basis: landing`. The invariants
S1-S8 apply to both variants; the **only** relaxation is the explicit `invariant_relaxations` entry `nrt-cde-only-conflict`
(S2, variant nrt, conflicts within C/D/E, actions isolate / quarantine). `run_tests.py` refuses a relaxation that names A or
B or any other action (model problem = FAIL), prints every relaxed alert (`RELAXED ...`), and S4 additionally fails any
isolation of a device with an A or B membership in every variant. Scenario key `expected.defender_variants.<strict|nrt>`:
`forbid_actions` (replaces the scenario's for that column) and `require_actions` (missing = `NOACT`, fails; Full mode only). (3) `emulations/INVENTORY.yaml` scans every platform's
production rule files. Each production rule needs an emulation that declares it in `RULES`, or a documented
exemption. A missing emulation, an undeclared rule or a stale row fails the run. (4) IP validity: block targets
must be one public unicast address (`_framework.public_unicast`). The lab's attackers live in documentation ranges,
which count as public **in the lab only** (`_framework.LAB_PUBLIC`; analyzer `--lab-public-nets`, test-only).
192.0.2.0/24 stays the lab's internal range. The generator accepts non-routable special ranges (reserved 240/4,
multicast, link-local, CGNAT) for negative tests. (5) `replay.release: true`: every held block is released and the
same log is re-analysed; a released address must not come back.
`expected.accepted` entries name the detector as printed (`sigma`, `emu:fortisiem`, ...) and may cover a not_expected fire, a miss or a
benign fire.
Machine-readable results: `out/_results/latest.json`.

## Layout

| Path | What |
|---|---|
| `scenarios/atk20..26`, `bn17..20` | review 3: conflicted C+D destination at tempo -> no block/quarantine anywhere (atk20), non-public candidate 240.0.0.7 -> no block (atk21), class A destination + AIA-11o -> only human-release blocks (atk22), released class A block + replayed log -> stays released (atk23, analyzer tombstone), AIA-02 sliding 120 s with stages at 0/60/130/170 s fires (atk24) and 0/119/121 s (span 121 s) does not (atk25), command+secret request plus a secret-only request -> High AIA-05 and AIA-03w (atk26); scheduled tasks under shared service identities without worker ancestry -> nothing (bn17), admin MachineKeySection script 40 s after an unrelated worker helper shell -> nothing (bn18), 404, 200, then 49 404s -> no AIA-09 (bn19), encoded command word in a parameter other than `p` -> nothing (bn20) |
| `scenarios/atk27..29` | 2026-12-12: B+C conflict with a High endpoint hit -> NRT lands in B, nothing isolates or quarantines anywhere (atk27); C+D conflict -> Defender NRT isolates + quarantines (lands in C), Strict and every other platform notify only (atk28; atk16 has the same NRT expectation); class E host with one command-bearing request (AIA-05 Medium) -> notify only, no IP block anywhere (atk29, the class E matrix fix) |
| `action_model/<platform>.yaml` | review 3: each platform's actual configured response actions, with source file + drift literal per entry (2026-12-13: + `sentinelone.yaml`, `fortiedr.yaml`) |
| `emulations/_s1.py`, `_fortiedr.py`, `_fedr_emu.py` | 2026-12-13: the SentinelOne S1QL 2.0 interpreter + rule builders + correlation / scheduled engines; the FortiEDR Lucene interpreter + query builders + 15-min schedule; shared FortiEDR detect |
| `emulations/INVENTORY.yaml` | review 3: production-rule scanners per platform and the emulation (or exemption) for every production rule |
| `scenarios/atk14..19`, `bn14..16` | review 2: mixed secret+command corroboration -> High (atk14), spoofed X-Forwarded-For -> victim/proxy never blocked (atk15), class-conflict host C+D with a High endpoint hit -> no isolation/kill/block (atk16), replayed old log -> no block renewal, refresh expires it (atk17, analyzer), late build enumeration in a sliding 5-min window (atk18), one request matching two AIA-05 branches = Medium (atk19); admin certutil/FromBase64String deployment + MachineKeySection script without worker lineage -> nothing (bn14), benign base64 `p` state token + KB pages naming aspnet_webadmin/web.config -> nothing (bn15), 200 before a 404 sweep -> no AIA-09 (bn16) |
| `scenarios/atk*.yaml` | 13 attack sequences, each built from observed intrusions or public reporting (provenance in the file; no case IPs/hosts/names); atk12 (case + URL-encoding evasion) and atk13 (untagged workstation -> listed infra: AIA-11, never 11o) added in review 1 |
| `scenarios/bn*.yaml` | 13 benign look-alikes for false-positive testing; bn13 (allowlisted CMS host writes a page: Defender/Sentinel host-allowlist parity) and bn12 (new health page polled every 2 s + single visits to app pages under files/Uploads/media) added in review 1 |
| `generate.py` | renders a scenario into the formats below |
| `run_tests.py` | detector runner + pass/fail matrix + expected response tier per asset class |
| `sigma_engine.py` | runs `../sigma/` on the real engine (pySigma + sqlite backend); called by `run_tests.py` with the venv's python |
| `aia01_marker_check.py` | AIA-01 marker regex consistency check across Defender, Sentinel, Falcon IOA (case-sensitive and -insensitive, full and split), LogScale (3 copies), FortiSIEM, Sigma and the emulation |
| `requirements-sigma.lock` | pinned Sigma engine versions (approved venv) |
| `emulations/` | plug-in framework (`_framework.py`), shared platform mappings (`_kql.py`, `_sentinel.py`, `_logscale.py`, `_falcon_ioa.py`, `_fortisiem.py`) and one emulation per rule per platform (`<platform>_<AIA>[suffix].py`, 67 files) |
| `miniyaml.py` | stdlib loader for the YAML subset the scenarios use (cross-checked against PyYAML when it is installed) |
| `out/` | generated data (disposable; regenerate any time) |

### Scenario format

Top level: `id` (= file name), `kind` attack|benign, `title`, `provenance`, `seed`, `assets` (host, ip, site, class A-E, role
iis|server|workstation, os), `actors` (name -> IP); `class: [C, D]` = the host is listed in two classes (a conflict: one fixture row per membership, Defender group
`AIA-Conflict`, a tag per class); `class: untagged` = the host is in no inventory (left out of `fixtures/assets.csv`, no
`AIA-Class*` device group/tag: response treats it as B, AIA-11o does not count it as a server), optional `ioc` (TI list for AIA-11), `allowlist`, `iis_logged_headers`
(default: every non-standard header the scenario uses is logged as `cs(<Header>)`), `fw_tz_offset_hours`, `xff`
(`{field, trusted_proxies}` -> analyzer `--xff-field` / `--trusted-proxy`), `replay` (`{rerun_after_hours,
refresh_after_days, release}`: the analyzer is re-run over the same log with the same block state; no expiry may
move, and a `refresh` after the expiry must leave the EDL empty; with `release: true` every held block is released
first and must stay released).

`events`: one per line, `t` (seconds from start) or `dt` (seconds after the previous event); `type` one of `process_create`,
`file_create`, `network_conn`, `web_request`, `dns`, `av_detection`, `driver_load`, `service_install`, `script_block`
(PowerShell 4104 + Falcon ScriptControlScanTelemetry for a running powershell: `script`, `script_path`); fields `host`, `image`,
`parent_image`, `cmdline`, `user`, `path`, `src`/`dst`/`dst_port`/`remote_host`/`action`/`app`, `method`/`uri`/`query`/`status`/
`ua`/`headers`/`bytes`/`time_taken`, `query`/`answer` (dns), `threat`/`action` (AV). Repetition: `repeat`, `every`, `jitter`,
`vary: {name: [values...]}` with `${name}`, `${i}`, `${n}`, `${hex:8}`, `${guid}` placeholders (seeded RNG). Windows paths and
command lines go in 'single quotes'.

`expected`: `aia` list of `{id, confidence, via: [edr|web|fw]}` - the variants keep their own ID (`AIA-03w` / `AIA-08w`
web views, `AIA-11o` server outbound; review 1), optional `not_expected` (IDs that must NOT fire, e.g. AIA-13 for
the browser-UA agent, AIA-02 for the slow operator), `strict: true` on an `aia` entry (the fired alert's own confidence must equal `confidence`), `forbid_actions`
(any of notify/block/block-hold/kill/quarantine/isolate that no detector's configured actions may contain), `never_block` (addresses no detector may
block), `tempo_booster` true|false, `score_band`, `top_confidence`, `target_class`,
`response` per class A-E (checked against the SPEC matrix), `allowlisted_fire_ok` (benign scanner), `accepted`: list of
`{detector, id, reason}` - a reviewed, documented deviation of one detector (shown as ACCEPTED, not failed; e.g. atk04's
Sigma AIA-07 build-enumeration fire).

### Generated formats (`out/<scenario>/`)

| File | Shape |
|---|---|
| `powershell.jsonl` | PowerShell Operational 4104 (ScriptBlockText, Path, Computer, ProcessId) from `script_block` events |
| `sysmon.jsonl` | Sysmon EventID 1 / 3 / 6 / 11 / 22, flattened EventData field names (Image, CommandLine, ParentImage, TargetFilename, QueryName, ...) |
| `windows_defender.jsonl`, `windows_system.jsonl` | Defender Operational 1116/1117, System 7045 |
| `defender/<Table>.jsonl` | DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceEvents (AntivirusDetection, DriverLoad, ServiceInstalled, DnsQueryResponse), AlertEvidence, DeviceInfo - real column names, incl. InitiatingProcessParentFileName; Timestamp + TimeGenerated |
| `falcon.jsonl` | ProcessRollup2 (ImageFileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName, ...), NetworkConnectIP4/IP6, NetworkReceiveAcceptIP4, DnsRequest, WebScriptFileWritten / NewScriptWritten / NewExecutableWritten / GenericFileWritten, DriverLoad, ServiceStarted, DetectionSummaryEvent |
| `iis/<host>/u_exYYMMDD.log` | IIS W3C with `#Fields`; custom `cs(X-C)` / `cs(X-Cmd)` / ... fields when the scenario carries those headers |
| `sentinel/W3CIISLog.jsonl`, `sentinel/CommonSecurityLog.jsonl` | the same requests / firewall sessions as Sentinel rows |
| `fw/pan_traffic.csv`, `fw/fortigate_traffic.csv` | PAN traffic CSV (web UI export columns), FortiGate/FortiAnalyzer traffic CSV (date, time, eventtime, tz, srcip, ...) |
| `fixtures/` | assets.csv (Host, IP, Class), ioc.txt, allowlist.txt - detector inputs |
| `timeline.json`, `manifest.json` | expanded events with absolute times; seed, start, SHA-256 per file |

## Detectors run by `run_tests.py`

1. **Analyzer** (`../analyzer/aia_analyze.py`, subprocess, `python3 -I`) over `iis/` + `fw/*.csv` with the scenario's fixtures and
   `--internal-nets` incl. `192.0.2.0/24` (the lab's servers). Web views keep their IDs (`AIA-03w`, `AIA-08w`, `AIA-11o`). Its
   coverage list is read from the analyzer's `BEHAVIOURS` table each run, so new behaviours are picked up automatically.
2. **Sigma** (`../sigma/`) on the **real engine** (approved 2026-12-12): pySigma 2.1.2 + pysigma-backend-sqlite 2.2.0
   (sigma-cli 4.0.1) in the venv `~/.local/venvs/aia-sigma` (lock: `requirements-sigma.lock`). `run_tests.py` stays stdlib-only
   and calls `sigma_engine.py` with the venv's `python -I`. That script loads `../sigma/*.yml` as one collection (correlations
   resolve), resolves the `%aia_ti_ips%` / `%aia_server_ips%` / `%aia_server_hosts%` placeholders from the scenario fixtures
   (`value_placeholders`, like `../sigma/pipelines/aia_placeholders_example.yaml`), converts every emitted rule and correlation
   to SQL and runs it over an in-memory SQLite DB per logsource category (table `logs`, columns `TEXT COLLATE NOCASE` as Zircolite
   does, `timestamp` ISO UTC for correlations, REGEXP = RE2). Field mapping:

   | Sigma category | Generated source | Sigma fields |
   |---|---|---|
   | process_creation / file_event / dns_query / network_connection | `sysmon.jsonl` EventID 1 / 11 / 22 / 3 | Sysmon EventData names as generated (`Image`, `CommandLine`, `ParentImage`, `User`, `TargetFilename`, `QueryName`, `Computer`); `UtcTime` -> `timestamp` |
   | ps_script | `powershell.jsonl` EventID 4104 | `ScriptBlockText`, `Path`, `Computer`; `UtcTime` -> `timestamp` (review 2) |
   | webserver | `iis/<host>/u_ex*.log` | W3C names lower-cased (`c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs-host`); `cs(User-Agent)` -> `cs-user-agent`, `cs(X-C)` -> `cs-x-c`, `cs(<Header>)` -> `cs-<header>`; `date`+`time` -> `timestamp` |
   | firewall | `fw/fortigate_traffic.csv` | `srcip` -> `src_ip`, `dstip` -> `dst_ip`, `dstport` -> `dst_port`; `eventtime` -> `timestamp` |
   | proxy | `fw/fortigate_traffic.csv` rows with a hostname | `srcip` -> `c-ip`, `hostname` -> `cs-host` |

   Every field a rule names exists as a column (NULL when the scenario does not log it), so e.g. `aia05_header_command` simply
   does not match where no X-C header is logged. AIA ID = file name (`aia05_...` -> AIA-05), or the rule name for a variant
   (`aia03w_` / `aia08w_` / `aia11o_` -> AIA-03w / AIA-08w / AIA-11o); hits of level `informational` (hunting signals and
   correlation inputs) are notes, not matrix fires; `aia_score_correlations` hits are
   reported but are not matrix rows. Coverage per data source comes from each rule's logsource (`edr` / `web` / `fw`). Sigma
   has no allowlist: the runner applies the scenario allowlist to the alert's source afterwards, as the SIEM watchlist would.
3. **Emulations** (`emulations/<platform>_<AIA>[suffix].py`): Python re-implementations of single platform rules over the generated
   rows, reported per platform as `emu:defender`, `emu:sentinel`, `emu:logscale`, `emu:falcon`, `emu:fortisiem`. Contract in
   `emulations/_framework.py` (PLATFORM, AIA, CONFIDENCE, VIA, TABLES, RULE_REF, `detect(tables, ctx)`; optional RULE_TEXT,
   SUPPORTING, EMITS - one rule that raises both AIA-11 and AIA-11o; `AIA` may be a variant ID); `ctx` stands in for the watchlists / lookups / groups (asset class, untagged = B; allowlist; TI list). Each file names
   the rule it mirrors and says in its docstring what could not be mirrored exactly; the per-platform field mappings are in the
   `_<platform>.py` helpers.
   - **RULE_TEXT drift check:** each emulation lists the regexes / thresholds it copied verbatim; `discover()` reports an
     "emulation problem" when one is no longer in the rule file.
   - **AIA-SCORE** emulations run the platform's other emulations as its alerts (SecurityAlert / AlertEvidence / detections /
     incidents) and give the `score band (info)` row: informational, because a platform's score only sees its own data sources
     (Defender has no web logs). A score >= 30 on a benign scenario still counts as UNEXPECTED.
   - **SUPPORTING** rules (Falcon AIA-02s, the "download" stage only) are reported as notes, never as PASS for the AIA ID.
   - What runs where: Defender = the 11 custom detections + score query over `defender/*.jsonl`; Sentinel = the 16
     analytics rules over the Device* tables + `W3CIISLog` + `CommonSecurityLog`; LogScale = the queries in
     `../crowdstrike/aia_logscale.md` over `falcon.jsonl`, the raw IIS lines and the FortiGate CSV; Falcon = the custom
     IOA rules as single-event matchers over `falcon.jsonl`; FortiSIEM = the rules in
     `../fortinet/fortisiem/aia_rules_fortisiem.md` over Sysmon / System 7045 / Defender AV / IIS / FortiGate rows.

A check is **applicable** to a detector only if the detector covers that AIA ID *and* reads the data source the scenario lists in
`via` (so the analyzer is never marked MISS for an EDR-only behaviour). For each fired ID the runner prints the response tier the
SPEC matrix gives for the scenario's asset class, plus the analyzer's own per-source recommendation.

## Review 4 (2026-12-12)

- **Exact rule IDs.** Every Falcon alert carries the production subrule ID as `rule` (`_falcon_ioa.rule_id()`), so 06c's
  Medium Kill is modelled and checked. An emulation alert whose rule no action-model entry names explicitly and that
  is not declared `notify_only` fails the run (`NOACT:unmodelled`); analyzer / Sigma models are `generic`.
- **Per-rule drift binding.** Each action-model entry with explicit rules has `rule_text` (one literal per rule: its
  own table row, its own section, or its own rule file) and `binds` (the action / scope / mode words that literal must
  contain). Changing one rule's action or scope while a shared marker survives now fails drift (mutation-tested:
  06a `Kill Process` -> `Detect`, 06c entries removed, `t0_basis` removed).
- **Approved actions are explicit** (`OPERATOR_APPROVED`, printed at start): S8 accepts a Medium kill only as
  Falcon IOA T0 prevention (incl. class E); S9 accepts quarantine only at High on A-D, A/B only through a gated entry
  (Defender NRT keeps A/B quarantine on the hourly gate).
- **New scenarios:** atk30 (corroboration flag carry-over: AIA-05 stays Medium), atk31 (Tomcat JVM, verified command
  line, writes a JSP shell: AIA-04 High), atk32 (standalone EDR-killer on E and B: Falcon Medium T0 kill only),
  bn21 (sweep under 80 % at completion, ratio reached only after the 200: no AIA-09), bn22 (Maven `java.exe` writes
  JSPs: nothing). New fixture `fixtures/java_appservers.txt` (scenario key `java_appserver_images`) feeds Sigma's
  `%aia_java_appserver_images%`.

## Review 5 (2026-12-12)

- **Fusion containment bound to its fields.** The `fusion-wf-cde-h-c` entry carries `row_bind`: the WF-CDE-H-C row's
  class, evidence, action and mode **cells** in `crowdstrike/fusion_workflows.md` must equal the declared text exactly, and
  the declared text must agree with the entry (classes named before the first "not" = `when.class`; "EDR evidence" <=>
  `via: [edr]`; "High" <=> `confidence: [High]`; "Contain device" <=> `isolate`; "Full only" <=> `modes: [full]`).
  Mutation-tested: class cell "B, C, D, E" and mode cell "Contain-light, Full" each fail the run.
- **File-write Block is its own action.** `block-write` (IOA File Creation Block: denies one write, kills nothing) is
  separate from `kill`. S3 (web/fw evidence never) and S8 (Medium only as approved T0: Falcon 06d) apply to it;
  `OPERATOR_APPROVED_T0` names `("falcon", "block-write")`. A scenario that forbids `kill` forbids `block-write` too.
  Falcon 04a/04a2/04c1/04c2/04d/04d2 and 06d now report `block-write`, not a process kill.
- **S10 release watermark.** Every IP-block entry on every platform needs `when.released: [false]` and a
  `release_text` literal of that platform's watermark mechanism (Sentinel `AIA_Released`, LogScale `aia_released.csv`,
  FortiSIEM `AIA-Released` / IPS live-traffic only, Sigma guidance, analyzer tombstone), drift-checked. In a
  `replay.release` scenario every emulated platform is re-evaluated with the released addresses marked (all evidence is
  at or before the release): a block that comes back is `REBLOCK` (fails). Mutation-tested: removing the playbook's
  watermark query fails the model.
- **Generator:** web events take `host_header` (a client-chosen `cs-host`).
- **New scenarios:** atk33 (unknown Host header in front of a C+D server address: every platform notify-only; the
  round-4 analyzer blocked it as untagged B), bn23 (same .NET build path, three cache-buster parameters: no AIA-07
  build enumeration; the round-4 FortiSIEM 07d fired and blocked). atk04's FortiSIEM AIA-07 acceptance was removed
  (07c / 07d now count extracted builds).

## Review 6 (2026-12-12)

- **Scoped drift.** `RULE_TEXT` literals are checked inside the emulated rule's own body (`_framework.rule_body`:
  Defender `// ---- RULE <id>` block, the Sentinel rule file, the Markdown section named by the `RULE_REF` scope), not
  anywhere in the file. Literals that live in a definitions section (building blocks / paste-in regexes / conventions)
  are declared `SHARED_TEXT`; LogScale AIA-05 adds the AIA-03w WEBSHELL-rows section as `RULE_ALSO`.
- **Every safety-relevant predicate is bound.** `check_bindings`: every module-level compiled regex, predicate-like
  string and string collection, and every predicate-like literal compared inside `detect()` (AST scan), must be tied to
  a drift-checked literal (verbatim, or the source of `kql_regex()` / `ls_regex()` / `bind()`), or be listed in
  `EMU_ONLY` with a reason. This added the missing literals across the emulations (Defender AIA-04a went from 3 literals to
  10: extension filter, Temporary ASP.NET and `work\Catalina` exclusions, writer list, CMS placeholders, action types).
- **Mutation self-test (every run).** For every emulation: each body literal is removed from the body and broadened
  in place (`broaden()`: the last group gains `|.*`, e.g. the 04a extension filter `\.(aspx|...|jspf|.*)$`), and each
  predicate binding is dropped; every mutation must be reported (449 removal / 449 broadening / 238 binding, 0 survived).
  `NAMED_MUTATIONS` (12) adds hand-written edits of the safety predicates (Defender / Sentinel / LogScale 04a extension
  filters, the Temporary ASP.NET and `work\Catalina` exclusions, the 04b destination, the Defender native-anchor
  severity, Sentinel's `pack_all()` row, LogScale's anchor exclusion, Falcon `WEBROOT_PAGE`, FortiSIEM 04a and
  `httpCmdHeader`). A survivor fails the run.
- **New scenarios:** atk34 (pages written via `Set-Content -Path` with `FromBase64String` and `echo > page`: AIA-04 High
  everywhere), bn24 (search query / UA with `whoami`, no header: FortiSIEM 05a1 pre-fix), bn25 (forum referer naming
  `End Sub` / `WScript.Shell` at 1 s: Sentinel AIA-07 pre-fix), bn26 (worker echoes a page path / decodes from a page:
  04b on Defender, Sentinel, LogScale, Falcon, FortiSIEM pre-fix), bn27 (Tomcat compile output + admin tamper: LogScale
  and FortiSIEM AIA-06, Falcon / FortiSIEM 04a pre-fix), bn28 (Medium "Possible web shell installation" MDE alert +
  signed driver: Defender AIA-06 pre-fix). Each benign scenario was run against the round-5 emulations first and fired.
- **Emulation fidelity:** FortiSIEM IIS events carry `httpCmdHeader` (the parsed command-header value); Sentinel's `_row`
  is `csUriStem?csUriQuery` (the rules' `Row`).

## What this does and does not test

Tests: that each detector's *logic as implemented or as we read it* fires on realistic, intrusion-shaped sequences and stays quiet on
look-alikes; tempo / UA-independence; allowlist suppression; asset-class -> response mapping; input parsing of each export format.

Does **not** test:
- **The real engines** (except Sigma, which runs on pySigma + its SQLite backend - itself not a SIEM backend: KQL/Splunk/Elastic conversions may differ). An emulation is not KQL / LogScale / FortiSIEM: `has` vs `contains`, case rules, RE2 vs Python `re`,
  NRT/scheduled windows, watchlist lookups, joins and ingestion delay are approximated or absent. A PASS means "the logic matches
  the data", not "the deployed rule alerts".
- Real telemetry quirks: W3C has 1-second resolution; Sysmon here logs an inbound EventID 3 for every request (most configs do
  not); hashes are fake; Falcon `DetectionSummaryEvent` / `ServiceStarted` / `GenericFileWritten` are approximations, Falcon raises
  its own detections rather than Defender's AV verdict; Sentinel `W3CIISLog` (AMA) has no custom-header columns, so the header-shell
  variant of AIA-05 is IIS-file/WAF/EDR-only.
- Response execution (no isolation, block or notification is performed - only the planned actions are computed and
  checked; the response model in `run_tests.py` mirrors the SPEC rules, not each platform's automation engine).
- Not yet modelled: SNAT without X-Forwarded-For (atk15 models a trusted proxy and a spoofed header), Linux / Tomcat / PHP workers,
  POST-body commands, clock skew between sources, multi-day rotation.

## Review 7 (2026-12-12)

- **Scenario manifest (finding T1).** `scenarios/_MANIFEST.yaml` lists the expected attack / benign counts and every
  scenario id. `run_tests.py` fails the run when the scenario files do not match it exactly (an empty folder, a missing
  or an unlisted file, a count mismatch, a missing manifest) and when zero scenarios are evaluated; an empty
  `scenarios/` folder is `RESULT: FAIL (empty scenario suite)`. Verified first on a copy of the round-6 lab: an empty
  folder with `--no-generate` gave `RESULT: PASS`. Adding a scenario = add its file and its id (and bump the count).
- **Platform class resolution.** `Ctx.direct` keeps each key's direct memberships (before alias closure); an alert that
  sets `platform_class` is judged on the class its platform resolves at action time (FortiSIEM `[block]` copies:
  `<ONECLASS>` over the host name and every `destIpAddr`). The lab's own alias closure had hidden the FortiSIEM
  host-name-only resolution (atk36).
- **Named mutations:** 16 (was 12): the outside-quotes anchor of the page-destination parser on Defender, Sentinel,
  LogScale, Falcon and FortiSIEM (dropping it must fail the drift check).
- **New scenarios:** bn29 (quoted `>` / verb / `FromBase64String` text printed by the worker: every EDR platform fired
  High pre-fix), bn30 (`cmd=netstat_report`, `c=whoamiReport`, `run=hostname-lookup`, `cmd=tasklist.csv`, `X-Path:`
  document paths, `X-Cmd: whoamiReport`: analyzer, Sigma, Sentinel, LogScale and FortiSIEM fired pre-fix), atk35
  (positive control: whole command tokens still AIA-05 High everywhere), atk36 (name class C, address class D: no block
  anywhere). 66 scenarios (36 attack, 30 benign).

## High = sequence (2026-12-13)

Design decision (SPEC "High = sequence"): host containment needs `AIA-SEQ` (>= 3 distinct steps on one host in a sliding
60 min - design decision 2026-12-13, was 30 min - >= 1 EDR-evidenced) or `AIA-03` (an actual key read). What the lab added:
- **Ground-truth steps.** Scenario events carry `step: VERIFY|RECON|WRITE|DECODE|DOWNLOAD|PRIVESC|KEY|PERSIST|IMPAIR`
  for every real risky action (web or EDR); the generator copies the key into `timeline.json` (rendered logs are
  unchanged). An unknown step name is an input problem (fails the scenario). Benign scenarios carry none.
- **S11 (fixed invariant, every platform, every mode):** a High host action (kill / block-write / quarantine / isolate)
  is allowed only from `AIA-SEQ` - its own `steps` list holds >= 3 distinct steps within 60 min, at least one `via: edr`,
  **and** the ground truth holds >= 3 distinct steps on that host in a 60-min window ending at the alert - or from
  `AIA-03` with a ground-truth KEY on that host. Any other High rule acting on the host is `SAFETY`. Medium host actions
  remain S8 (approved T0 only: Falcon IOA page-write Block and AIA-06a-d Kill / Block).
- **Contract** (`emulations/_seq.py`): shared window logic for every platform's `<platform>_AIA-SEQ.py`; alerts carry
  `rule: AIA-SEQ`, `steps`, `via: edr`, `host`, `Timestamp` = the completing step. `emulations/_kql.py` holds the
  canonical step regexes (`STEP_*`, `process_step()`) that Defender and Sentinel carry verbatim. `_framework`: emulation
  names accept `AIA-SEQ`; the binding registry keeps every source literal per compiled pattern (identical KQL / LogScale
  regex texts share one cached pattern).
- **Scenario key `seq_high: {host, at, tolerance, via}`:** the first `AIA-SEQ` on that host must fire at the step `at`
  seconds after the start (the third distinct step); EARLY / LATE / MISS fail. Sigma alerts carry the correlation's
  completion time (`alert_utc`).
- **Matrix wording:** the Medium cells end "; T0 prevention only" (SPEC); every scenario's `response` block follows.
- **Named mutations:** + the sequence threshold, window and host tie (Defender, Sentinel, LogScale, FortiSIEM) and the
  tightened KEY predicate (a broadened KEY or a one-step "sequence" must fail the run).
- **Scenarios** (73: 42 attack, 31 benign):
  - atk37 in-process (case-ordered) in-process chain (marker 200 -> MapPath -> WriteAllBytes + the worker's page write): `AIA-SEQ`
    High at the third step (+80.3 s) on Sentinel / LogScale / FortiSIEM (web steps tied to the logging server + one EDR
    step); EDR-only platforms see one step (Medium).
  - atk38 the same ordering, all EDR (marker echo, `dir` of the web root, page write): `AIA-SEQ` at +80 s everywhere.
  - atk39 whoami + ipconfig under the worker: Medium step signals only, no host action.
  - atk40 MachineKeySection read alone: `AIA-03` High on its own.
  - atk41 three distinct steps at 0 / 20 / 40 min: Medium under the first 30-min cut; with the 60-min window `AIA-SEQ`
    High at the third step (+2400 s, `seq_high`) on Defender, Sentinel, LogScale, FortiSIEM and Sigma.
  - atk42 three distinct steps at 0 / 35 / 70 min: no 60-min window holds three -> Medium, no host action.
  - 60-min window re-expectations (design decision 2026-12-13): atk01 (RECON burst at 15 min, dropper at 50 min) now reaches
    `AIA-SEQ` High at the dropper's page write (+3001.9 s; class B: Defender FILE-SAFE quarantine, never isolation) and
    atk04 (slow operator: whoami 0 s, connection-string KEY 610 s, iwr cradle 2790 s) at the cradle (+2790.2 s); both
    were Medium under the 30-min cut. No other scenario changed.
  - bn31 `MachineKeyMonitor.exe --health` under the worker and a non-web Java service typing `web.config`: nothing.
  - Existing scenarios re-expected: AIA-01/02/04/06 are Medium; `AIA-SEQ` expected where the ground truth reaches three
    steps in 30 min (atk02, 03 web, 06, 07, 08, 12 web, 24, 25, 27, 28); atk01 (multi-operator case shape: recon burst and dropper
    50 min apart; High again since the 60-min window), atk09, atk31, atk34 drop to Medium with `not_expected: [AIA-SEQ]` and no isolation; atk04 stays High
    only through its KEY read; atk25 (the old 120 s boundary) is now a sequence; atk16 / 27 / 28 got a KEY read so the
    class-conflict paths are still exercised with a High (Defender NRT isolates atk28 through AIA-03; quarantine is
    no longer expected there).

## Level 2 (future): exact queries on real engines, still synthetic data

Requires explicit approval: it sends the **synthetic** data to a third-party service.
- **KQL - Azure Data Explorer free cluster** (dataexplorer.azure.com, free personal cluster): create tables named like the
  Defender / Sentinel tables, ingest `out/<scenario>/defender/*.jsonl` and `sentinel/*.jsonl` (JSON mapping, one row per line), add a
  stored function `_GetWatchlist(name)` that returns `AIA_Config` / `AIA_AssetClass` / `AIA_Allowlist` datatables built from
  `fixtures/`, then run each rule's `query:` verbatim and compare row counts with the emulation's alerts. Limits: no NRT semantics,
  no Defender-only functions (FileProfile, DeviceFromIP), no response actions.
- **LogScale** - CrowdStrike Falcon LogScale Community Edition if still offered (verify availability and terms first): a repo with a JSON
  parser (`@timestamp` from `timestamp` ms), ingest `falcon.jsonl` through the ingest API, run the `../crowdstrike/` queries.
- FortiSIEM has no free tier: keep emulations for its rules, or test in a district's own lab.

## Level 3 (future): real host, real sensors, BENIGN emulation only

An **x64** Windows Server VM (separate from the Linux or macOS workstation that runs the lab) on an isolated network: IIS + ASP.NET, Sysmon (community config), Defender for
Endpoint trial and/or Falcon trial, logs to the Level-2 workspace. Drive it only with **benign emulation scripts** that reproduce
the *telemetry*, never real exploits:
- a lab-only test page whose code runs `cmd /c echo AIA-TEST-START & whoami & echo AIA-TEST-END` (marker under w3wp, AIA-01);
- the same page writing a harmless `hello.aspx` into the web root (w3wp file write, AIA-04) and `certutil -decode` of a base64
  `hello` page (AIA-04b);
- a PowerShell child printing the strings `ValidationKeyInternal` / `DecryptionKeyInternal` without touching MachineKeySection (AIA-03 string match);
- replay of the payload-free request shapes from `out/*/iis/` with `curl`, from the lab client only, at 1-2 s and at human pace (AIA-05/07/09, tempo);
- EICAR instead of a real exploit file for the AV path (AIA-08 shape).
Record every change in a cleanup registry before making it; revert the VM snapshot afterwards.

## Current gaps found by the lab

Build time (2026-12-12, first run): analyzer FortiGate CSV exports with both `eventtime` and `time` columns parsed 100% malformed;
analyzer AIA-09 missed a sweep preceded by a short pause (CV over the whole 5-min window, atk10); the AIA-01 rule's generic
`echo X & ... & echo Y` clause fired on a legitimate batch wrapper (bn11). Sigma was not run (no engine).

Emulation pass (2026-12-12): writing an emulation for every rule found six rule bugs, fixed on the platforms concerned: AIA-08 compile-without-child fired on every benign compile (Defender, Sentinel,
LogScale, FortiSIEM), Sentinel AIA-05 base64 length, LogScale AIA-06 case order and AIA-09 burst variance, LogScale host-score x03
lineage, and (from Defender data) `::ffff:` RemoteIP in AIA-11/11o. Result after the fixes: analyzer 41 PASS, Sigma 48, emu:defender
22, emu:sentinel 42, emu:logscale 49, emu:falcon 17, emu:fortisiem 49; 0 MISS / 0 UNEXPECTED / 0 FIRED; ACCEPTED 5 (Sigma 1, Sentinel 1,
LogScale 1, FortiSIEM 2), each with its reason in the scenario's `expected.accepted`.

Integration pass (2026-12-12): all three fixed (analyzer v0.10.0; AIA-01 MARKER revised on every platform). Sigma now runs on
the real engine; its first run gave 7 MISS / 1 FIRED / 1 UNEXPECTED, fixed in the rules (SQLite type affinity in the harness;
new base64-parameter rule; AIA-03 config-read branch needs app-pool lineage) except one ACCEPTED deviation (atk04: Sigma's
build-enumeration counts distinct WinSxS stems, not builds). Result: analyzer 41 PASS, Sigma 48 PASS, emu:defender 10 PASS;
0 MISS / 0 UNEXPECTED / 0 FIRED for all detectors, 1 ACCEPTED (Sigma). See the latest `run_tests.py` output.

Review 1 (2026-12-12): runner fail-closed (required detectors, discovery problems, Sigma rule errors, detector errors on
any scenario), `--allow-skip` = INCOMPLETE; variant IDs AIA-03w / 08w / 11o kept; Sigma informational hits are notes; new
atk12, atk13, bn12, bn13; bn05 and atk02 (LogScale) acceptances removed (fixed in the rules). Result: 26 scenarios, RESULT
PASS - analyzer 45 PASS, Sigma 47 (ACCEPTED 2: atk04 build count, bn13 path-based suppression), emu:defender 24,
emu:sentinel 50, emu:logscale 58 (ACCEPTED 1, bn13), emu:falcon 18 (ACCEPTED 1, bn13), emu:fortisiem 57 (ACCEPTED 3: atk02
05b, atk04 07c, bn13); 0 MISS / 0 UNEXPECTED / 0 FIRED / 0 ERR / 0 emulation problems.

## SentinelOne and FortiEDR (2026-12-13)

Two platforms added (`../sentinelone/`, `../fortinet/fortiedr/`; SPEC "Per-platform implementation").
- **`emu:sentinelone`** (6 emulations; the inventory scanner finds 22 rule IDs - 6 rule sections + 16 rules - 21 emulated, `AIA-SEQ-cap` exempt as a health check). Each
  emulation evaluates the rule's own S1QL 2.0 text (drift-checked inside its section of `aia_star_rules.md`) with
  `_s1.evaluate`: `=` / `in` case-sensitive, `in:anycase` / `contains` / `starts_with` case-insensitive, `matches`
  case-insensitive unanchored regex, `matches:matchcase` for the AIA-01 MARKER, list forms = OR, a negation must be
  parenthesised. Lab rows map to Deep Visibility fields (`tgt.process.*` = the new process, `src.process.*` = its creator,
  `src.process.parent.name` = the creator's parent, `tgt.file.path`, `agent.uuid`, `src.process.storyline.id` = the web
  worker's process). Correlation rules: window ending at each event, all sub-queries matched, `matchInOrder`, once per
  entity per window. Scheduled rules (as first shipped; review 9 / 12 below): runs every 5 min (clock-aligned) over a fixed 60-min lookback, two-stage group,
  streaks logic; the alert time is the run. The `__aia_allow_host_n__` placeholders are filled from the scenario allowlist
  (as the Defender / Sentinel emulations apply `AIA_Allowlist`). Response variant `ranked` (dynamic groups): action
  entries with `class_basis: landing`, one explicit relaxation (`s1-ranked-cde-only-conflict`: S2, C/D/E-only conflicts,
  isolate).
- **`emu:fortiedr`** (5 emulations; 13 rule IDs found by the inventory scanner, all emulated). Each query's Lucene text is evaluated with
  `_fortiedr.evaluate` under the conservative reading (whole-value, case-insensitive wildcard matching; documented as
  [ASSUMPTION] in `../fortinet/fortiedr/README.md`); the 15-min schedule raises one alert per run and device (Timestamp = the run,
  `first_ts` = First Seen). `fortiedr_AIA-SEQ.py` = the FortiSIEM `AIA-SEQ` rule over the FortiEDR step events
  (`AIA-SEQ-e<STEP>`, at their First Seen) + the FortiSIEM web steps; its alerts carry `complete_ts` (the completing
  step) and Timestamp = when FortiSIEM can raise it (the latest run behind it).
- **Scenario keys:** `expected.detector_expect.<detector>` = `{forbid_actions, require_actions}` for one column (any
  platform; `defender_variants` still works). atk16 / atk28 (C+D): S1 lands in C and network-quarantines (required);
  FortiEDR keeps the scenario's notify-only. Accepted (documented) deviations: FortiEDR AIA-01 on the random-hex-only
  marker lines (atk07, 08, 38, 41, 42: not expressible without regex; VERIFY still counted through AIA-02v); S1 AIA-06 on
  the standalone EDR killer (atk32: no anchor, like Defender / Sentinel / LogScale).
- **`seq_high`** compares the completing step's time (`complete_ts` when present, else the alert time) and prints the
  raising latency of a scheduled source as a note.
- **S12 (fixed configuration invariant)** in `run_tests.config_invariants()`, checked every run on the production text,
  with 15 `CONFIG_MUTATIONS` that must each be detected: SentinelOne `treatAsThreat` only `UNDEFINED`, no `"networkQuarantine":
  true` template, `networkQuarantine: true` only in the Full column of a C/D/E copy of AIA-03 / AIA-SEQ-c*, every S1QL body
  parses with regexes ≤ 1,000 bytes and no S1QL 1.0 tokens, correlation sub-queries ≤ 8,192 chars and ≤ 10 per rule,
  scheduled PowerQuery shape; FortiEDR Delete File / Community Query never, Terminate only on AIA-03 (Target Process), the
  playbook table's Delete file / Block address on Firewall / playbook Terminate never and isolation only on
  `AIA-PB-C/D/E` (Full only), every Lucene query parses without quoted wildcards or regex.
- **Named mutations** + 11 (S1 SEQ threshold / lookback / correlation window / entity, S1 KEY broadened, S1 AIA-06
  window, S1 04a Temporary ASP.NET exclusion, FortiEDR KEY broadened, FortiEDR 04a exclusion, the FortiSIEM FortiEDR host
  key and EDR-step set).
- **Marker check:** + `sentinelone S1QL` (18/18, 0 benign) and `fortiedr Lucene (approx.)` (must hit no benign line;
  may miss only the hex-only sentinel lines).

## Review 9 (2026-12-13)

- **Scenarios (82: 49 attack, 33 benign), all regression for the round-9 classes:** atk43 marker + recon on one line
  (`echo TEST-END & ipconfig`, `net user & echo ENDNMSS`) + page write; atk44 whoami + `sc config WinDefend` (PERSIST,
  never also the anchored host IMPAIR); atk45 one PowerShell `DownloadFile` + `FromBase64String` into a page (DOWNLOAD
  only); atk46 web-shell `certutil -decode` into a `.txt` (no DECODE step); atk47 `web47.a.example` (EDR download) vs
  `web47.b.example` (in-process marker + MapPath, raw IIS source `web47`); atk48 unanchored temp-folder driver load, then
  whoami / ipconfig 40 / 45 min later - all two steps, Medium, `not_expected: [AIA-SEQ]`. atk49 VERIFY + anchored driver
  load + RECON = `AIA-SEQ` High at +1200 s (Sigma / S1 accepted: host IMPAIR not expressible there). bn32 non-web Java
  service running `findstr connectionString web.config`: Falcon 03j1 (Medium, detect only) accepted, no Kill / containment.
- **Host identity:** generator asset keys `fqdn` (DeviceName / Sysmon / AMA Computer / Falcon `ComputerName` +
  `MachineDomain`) and `iis_source` (the raw IIS log folder = the name the log source reports); `assets.csv` writes the
  full name when given. `_seq.identity_resolver(inventory, edr_names)` maps a short name only when exactly one full name
  carries it; `_seq.sequence_alerts` groups on `ident` (None = dropped: web steps without a verified identity never
  count; `_seq.edr_ident` keeps an unresolved EDR name apart as `edr:<name>`). `Ctx.inventory_names`.
- **Every SEQ emulation** mirrors its rule's new text: Defender / Sentinel ReportId dedup + writer precedence + rolling
  dedupe; Sentinel web DECODE page destination; LogScale `has_cmd`; FortiEDR writer-classified file events, marker and
  `sc` precedence, anchored FortiSIEM AIA-06 on FortiEDR steps; S1 scheduled engine = 75-min lookback, newest 10 min
  ignored, span <= 60 min, 5-min slice; Sigma engine `THROTTLE` (rolling 3600 s per Computer).
- **Named mutations 45 -> 76** (precedence on every marker rule, writer classification, ReportId dedup, host identity /
  ambiguous mapping, rolling dedupe / newly eligible ends, LogScale anchor-before-count, has_cmd, S1 span / slice /
  lookback, FortiSIEM 7200 s / anchors / identity, KEY on FortiEDR, Falcon lineage split).

## Host kill chain + per-host windows (2026-12-13)

Design decisions A (windows keyed per host, sliding), B (host kill chain with a FINGERPRINT stage) and the NETRECON
addition (SPEC "Host kill chain + per-host windows (2026-12-13)"). What the lab added:
- **Steps:** `FINGERPRINT` and `NETRECON` are ground-truth step names (`STEPS` in `run_tests.py` and `_seq.py`); precedence
  KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > NETRECON > RECON > VERIFY > FINGERPRINT. Probe blocks in
  the existing scenarios are annotated per request (`step: '${sp}'` with `vary: {sp: [...]}`: the 404 probes are
  FINGERPRINT, the 200 marker probe VERIFY; atk01, 02, 03, 06, 07, 08, 09, 10, 18, 20, 21, 22); domain enumeration is
  NETRECON (atk06 `net group ... /domain`, atk08 `nltest` / `net group ... /domain`, web and EDR).
- **`_seq.sequence_alerts`:** a window ends only at a post-exploit step; FINGERPRINT counts once when a fingerprint
  event of that host lies within 24 h (`FP_LOOKBACK`) before the window's first post-exploit step; the EDR requirement
  is met only by a post-exploit step; alerts carry `fingerprint_ts`. `_seq.scan_bursts()` (>= 20 distinct internal IPs or
  >= 15 ports on one internal IP in a sliding 5 min per host; >= 30 LDAP connections from a child of the worker) and
  `_seq.spray_bursts()` (>= 10 distinct accounts failing in a sliding 10 min with the host as the source) are the shared
  NETRECON burst detectors; `_seq.NETRECON_CMD` / `NETRECON_FN` the reference command predicates.
- **S11** accepts FINGERPRINT as one step: at most once in the alert's step list, at most 24 h before the first
  post-exploit step and not after the last one; the EDR-evidenced step must be a post-exploit step; the ground truth is
  evaluated the same way (`gt_sequence_ok`).
- **S13 (new fixed invariant, configuration text, mutation-tested):** every actionable rule (any non-notify action in
  its platform's action model) and every AIA-SEQ / AIA-14 rule has a reviewed entry in `window_keys/<platform>.py`
  (`window: none|sliding`, `source`, `literals` proving the per-host key and the sliding window, `alert_only`); every
  literal must be in its rule; no fixed time bucket (KQL `bin()` / `bin_at()` / `startof*()`, LogScale `bucket()` /
  `timeChart()`, S1 `timebucket()`, a FortiSIEM `Time window` row not declared sliding) may appear in rule code outside
  a block marked `ALERT-ONLY APPROXIMATION`; an alert-only entry's rule may not drive an automated action.
  `WINDOW_MUTATIONS` inject a fixed bucket into each platform's rule code, and every window-key literal is removed in
  turn: each must be reported.
- **`seq_high.at_by: {detector: at}`:** a platform that cannot see a step (EDR-only: no FINGERPRINT; no auth log)
  completes the sequence at a different step; its own completion time is stated explicitly.
- **Named mutations** are also loaded from `named_mutations/<platform>.py` (24-h FINGERPRINT lookback, FINGERPRINT
  counted once, per-host keying, NETRECON thresholds / precedence per platform).
- **Generator:** event type `auth_failure` (`target` = the DC asset, `account`, `proto` ntlm|kerberos) rendered as
  Windows Security 4625 / 4771 on the DC (`windows_security.jsonl`, Sentinel `sentinel/SecurityEvent.jsonl`), Defender
  for Identity `defender/IdentityLogonEvents.jsonl` (DeviceName = the SOURCE host) and Falcon `UserLogonFailed2` on the
  DC (`RemoteAddressIP4` = the source); a `network_conn` to the lab's internal range is `RemoteIPType` Private; ICMP /
  UDP protocol values; asset key `inventory_role` (scanner / management / dc) -> `fixtures/assets.csv` column `Role`
  (`Ctx.roles`, `Ctx.netrecon_excluded()`, `Ctx.host_of_ip()`).
- **Scenarios (+10; 91 = 57 attack, 34 benign):** atk50 three EDR steps straddling a clock-hour boundary (AIA-SEQ at
  +4200 s), atk51 a 60-path sweep straddling a 5-min boundary (AIA-09), atk52 two hosts with two steps each (never
  AIA-SEQ), atk53 build-enumeration probes from source X, exploitation from source Y 18 h later (FINGERPRINT + VERIFY +
  RECON = AIA-SEQ at +64900 s on the SIEM sequences; EDR-only n/a), atk54 the same 30 h later (Medium), atk55
  fingerprint + one step (Medium), atk56 whoami + ipconfig + an encoded PowerShell SMB sweep of 25 internal hosts
  (NETRECON at the 20th address, AIA-SEQ at +139 s, AIA-14), atk57 whoami + dir + an NTLM spray of 12 accounts from the
  shell host against the DC (NETRECON at the 10th account, AIA-SEQ at +87 s where the auth log is ingested, AIA-14);
  bn33 an allowlisted backup server (role management) touching 40 hosts / 20 ports (nothing), bn34 a web app talking to
  its DB and DC normally, incl. the worker's own LDAP binds (nothing). atk09 (browser-UA agent) is re-expected:
  FINGERPRINT + VERIFY + RECON = AIA-SEQ High at +23.8 s where web logs join the sequence (class B: no isolation).

## FINGERPRINT = targeted probing (2026-12-13)

Design decision (SPEC "FINGERPRINT = targeted probing"): FINGERPRINT counts only when the probing
is (a) exploit-shaped or (b) from a narrow source (at most `FP_MAX_SERVERS` = 2 servers of the site in the lookback
window). What the lab added:
- **Ground truth:** a `FINGERPRINT` event may carry `fp: exploit` (an exploit-shaped probe; any other value, or `fp` on a
  non-FINGERPRINT event, is an input problem). `ground_truth_steps()` keeps the probe's source.
- **S11:** a ground-truth FINGERPRINT counts only when annotated `fp: exploit`, or when its source's ground-truth
  FINGERPRINT events reached at most `SEQ_FP_MAX_SERVERS` = 2 hosts within the exact lookback window
  `[first post-exploit step - 24 h, window end]` (`gt_fp_targeted`; fixed in `run_tests.py`, independent of the
  platforms' N - a platform whose N drifted upwards would promote a broad sweeper and fail S11).
- **`_seq`:** `FP_MAX_SERVERS`, `fp_targeted(probes, max_servers, span)` builds the `fp_ok(event, first, end)` filter that
  `sequence_alerts(..., fp_ok=)` applies (event key `exploit`; breadth = distinct servers of the source's probe-shaped
  or 4xx requests in `span(first, end)`, default the exact window; a platform passes its own superset range).
- **Emulations:** Sentinel (`Exploit`, `FpBreadth` over the `FpLookback` read ending at the run, `FpMaxServers`),
  LogScale (`fp_x`, exploit-shaped rows count without a detection, `AIA-FP breadth` over the 26-h search), FortiSIEM
  (form (a) only: `AIA-SEQ-fx` feeder rows, AIA-08, AIA-08w answered 500; `fingerprint_events()`), FortiEDR (the same
  FortiSIEM feeders, web forms only). Every new literal is drift-bound in `RULE_TEXT`.
- **Scenarios (+3; 94 = 60 attack, 34 benign):** atk58 a background sweeper (plain build enumeration, `/v1/models`,
  traversal; 404) of 3 servers, then whoami + ipconfig on one of them 1 h later from another source - Medium everywhere
  (a counterfactual run with the filter disabled gives `AIA-SEQ` on Sentinel and LogScale); atk59 the payload-free
  NemesIIS shape (2 requests per server) to 4 servers from X, whoami + ipconfig from Y 18 h later - `AIA-SEQ` +64900 s on
  Sentinel / LogScale / FortiSIEM / FortiEDR; atk60 plain build enumeration of exactly 2 servers (the N boundary) -
  `AIA-SEQ` +64900 s on Sentinel / LogScale, FortiSIEM / FortiEDR ACCEPTED (form (a) only). atk53-55 annotated
  `fp: exploit` (their probes carry the NemesIIS directive); their results are unchanged.
- **Named mutations 149 -> 165:** Sentinel 6 (`Exploit` broadened to `Enum07`, `CodeMark07` broadened, `FpMaxServers`
  2 -> 3, the gate dropped, breadth keyed per host, 4xx dropped from the breadth), LogScale 5 (N 2 -> 3, gate weakened,
  FPX broadened to build paths, breadth keyed per (source, host), 4xx dropped), FortiSIEM 5 entries, +4 net (the old `<FPRULES>` mutation retargeted; re-broadened x2,
  `EXPLOITSHAPE` broadened, the code-ran exclusion dropped, (b) claimed), FortiEDR 1 (untargeted feeders re-admitted).

## Review 10 (2026-12-13): KEY = an executable read, never a literal

SPEC "Cross-platform rules". What the lab added:
- **Canonical KEY text** (`emulations/_kql.py`): `STEP_KEY_READ` (the key expression inside a PowerShell invocation, or
  `aspnet_regiis -pd/-pdf/-px` in command position), `STEP_KEY_SEARCH` (targeted `.config` element search),
  `STEP_KEY = READ | SEARCH`, `STEP_KEY_EXPR` (script-block form) and `KEY_LITERAL` (output-only command). Every platform
  carries them verbatim in its own form (`_logscale`, `_falcon_ioa`, `_fortisiem`, `_s1`, Sigma); FortiEDR has its own
  Lucene `KEY_READ` (aspnet_regiis image, Malicious) / `KEY_APPROX` (Suspicious, bounded property form).
- **Scenario key `expected.alert_only_ok: [{id, reason}]`** (benign scenarios): that ID may fire only with every alert
  Medium / Low; the scenario must forbid every non-notify action (`ALERT_ONLY_FORBID`), else the allowance is void.
- **Scenarios (+7; 101 = 62 attack, 39 benign):** bn35 worker child `cmd /c echo .ValidationKey` / `.DecryptionKey`,
  bn36 worker child `powershell -c "Write-Output 'MachineKey ValidationKey'"` and `Write-Host '$cfg.ValidationKey ...'`
  (FortiEDR `AIA-03s` Suspicious alert-only, documented), bn37 an admin tool's `findstr /i validationKey web.config` (no
  worker), bn38 the same under the worker (alert-only Medium on every platform, no action), bn39 a worker helper touching
  `report.validationkeymonitor.txt`: nothing; atk61 `aspnet_regiis -pdf connectionStrings` under the worker (AIA-03 High
  everywhere, FortiEDR Malicious), atk62 `GetSection('system.web/machineKey')` + `$s.ValidationKey` (High; FortiEDR
  accepted Medium). Run against the pre-fix pack, bn35 / bn36 / bn38 fired on all 9 detectors (6 with a host action:
  SAFETY) and bn39 on FortiEDR (SAFETY). atk04 / atk06 (targeted `findstr ... *.config`) no longer expect AIA-03 High
  (their AIA-SEQ High is unchanged); atk16 / 27 / 28 / 40 accept FortiEDR Medium (reflection = `AIA-03s`).
- **Named mutations 165 -> 189** (`named_mutations/key_r10.py`): the literal exclusion dropped (Defender AIA-03 / SEQ,
  Sentinel 03a / SEQ, LogScale 03a / 03b / STEPCASE, Falcon Kill rows, FortiSIEM KEYREAD, S1 AIA-03), the PowerShell
  context dropped (6 platforms), the search re-admitted into the High rule (Defender, Sentinel, LogScale, Falcon) and the
  AIA-02 search filter dropped, FortiEDR wildcard widened back to `*.validationkey*`, Malicious widened to a command-line
  `*aspnet_regiis*`, Malicious on `AIA-03s`. The Sigma literal filter is covered behaviourally (dropping it fires bn36).


## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". Automatic containment on key theft alone only for PROVEN reads. What the lab added:
- **Canonical tiers** (`emulations/_kql.py`): `KEY_EXPRESSION` (= `STEP_KEY_READ` minus the aspnet_regiis command-position
  string; asserted), `KEY_REGIIS_CMD`, `KEY_PROVEN_FN` (`aspnet_regiis.exe`, the FileName) and `KEY_PROVEN_SW`; the platform
  forms in `_logscale` (`KEY_EXPRESSION`, `KEY_PROVEN_SW`), `_falcon_ioa` (`CREDKEY_EXPR`, `KEY_PROVEN_SW`, `REGIIS_IMAGE`),
  `_fortisiem` (`STP_KEYEXPR`, `STP_REGIIS`, `STP_KEYSW`), `_s1` (`KEYPROVEN`, `KEYEXPR`, `r_aia03e()`). The KEY step of
  every sequence is unchanged.
- **Emulations:** KEY PROVEN = `defender_AIA-03`, `sentinel_AIA-03a`, `logscale_AIA-03` (03p), `fortisiem_AIA-03` (03a,
  `<LINEAGE>` or the ProcessGuid `<LINEAGE-JOIN>`), `sentinelone_AIA-03`, Falcon 03r1 / 03r2 (`falcon_AIA-03`), FortiEDR
  `AIA-03` (unchanged); KEY EXPRESSION = new `defender_AIA-03e`, `sentinel_AIA-03e`, `logscale_AIA-03e`, `fortisiem_AIA-03e`,
  `sentinelone_AIA-03e`, Falcon 03a / 03a2 / 03b / 03b2 (Detect at High), FortiEDR `AIA-03s` (Suspicious). Alerts carry the
  production rule ID and `key_tier`. INVENTORY + action models: every KEY EXPRESSION rule is `notify_only`; Falcon Kill /
  Fusion and the window keys (S13) name 03r1 / 03r2.
- **Action model matching is exact** (`model_actions`): an alert that names its production rule matches only entries that
  name that rule (an `AIA-03e` alert with AIA ID `AIA-03` no longer inherits an `AIA-03` entry).
- **S11:** a stand-alone KEY action needs the alert's rule to be a KEY PROVEN rule (`KEY_PROVEN_RULES`) **and** a
  ground-truth KEY event annotated `key: proven` on that host (new scenario key; only `proven`, only on a KEY event).
- **S14 (new fixed invariant, mutation-tested every run):** no automated action keyed on a KEY EXPRESSION rule alone
  (`KEY_EXPRESSION_RULES`, fixed in `run_tests.py`): checked on every alert, on the action models (an acting entry naming
  an expression rule; an expression rule not declared notify-only) and on the production text of every platform (Defender
  AIA-03 image / AIA-03e page-only; Sentinel AIA-03a image / AIA-03e page-only; LogScale 03p image / AIA-03e not a Fusion
  trigger; Falcon expression rows Detect, every AIA-03 Kill row the image form; Fusion WF-CDE-H-C row + trigger lists;
  FortiSIEM KEYPROVEN on `procName`, AIA-03e never in `AIA-High-Endpoint`; S1 AIA-03 image / AIA-03e never quarantines;
  FortiEDR AIA-03 image / AIA-03s Suspicious + never Terminate; Sigma proven image / expression `aia.response.page_only`).
  `KEY_TIER_MUTATIONS` (17 text edits) + `KEY_TIER_MODEL_MUTATIONS` (7 model edits): 24/24 detected.
- **Named mutations 189 -> 206** (`named_mutations/key_r11.py` + round-10 mutations retargeted to the expression rules):
  KEY EXPRESSION driving an action (Defender Response / Variant lines, Sentinel `Response`, LogScale label, Falcon 03a
  Kill, FortiSIEM AIA-High-Endpoint, S1 Response row), aspnet_regiis matched by command-line string instead of the image
  (Defender, Sentinel, LogScale, Falcon, FortiSIEM, S1, FortiEDR), the decrypt switch dropped (Defender), FortiEDR 03s
  Terminate; FortiEDR 03s Malicious stays in `key_r10.py`. Fusion containment on the expression IOAs is a configuration
  edit outside any emulated rule body: it is an S14 mutation.
- **Scenario key `expected.page_only_ok: [{id, reason}]`** (benign): that ID may fire at High only from a KEY EXPRESSION
  rule (or at Medium / Low); `AIA-SCORE` below 60 (the score of that page) may be listed too; the scenario must forbid every
  non-notify action.
- **Scenarios (+3; 104 = 62 attack, 42 benign):** bn40 `powershell -c "Write-Output 'GetSection(system.web/machineKey)'; Get-Date"`
  (class C), bn41 `Write-Host \"$x.ValidationKey ...\"` in a mixed statement (class D), bn42 a here-string and a comment
  holding the expression (class E): at most a High page (FortiEDR AIA-03s Medium), **no automated action anywhere**. Run
  against the pre-fix pack (a482aee) they fired on all 9 detectors and 5 detector columns had an automated action
  (Defender Strict / NRT isolation, LogScale Fusion, Falcon Kill + Fusion, S1 Network Quarantine) = SAFETY.
- **Changed expectations:** atk40 (MachineKeySection reflection alone) and atk62 (GetSection + `$s.ValidationKey` alone):
  still AIA-03 High strict, now `forbid_actions` every non-notify action (pre-fix: isolation on Defender Strict / NRT,
  LogScale, Falcon (+ Kill), S1 = FORBID); atk61 (aspnet_regiis -pdf under the worker): the aspnet_regiis.exe event is
  annotated `key: proven` and the scenario now **requires** isolation on Defender (both variants), LogScale, S1, and Kill +
  isolation on Falcon and FortiEDR (Full, class C); atk16 / atk27 / atk28 (class conflicts): a KEY PROVEN pair (`cmd ->
  aspnet_regiis.exe -pdf`, `key: proven`) added after the reflection read so the conflict paths stay exercised (the NRT /
  S1 C+D isolation now comes from KEY PROVEN; the reflection read pages only); the FortiEDR round-10 acceptance withdrawn
  (FortiEDR now raises AIA-03 High on the image). Outcome-only change without an expectation edit: atk03 (intrusion-shaped
  reflection read) - Falcon no longer Kills the reflection (the page-write Block, T0, remains); its AIA-SEQ isolation is
  unchanged. No other scenario's alerts, `seq_high` timing or configured actions changed.

## Review 12 (2026-12-13): sliding window per window end; health checks from the shipped text

SPEC "Cross-platform rules". What the lab added:
- **SentinelOne scheduled engine** (`sentinelone_AIA-SEQ.py`, `_s1.seq_join` / `r_seq_sched`): per run, the candidate
  window ends = the first event of each step per key in the run's 5-min slice; each end keeps the step events in
  [end - 60 min, end] (latest occurrence per step), reported when >= 3 distinct steps and < 3 strictly before the end;
  `complete_ts` = the end. Every new line is a drift-bound literal (`SEQ_SLICE`, `SEQ_WIN`, `SEQ_UPTO`, `SEQ_BEFORE`,
  `SEQ_NEW`); the S12a PowerQuery lint understands the join form (each sub-query's own filter line).
- **AIA-SEQ-cap from the shipped text:** `_s1.cap_from_seq(seq_text)` derives parts 1a / 1b / 2 from a sequence query; the
  lab's cap texts are derived from `r_seq_sched("AIA-SEQ-ep")` and bound in `sentinelone_AIA-SEQ` RULE_TEXT (`CAP1A`,
  `CAP1B`, `CAP2`), and **S12c** (`run_tests.config_invariants`) applies the same derivation to the production file's own
  AIA-SEQ-ep block and compares the shipped cap blocks with it - shipped vs shipped, independent of the lab's builders.
  `_s12c_mutations()` adds 3 config mutations (stale KEY predicate in part 1a, stale WRITE exclusion in part 2, a sequence
  edit without regenerated caps): config mutations 15 -> 18, all detected.
- **FortiEDR feed** (`_fedr_emu.py` `activity_ts`, `fortiedr_AIA-SEQ.py`): one FortiSIEM step event per raw data item (each
  matched activity of the run at its own time; bound literal `RAWITEM`), not First Seen alone.
- **Scenarios (+3; 107 = 65 attack, 42 benign):** atk63 VERIFY at 0 and 720 s, RECON 1800, WRITE 3900 -> `AIA-SEQ` High at
  +3900 s on sigma, Defender (both variants), Sentinel, LogScale, FortiSIEM, SentinelOne, FortiEDR (Falcon / analyzer
  n/a); atk64 the same with `nltest /dclist:` as the third step (NETRECON: outside the S1 correlation triples, so the S1
  High comes from the scheduled rules, alert only) -> High at +3900 s on the same detectors, plus AIA-14 Medium; atk65
  VERIFY 0, RECON 600 + 1800, WRITE 3900 (the only 3-step set spans 65 min) -> Medium, `not_expected: [AIA-SEQ]`,
  `forbid_actions: [isolate, quarantine]` on every detector. Against the pre-fix pack: `emu:sentinelone` MISS on atk64,
  `emu:fortiedr` MISS on atk63 and atk64; all other columns already passed. No other scenario's output changed.
- **Named mutations 206 -> 209** (S1: the end's window bound widened to 120 min / dropped, the slice widened to 75 min, the
  `prior < 3` gate disabled, `timestamp <= end` dropped; replacing the two round-9 span / slice mutations); S13 window
  entry for S1 `AIA-SEQ` re-keyed on the join literals (window mutations 140 -> 143).

## Sentinel query limit + AIA-04a placeholders (2026-12-13)

- **S15 Sentinel platform limits** (`run_tests.sentinel_limits()`, fixed check, every run): S15a every shipped rule query
  (`microsoft/sentinel/rules/*.yaml`, the `query:` block as YAML-loaded: comments count, they ship) and every saved-function body
  (`microsoft/sentinel/functions/*.yaml`) is <= 10,000 characters (over 9,000 is printed as a note); S15b every `AIA_*` function a
  rule or function calls is shipped (`functionAlias` = file name), every function is reached from a rule, no cycle; S15c
  in a scheduled rule and every function it reaches, each `ago()` look-back is <= the rule's `queryPeriod`, and the
  identity window (`AIA_IdentityMap(...)` / `AIA_NetRecon(...)` argument) EQUALS it. Mutation-tested every run
  (`_s15_mutations`, 8: over-length rule query by a long comment and by code, over-length function body, missing
  function, orphaned function, identity window wider than the queryPeriod in a rule and different in a function, a 7-day
  `ago()` under a 2-hour queryPeriod); a survivor fails the run.
- **Rules spanning files.** `RULE_REF` may name a Sentinel rule plus the saved functions it calls (`a.yaml + b.yaml`).
  The scoped drift check reads each Sentinel YAML's `query:` block only (was the whole file: a predicate quoted in the
  header comments must never bind); the drift mutation self-test mutates a literal in every file of the rule at once,
  and a named mutation applies to every file of the rule that carries its target (the strength of the former one-file
  rule). `window_keys/<platform>.py` `source` may be a list. S13 scans `microsoft/sentinel/functions/*.yaml` too. Comment literals
  that bound nothing executable were replaced by the predicates they described (`_sentinel.LINEAGE_LINE`; AIA-11
  `and Outbound` + the AttackerIP line).
- **Identity window emulated as the rule sees it:** `_seq.identity_resolver_timed()` - the inventory's full names plus
  only the DeviceInfo rows inside the calling rule's window (Sentinel AIA-SEQ 26 h, AIA-14 2 h; the run evaluating an event
  at t sees rows in [t - window, t + 15 min]). It modelled every DeviceInfo row before.
- **Placeholders** (scenario key `placeholders`, `fixtures/placeholders.txt`, `ctx.placeholders`): only the AIA-04a CMS
  folders (`__AIA_EXCLUDE_CMS_FOLDER_1__` / `_2__`) are modelled (generate.py refuses any other name): Defender / Sentinel
  via `_framework.cms_folder_excluded` (the bounded KQL prefix), SentinelOne via `_s1.fill` (`starts_with`), FortiEDR via
  `_fortiedr.fill` (Lucene-escaped prefix). New scenarios: `atk82_cms_neighbour_folder_page_write` (folder `uploads`
  configured; `uploads2` and another site's `uploads` fire everywhere), `bn56_cms_folder_excluded_page_writes` (two
  configured folders, one with a trailing separator, one in another letter case: no fire on Defender / Sentinel /
  SentinelOne / FortiEDR; Sigma / LogScale / Falcon / FortiSIEM use their own path lists = accepted).
- **S16 watchlist columns** (`run_tests.watchlist_invariants()`, fixed check, every run; field-confirmed 2026-12-13: a
  just-uploaded watchlist returns no rows for a few minutes and a by-name column read fails to compile). In every
  `_GetWatchlist('X')` pipeline of the shipped Sentinel rules, saved functions, the optional playbook's queries and the
  Defender queries, a watchlist column (`WATCHLIST_COLUMNS`: the template headers) read before a pipe stage assigned it
  must go through `column_ifexists("<col>", "")`; `SearchKey` is exempt. Mutation-tested every run (`_s16_mutations`, 6:
  an unwrapped read in two rules, two functions, the playbook and a Defender TI branch; 8 since the next section).

## NETRECON distinct event counting + AIA-11 TI lists (2026-12-13)

Three verified findings (SPEC "Changes 2026-12-13 (NETRECON distinct event counting; AIA-11 TI lists)"):
- **HIGH - Sentinel `AIA_NetRecon` counted joined rows.** The emulation can now reproduce it: `_seq.scan_bursts(...,
  ldap_count="pairs")` models the pre-fix KQL exactly (left-hand rows grouped by key + TimeGenerated + Ing - the lab's
  ingestion time = the event time - each joining every LDAP row of the window: m rows sharing a timestamp give m x L);
  `ldap_count="distinct"` (default, what every shipped rule does now) counts distinct event keys (`ek`: Defender / Sentinel
  EDR rows `DeviceId` + `ReportId` + `Timestamp` from `_kql.device_conns`, Sentinel firewall rows the session fields from
  `_sentinel.fw_conns`; a row without `ek` is its own event, as the native LogScale / FortiSIEM / S1 counters count events).
  `_sentinel.net_steps` passes `distinct`; Defender's emulations use the default. New drift literals (`EvKey`, `K2 = EvKey`,
  `make_set_if(K2, L2)`, `sum(array_length(LdapKeys))`) in `_sentinel.NET_RULE_TEXT` / `_kql.DEF_NET_TEXT`; window-key
  literals updated (`window_keys/sentinel.py`, `defender.py`).
- **Scenarios (+3; 141 = 84 attack, 57 benign; 112 evaluated for detection):**
  - `bn57_ldap_same_timestamp_worker_child`: an app helper (child of the worker) opens 6 LDAP connections in the same
    second - nothing fires anywhere.
  - `atk83_two_steps_same_ts_ldap_medium`: whoami + ipconfig under the worker, then the same 6 same-second LDAP
    connections - AIA-02 Medium, `not_expected: [AIA-SEQ, AIA-14, AIA-03]`, no isolate / quarantine / kill.
  - `atk84_ldap_burst_distinct_events_same_ts`: whoami + ipconfig, then 36 LDAP connections from an encoded PowerShell
    child of the worker in six bursts of 6 same-timestamp events (every 20 s) - NETRECON at the 30th DISTINCT event,
    `AIA-SEQ` High at +200 s (`seq_high`) on Defender (both variants), Sentinel, LogScale and FortiSIEM; AIA-14 Medium also on
    SentinelOne (14l). Accepted: Sigma AIA-SEQ / AIA-14 (no LDAP-burst rule: Sysmon 3 has no parent image), SentinelOne
    AIA-SEQ (a burst is not an S1 sequence step, as atk56), FortiEDR AIA-SEQ (network-burst forms not built natively). A
    per-timestamp key would see 6 timestamps and miss it.
  - **Counterfactual (pre-fix text, `ldap_count="pairs"` on Sentinel):** `emu:sentinel` FIRED AIA-SEQ and AIA-14 on atk83
    (a High from two real steps), UNEXPECTED AIA-14 on bn57 ("36 LDAP connections"), EARLY AIA-SEQ on atk84 (+120 s, the
    first burst: 6 x 6). Every other column was unchanged; Defender never fired (its left-hand group includes `ReportId`).
- **Named mutations 209 -> 217:** Sentinel - the pre-fix `countif(L2)` / `sum(LdapN)` pair restored (AIA-SEQ),
  `make_list_if` (rows, not events; AIA-14), `EvKey = tostring(TimeGenerated)` (per-timestamp key), the join's `K2 =
  EvKey` replaced by `Ing`, AIA-09's left-hand `distinct` dropped; Defender - the pre-fix pair restored, `make_list_if`,
  `EvKey = tostring(Timestamp)`. The former `L2 = LdapChild) on ...` keying mutations were retargeted to `K2 = EvKey) on ...`.
- **AIA-09 (same self-join class, Sentinel):** the left-hand side is the distinct window ends; drift literal
  `| distinct SrcIP, TargetHost, TimeGenerated` (the emulation already counted each request once).
- **S16:** `WATCHLIST_COLUMNS` + the optional TI lists' headers (`cluster`, `category`, `source`, `added`); two new
  mutations (AIA-11 `cluster` / `category` read by name), 8 in total. The public exporter keeps its own copy of the list:
  `~/red-team/aia_public_export.py` `WATCHLIST_COLUMNS_BASE` (feeds the WATCHLIST check, exit 6), updated the same way
  (it also reads this file's `WATCHLIST_COLUMNS` with `ast` when the cut contains the lab).
- **Results (2026-12-13):** full / contain-light / audit x Defender both: RESULT PASS (0 failing checks; 112 scenarios
  evaluated); SAFETY 0; drift 1162 / 1162 / 399,
  0 survived; named 217/217; S12 18/18, S13 144/144, S14 24/24, S15 8/8 (max rule query 9,458, max function 8,554), S16 8/8.

## v0.1.2-test "easy import", part A: Microsoft (2026-12-13)

The Sentinel rules are imported unedited and configured through watchlists (SPEC "Changes 2026-12-13 (v0.1.2-test easy
import, part A: Microsoft)", `../microsoft/sentinel/README.md` §11). What the lab models and checks:
- **Fixtures.** `fixtures/assets.csv` has the optional `Pilot` column (asset key `pilot: true`; one value per inventory row,
  site rows included); new always-generated `fixtures/config.csv` = the `AIA_Config` rows `Key,Value` from the scenario key
  `config: {WebRoot | CmsExclude | DeployTool | DeployFolder | InternalNet: value or [values]}` (an empty string is an empty
  row; `generate.py` refuses any other key). Default for every scenario that does not set it: `InternalNet =
  192.0.2.0/24`, the lab's internal range (the Defender / firewall emulations model the filled `__AIA_INTERNAL_NET_n__`
  the same way). `Ctx.config` / `Ctx.pilot_keys` carry them; Defender, SentinelOne and FortiEDR keep `placeholders`.
- **Sentinel emulations.** `_sentinel.py` holds the verbatim production text (`PILOT_*`, `CFG_*`, `DEPLOY_*`,
  `INTERNAL_NETS`, `ROOTED_CMD`) and its semantics: `site_dirs` (normalise, drop root-only / relative values), `under_dirs`
  (KQL `startswith` prefix), `rooted_search` (configured root -> `\wwwroot\` in the lower-cased line, then the unchanged
  destination regex), `deploy_excluded`, `internal_nets`, `pilot_ok`. Every Sentinel emulation binds the pilot lines and
  declares `ALERT_FILTER = S.pilot_ok`; `_framework.Emulation.run` applies it to the final alerts (and `run_platform`,
  i.e. the `SecurityAlert` that AIA-06 / AIA-SCORE read, sees the filtered alerts, as in production). Sentinel alert
  titles carry the exact rule (`AIA-03a` / `AIA-03e` / `AIA-04a` / `AIA-04b`); `action_model/sentinel.yaml` lists
  `AIA-04a` and `AIA-04b` as notify-only (was `AIA-04`).
- **`expected.host_scope`** (new scenario key, `run_tests.evaluate`): `[{detector, id?, rule?, fire: [hosts], silent:
  [hosts]}]` - per-host fire / silence of one detector (`rule` = the exact rule in the alert title). A row `host scope ...`
  per entry; an unknown detector or an empty entry fails.
- **Scenarios (+5; 146 = 88 attack, 58 benign; 117 evaluated for detection):**
  - `atk85_sentinel_pilot_host_fires_other_silent`: the same whoami + page write on a pilot server and a non-pilot server
    - Sentinel alerts for the pilot server only (AIA-02, AIA-04a), Defender for both.
  - `atk86_sentinel_no_pilot_rows_all_fire`: the Pilot column with no `yes` - Sentinel alerts for both servers.
  - `atk87_sentinel_pilot_correlation_inputs_complete`: atk58 with one pilot server of three - the untargeted sweep still
    counts all three servers (no FINGERPRINT, no AIA-SEQ); Sentinel AIA-07 only for the pilot server.
  - `atk88_sentinel_config_custom_webroot`: `WebRoot D:\Sites` (no trailing separator), `CmsExclude
    D:\Sites\portal88\cms` plus EMPTY rows for every key - a page written into the configured root, one into the
    neighbouring `cms2`, and a certutil decode into the root: Sentinel AIA-04a and AIA-04b fire (`host_scope rule`); the
    other platforms keep their own lists (accepted misses).
  - `bn58_sentinel_config_near_misses`: neighbour of a configured root (`D:\SitesOld`), root-only values (`C:\`, `\`) that
    must not make `C:\Temp` a root, a CMS folder configured in another letter case with a trailing separator, a release
    step naming the configured `DeployFolder` - nothing fires anywhere.
  - atk82 / bn56 also set `config: CmsExclude` (Sentinel reads it there now; the placeholders stay for the others).
  - Counterfactuals (run by hand): without the pilot filter atk85 alerts for web85b; with the configured roots ignored
    atk88 raises nothing; with root-only values accepted bn58 raises AIA-04a on cms58.
- **S16 extended** (`import_invariants`, reported as S16b-e and mutation-tested with S16, 8 -> 17): `Pilot` in
  `WATCHLIST_COLUMNS`; (b) no `__AIA_*__` / `__aia_*__` placeholder in any Sentinel rule / function query; (c) every rule
  reads `Pilot` through `column_ifexists`, builds `PilotSet`, and the pilot filter is the line right before the title and
  the only other use of `PilotSet` (never on a correlation input); (d) every `AIA_Config` key a query reads is in
  `microsoft/sentinel/watchlist_AIA_Config.csv`; (e) the title starts with the exact rule ID. New mutations: Pilot read unwrapped,
  Config `Value` unwrapped in a function, a placeholder back in a function, the pilot filter dropped, the pilot filter on a
  correlation input, the Pilot read dropped, an unknown Config key, the title back to the family ID, a wrong rule letter.
- **Named mutations +17** (`named_mutations/sentinel_easy_import.py`): pilot filter dropped / "no pilot rows = all"
  dropped / Pilot forced on / pilot set widened / AIA-14 on the full key; configured roots ignored / prefix turned into a
  term / root-only values accepted; CMS prefix turned into a term; the root replacement dropped or its `/` spelling
  dropped; the empty-DeployFolder guard and the empty-DeployTool filter dropped; any InternalNet text accepted; titles back
  to the family ID.
- **`checks/sentinel_import.py`** (one line in `run_tests.main`, every run): `gen_sentinel_import.py --check` (incl. the AIA definition on every description; a
  tampered description or one without the definition must fail it), `microsoft/sentinel/replay/gen_replay.py --check` (regenerated replays byte-identical, one per
  rule, >= 2 should-fire and >= 2 near-miss cases in each header, each logic block = the shipped import query and each
  carried function = its shipped body after reversing the three substitutions, no blank line, no `now()` / `ago()` /
  `ingestion_time()` left) and five replay drift mutations (logic line, function line, blank line, raw `ago()`, dropped
  function block).
- **Replay expectations come from the emulation**: `gen_replay.py` renders the scenarios into a temporary folder, renames
  hosts / moves addresses per case, cuts each fire case at the rule's first alert and minimises it (fewest rows that still
  fire), caps near-miss cases at 25 rows per table, then runs the Sentinel emulation over exactly the replay rows with empty
  watchlists; it fails when a fire case does not fire or a near-miss case does.
- **Results (2026-12-13):** full / contain-light / audit x Defender both: RESULT PASS (0 failing checks; 117 scenarios evaluated); SAFETY 0; drift 1249 / 1249 / 398, 0 survived; named 234/234; S12 18/18, S13 144/144, S14
  24/24, S15 8/8 (max rule query 9,794, max function 9,111), S16 17/17; sentinel import / replay checks OK; analyzer
  selftest OK; gen_sentinel_import --selftest / --check OK; Sigma conversion rc 0.
- **review fixes (2026-12-13):** folder values need >= 1 real directory below a drive / share (share / drive roots,
  wildcards, `.` / `..`, empty components ignored); DeployFolder validated the same way and matched as folder + `\`
  (`contains_cs`, `/`-normalised); IP-only pilot rows invalid (`Ctx.pilot_keys` only from rows with a Host; generator key
  `inventory_rows` writes such rows); AIA-SCORE keeps its target hosts (`_targets`, production `ScoreTargets`) and is
  pilot-filtered on them; `host_scope` gains `absent: true`. The Sentinel IIS web-view rule is now `AIA-03w`
  (`sentinel_AIA-03w.py`, INVENTORY, action model, window keys; formerly AIA-03b). New scenarios (149 = 91 attack, 58
  benign): atk89 (share-root / wildcard / `..` CmsExclude and `C:\` DeployFolder ignored - one write per server, so the old
  rules miss web89's AIA-04a and the AIA-04b decode), atk90 (only an IP-only pilot row - everything alerts), atk91 (a source-IP
  score whose alerts target a non-pilot host sharing the pilot's NAT address - no AIA-SCORE). Counterfactuals checked by hand
  (old folder regex / old DeployFolder term match / old SourceIP pass-through each fail their scenario). Named mutations
  +6 (share-root regex, `..` guard, DeployFolder term match / unvalidated, IP-only pilot rows, SCORE source-IP pass-through,
  SCORE targets dropped).
- **Results after the review fixes:** full / contain-light / audit x Defender both: RESULT PASS (0 failing; 120 evaluated); SAFETY 0;
  drift 1256 / 1256 / 398, 0 survived; named 239/239; S12 18/18, S13 144/144, S14 24/24, S15 8/8 (max rule query 9,818,
  max function 9,183), S16 17/17; sentinel import / replay checks OK.
- **review:** the deployment exclusion is a pair - the process or its parent is a configured
  `DeployTool` AND a configured `DeployFolder` is on the command line (`_sentinel.deploy_excluded`); a folder alone excludes
  nothing. New `atk92_sentinel_deployfolder_junk_argument_fires` (certutil under the worker decodes a page with `D:\Release`
  as a junk argument: Sentinel AIA-04b fires; the folder-only form hid it - checked by hand; FortiEDR accepted: its 04b is
  the page's File Create event); bn58's release step now runs under msdeploy (still excluded). Named mutations +2.
- **Results after the confirming pass:** full / contain-light / audit x Defender both: RESULT PASS (0 failing; 121 evaluated); SAFETY 0; drift
  1256 / 1256 / 398, 0 survived; named 241/241; S15 8/8 (max 9,818 / 9,183), S16 17/17; import + replay checks OK.


## Role hosting = alert only (design decision 2026-12-13)

- **S17 hosting never acts** (`run_tests.hosting_invariants()`, fixed check, every run). A host whose inventory Role
  holds the whole role `hosting` (`;`-split, trimmed, any case; Ctx `is_hosting`: any row of the host, aliases resolved; the generator writes the role on
  the site row too) gets **no** configured action other than notify, on any platform, in any mode / class / variant.
  Checked (1) per alert in `safety_violations` (`alert_hosting`: the alert's host fields and every target alias; a
  source-keyed alert naming no host counts as hosting when the inventory has any hosting host); (2) statically: every
  action model declares `hosting_cap` (mechanism + production literals, each present in its file), and every acting
  entry x mode x variant x confidence x evidence x class (2,091 combinations) yields notify only on a hosting host, while
  the same combination without the role still reaches the entry's action (the simulation is exercised); (3) mutation-
  tested every run: 19 named text mutations removing each platform's mechanism (`HOSTING_MUTATIONS`), the cap dropped
  from each of the 9 action models, and the per-alert check (29 in all). The analyzer's cap is its own code (respond /
  revalidation), checked at run time on its real output and by its selftest.
- **Scenarios:** `atk93_hosting_server_chain_alert_only` (Role hosting, class B: AIA-SEQ + KEY PROVEN + corroborated
  AIA-05 High in Full - every alert fires, no action anywhere), `atk95_hosting_class_c_never_isolated` (`iis;Hosting`,
  class C: no isolation or any other action), `atk94_same_chain_non_hosting_b_acts` (the same chain without the role:
  block on analyzer / Sigma / Sentinel / LogScale / FortiSIEM, Defender quarantine in both variants, Falcon kill +
  block-write, FortiEDR kill, S1 alert only - required, so a regression fails).
- **review (2026-12-13): resolution realism.** The cap now applies on each platform's OWN resolution of the alert's
  targets (`platform_hosting`: LogScale = `aia_hosting_keys.csv` closure over all rows + the AIA-11o source check; Sentinel
  = the playbook's 3-hop closure over all `AIA_AssetClass` rows; the device / inventory-group platforms = every alias of
  the host), each capability bound to a production literal; S17 judges against the inventory ground truth (`is_hosting`,
  full closure). `RESOLUTION_MUTATIONS` (6) re-introduce the reviewed gaps and are re-resolved on the hosting scenarios'
  alerts collected in the run (detected = a ground-truth hosting alert that would act). New scenarios `atk96` (role on an
  IP-only row), `atk97` (old name linked by an unclassified row), `atk98` (AIA-11o from a hosting server). The generator's
  `inventory_rows` now take `role`. `gen_replay.py` re-run: its AIA-11 auto-selected fire case is now atk98.
- **review.** Ground truth also counts the block target (a hosting server's address as the attack
  source is never blocked); role matching is a whole `;`-separated role (`role_is_hosting`, also in the generator and
  `gen_hosting_keys.py`); `RESOLUTION_MUTATIONS` 9, two of them re-run the real analyzer with mutated code on the
  scenario's generated data (`_analyzer_blocks_hosting`). Scenarios `atk99`, `atk100`; atk94 Role `non-hosting`, atk95
  ` Hosting ;iis`. `gen_replay.py` re-run: AIA-04a's auto-selected cases changed (atk100 / atk27).
- **Review 3.** Sentinel candidate-address closure (`atkclosure`) and the gen-script address parse
  (`ipparse`) modelled; the lab's own `Ctx._key` parses addresses with `ipaddress`. Scenarios `atk101`, `atk102`;
  `RESOLUTION_MUTATIONS` 13 (a mutation may list several edits when the code has independent locks: the analyzer's hosting
  source check is in `respond()` AND in the run's revalidation of the blocked address). Replay AIA-04a regenerated.
- **Review 4.** FortiSIEM joins the modelled resolutions (`blockaddr`: the `[block]` copies' address check
  against `AIA-Hosting-Addresses`; `qzsource`: the FortiGate sensor exemption); scenario `atk103`; 15 resolution mutations.
- **Review 5.** `_sentinel_reval_revokes` models the playbook revalidation of the blocked address (3-hop
  closure, `HostingIP`, `DeepIPNow`); a synthetic 4-hop chain to a hosting row must revoke and must survive only without
  the `DeepIPNow` reason (resolution mutations 16).
- **Review 6: S17N notification equality.** Action models declare `notify_routes` (channel, classes,
  confidence, modes, hosting any / exclude / only, production literal); `notify_invariants()` requires the same
  notification set for a hosting and a non-hosting host of every class / confidence / mode on every platform;
  `NOTIFY_MUTATIONS` + a model mutation (4). FortiSIEM / FortiGate revalidation modelled from its § 7 rule list
  (`_fsm_reval_revokes`: target became hosting, address now hosting, list / marker missing; 3 more resolution mutations).
- **Review 7.** LogScale flags `eventnorm` (HOSTKEY normalisation + short name) and `pergroup` (AIA-11o
  per-event hosting before the grouping); scenario `atk104`; a synthetic 11o case for the source-name path (the lab's
  FortiGate rows carry no `srcname`); resolution mutations 21. Falcon cap literals follow the per-baseline hosting policies.
- **Review 8.** `hosting_cap.scope: district` (FortiEDR: while any hosting device exists, no AIA action on
  any device; S17 requires the scope for FortiEDR, model mutation); Falcon precedence literal + mutation; role exclusions as
  whole `;`-separated values in the lab (`role_values`, sigma_engine); scenario `bn59` (`dc;hosting`).
  Sentinel import and replay regenerated for the `AIA_NetRecon` change.
- **Review 9.** Sentinel flags `hostnorm` (HostsK) and `blankre` (`[[:blank:]]` role regex); synthetic
  FQDN cases at action time and in revalidation (`_sentinel_reval_target_hosted`); tab rows in atk100 / bn59; Defender
  hosting groups ranked above their own class (cap literal + mutation); resolution mutations 24.
- **Review 10.** Canonical address keys in the lab (`canon_ip`, `ipc` / `hc` row keys) and the Sentinel
  (`ipcanon`) / LogScale (`keyscanon`) models; synthetic two-spelling IPv6 cases; S17N compares notification multisets per
  alert kind (`kinds` on routes: seq / other / web) and a duplicate-mail model mutation; Fusion routes for WF-HOST-H-N /
  WF-HOST-H-C / WF-CDE-H-W.
- **Review 11.** S17N coverage: every High / Medium alert kind must have a notification route in every
  mode for every class (mutation: drop `WF-CDE-H-O`); test hostnames use only RFC 2606 reserved names (`example.org`).
- **Review 11 follow-up (2026-12-13).** LogScale IPv6 fail-closed and SentinelOne per-class hosting ranking: cap
  literals in the action models + 3 named S17 mutations (`HOSTING_MUTATIONS`, data only). The lab's generated data is IPv4,
  so the IPv6 rule is checked on the production text, not by a scenario.
- **Review 12.** Ctx roles are the union of every row (`_framework.py`, hold-patch file, one line);
  scenario `bn60` (dc row + separate hosting row: no NETRECON, no action); Defender AIR-level and analyzer role-union cap
  literals with 3 mutations (`run_tests.py`, data only).
- **Review 14: S17 order.** `pipeline_order_invariants()` (ORDER_RULES: field, defining literal, gate) -
  inside each fenced LogScale code block every gate comes after its field's definition; `order_mutation_selftest()` moves
  each gate above its definition (9, all caught).
- **Review 16.** FortiEDR model: `fedr-existing-pb-suspicious` (a district playbook may act on the AIA
  Suspicious step queries; applies only while hosting devices exist and is removed by the district-scoped cap, which now
  requires Trigger Playbook Actions unticked); FortiSIEM notification route under the cap; S13 window entries for those
  step queries; mutation "trigger kept ticked".
- **Review 18.** Per-detection ground truth (`alert_hosting`: the alert's own target; a source-keyed
  alert is hosting only when every target it reached is) and LogScale resolution flag `perdet`; scenario `atk105` (mixed
  source blocked on the non-hosting evidence: analyzer / Sentinel / LogScale / FortiSIEM required); analyzer mutation
  "hosting detection supports a block".
- **Review 19.** Analyzer per-target evidence: two cap literals + mutations (block score from non-hosting
  evidence; revalidation from stored evidence); the analyzer selftest holds the behavioural cases (a) / (b).
