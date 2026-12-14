# Microsoft Sentinel

**Description:** analytics rules (Device tables plus IIS W3C logs), watchlists for asset classes, allowlist and rollout mode, automation rules that tag and route incidents, and an optional firewall-block playbook that ships disabled.

**Prerequisites:** Defender XDR connector; IIS W3C logs via the Azure Monitor Agent; firewall logs via CEF/Syslog where available.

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

1. Use a **test workspace** (or a non-production Sentinel instance, or your production workspace as a watch-only pilot:
   see [PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md)) with the Defender XDR connector and IIS W3C logs
   (Azure Monitor Agent) connected.
2. Upload the watchlists from the CSV templates and keep the rollout mode set to **Audit**. **In a lab**, put test hosts
   in the asset-class list. **In a production pilot**, fill it with your real asset classes and roles (unlisted hosts
   are treated as class B, and scanner or management roles feed the exclusions), and restrict which hosts may raise
   alerts separately. **In a production workspace**, first check whether `AIA_*` watchlists or `AIA-` rules already
   exist. If they do, **don't pilot**: change the existing deployment through DEPLOY's process. Keep the shipped rule
   and watchlist names in a pilot (the rules depend on them), and never edit watchlists other rules read.
3. Import each analytics rule. Either convert the YAML into an ARM template and deploy it, or create the rule under
   **Analytics → Create → Scheduled / NRT query rule** with the query, schedule and entity mapping from the file.
4. Create the automation rules with **tag / assign / severity actions only**. **In a production pilot, don't deploy the
   shipped automation rules** (their template uses fixed resource IDs and matches `AIA-` titles, so it could overwrite
   or change existing ones); review pilot incidents by hand.
5. **Don't deploy the optional playbook** during testing. It ships disabled; leave it that way.
6. Review incidents daily and record false positives per rule.

## Contents

**AIA = AI-agent attack: an intrusion run by an AI agent (an LLM-driven attack tool) rather than a person typing commands.**

This folder holds the Sentinel part of the AI-agent intrusion detection and
response pack. The spec is `../../docs/SPEC.md`. Districts deploy it in their own workspace. Authored 2026-12-12: **not deployed,
not parser-validated.** Bracket and string balance were checked by script and every regex compiles. Run each query in
**Logs** before you enable its rule.

## Contents

| Path | What it is |
|---|---|
| `rules/AIA-*.yaml` | 17 analytics rules in the Azure-Sentinel community schema. One per AIA behaviour Sentinel can see (AIA-03 and AIA-04 have two each; AIA-08 has an EDR rule and the web view AIA-08w), plus AIA-SCORE and (2026-12-13) the sequence rule **AIA-SEQ**, the only host-response High besides AIA-03 (§0) |
| `functions/AIA_*.yaml` | 2026-12-13: **7 saved workspace functions** (Log Analytics functions) that AIA-SEQ and AIA-14 call. Microsoft Sentinel accepts at most 10,000 characters of analytics-rule query; AIA-SEQ was 44,577 and AIA-14 14,329. **Deploy them before the rules** (§4b) |
| `import/` | ARM import templates generated from `rules/` and `functions/` by `import/gen_sentinel_import.py` (fixed rule IDs, rules disabled, functions first; v0.1.2-test: imported **unedited**, analyst description + `AIA_Version`; `import/README.md`) |
| `deploy/` | v0.1.2-test: **"Deploy to Azure" ARM templates** generated by `deploy/gen_deploy.py`: one per watchlist (`deploy/watchlists/`), **stage 1** (`deploy/stage1-starter/`: 3 watchlists + the 7 saved functions + AIA-03a, AIA-03e, AIA-04a, AIA-05, AIA-SEQ) and **stage 2** (`deploy/stage2-all/`: everything); rules disabled, resources identical to `import/`; `deploy/README.md` (path, buttons, re-deploy behaviour, assumptions) |
| `preflight/` | v0.1.2-test: **read-only pre-flight queries** to run before enabling anything (`aia_preflight_1_data.kql`, `_2_watchlists.kql`, `_3_health.kql`, `_4_coverage.kql`: one row per check, OK / WARN / FAIL + Fix; Sentinel Logs and unified Advanced hunting) and the **web-root finder** (`aia_find_webroots.kql`, Defender twin `aia_find_webroots_defender.kql`); `deploy/README.md` "Pre-flight queries" |
| `replay/` | v0.1.2-test: `replay/queries/<rule>_replay.kql`, one **read-only in-tenant replay** per rule (the shipped logic over a `datatable` of synthetic events, your real watchlists, expected result in the header), generated by `replay/gen_replay.py` (§11) |
| `watchlist_AIA_AssetClass.csv` | Asset-class template: `Host, IP, Class, Owner, Role, Pilot, Notes` (2026-12-13: `Role` = `scanner` / `management` / `dc` never counts as a NETRECON source; `hosting` = alert only, the optional playbook never acts on it, §12; v0.1.2-test: optional `Pilot` = `yes` limits every rule's alerts to those rows, §11). Example rows only (documentation IPs) |
| `watchlist_AIA_Allowlist.csv` | Allowlist template: `Value, Type (IP, CIDR, Host, LLMHost, Proxy, OwnNet), Owner, Reason, Expires` |
| `watchlist_AIA_Config.csv` | Rollout-mode switch: `Mode = Audit, ContainLight or Full`, and `BlockDays = 7`; v0.1.2-test: the site values `WebRoot`, `CmsExclude`, `DeployTool`, `DeployFolder`, `InternalNet` (one row per value, empty = none; §11) - they replace every query placeholder |
| `watchlist_AIA_TI.csv` | Optional: your own TI IPs for AIA-11 |
| `watchlist_AIA_Released.csv` | Release watermark for the optional playbook (review 5): marker row `0.0.0.0` (keep it) plus one row per released address |
| `automation_rules_AIA.json` + `automation_rules.md` | Native automation rules: tag, assign, set severity |
| `playbook_AIA_FirewallBlock_OPTIONAL.json` | **OPTIONAL**, deployed **Disabled**. Logic App that bans one validated attacker IP on a FortiGate for the rest of 7 days counted from the newest supporting event (classes B-D), or puts a class A attacker in a human-release hold group (never the quarantine), and writes an audit trail. The same template holds the companion workflow `<PlaybookName>-Revalidate` (review 5, Disabled, hourly): it revokes active blocks that the current Mode / classes no longer allow |

## 0. High = sequence (2026-12-13)

Design decision 2026-12-13 (SPEC "High = sequence"; basis: in observed ARTEX / NemesIIS intrusions several risky actions always
preceded key theft). What changed in Sentinel:

| Rule | Now | Response |
|---|---|---|
| **AIA-SEQ_HostSequence** (new) | **High**: ≥ 3 **distinct** steps (VERIFY, RECON, WRITE, DECODE, DOWNLOAD, PRIVESC, KEY, PERSIST, IMPAIR) on one host inside a **sliding 60 min** (design decision 2026-12-13, was 30 min), at least one EDR-evidenced. One event = one step (SPEC precedence); a page written by a DECODE / DOWNLOAD process is that step only. **Web steps** (code-ran W3CIISLog requests, 200/500, classified KEY > DOWNLOAD > DECODE > WRITE > RECON > VERIFY from the same parsed / URL-decoded fields as AIA-05 / AIA-03w) join the host's sequence **only** when logged **by that server** (`Computer` short name = `DeviceName` short name; the client `Host` header is never used) and the window holds an EDR step; an all-web window never fires. Host-scoped impairment (the AIA-06 predicate) counts only after another step of the host in the 30 min before it (AIA-06's own anchor window, unchanged; it is not the sequence window). Runs every 15 min over a 105-min step lookback (60-min window + schedule + IIS lag); one alert per host per rolling 60 min (review 9; no buckets); incident grouping 2h so the re-emitted rows of later runs land in the same incident | Page (High). **Isolation**: the High host response of the matrix (C/D/E isolation, A/B per the matrix) is decided by the analyst on this incident in the unified portal (Sentinel takes no host action; Defender's own AIA-SEQ instances act if deployed). **No IP block** from this rule (`AttackerIP` empty, `BlockOK` false): blocks stay on the web rules' validated `AttackerIP` path |
| AIA-03a (KEY PROVEN) | High on its own, and the only key form that can drive a host action alone: the `aspnet_regiis.exe` **process image** (never a command-line string) started with web-worker lineage and `-pd` / `-pdf` / `-px`. The PowerShell / reflection / property / `GetSection` / `ConfigurationManager` forms are **AIA-03e** (KEY EXPRESSION: High, page only, never acts alone; verify whether the read ran). The targeted `.config` element search (`findstr` / `Select-String`) is the AIA-02 KEY step signal (Medium). `MachineKeyMonitor.exe --health`, output-only literals and a whole-file `type web.config` (RECON) never match | Page; isolation decision as for AIA-SEQ. **AIA-03a (KEY PROVEN): treat as a key compromise - rotate machineKey and connection strings.** AIA-03e / AIA-02 KEY: verify the read first (executed, or a printed / searched string?), treat as a potential exposure, rotate when confirmed or unresolved (review 12) |
| AIA-01, AIA-04a, AIA-04b | Medium step signals (VERIFY; WRITE; DECODE / WRITE), `Step` custom detail | Notify (A / X: page), no host action |
| AIA-02 | Superseded as a High. Now "risky step under a web worker": one Medium alert per step event (VERIFY by `whoami` / `hostname`, RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR) | Notify (A / X: page) |
| AIA-06 | Medium IMPAIR step signal, anchored on **any** step signal of the host (AIA-01..05, any confidence) | Notify (A / X: page); High only by completing AIA-SEQ |
| AIA-05, AIA-03w (web) | Unchanged: corroborated (≥ 2 distinct requests / sliding 30 min) = High **for IP block + page only**, single = Medium. Consistent with the sequence model: web-only never reaches a host action | Optional playbook block on the validated `AttackerIP` (unchanged) |
| AIA-SCORE | AIA-01 / 02 / 04 / 06 weigh 20, AIA-SEQ 40, AIA-03 40 | Never contains (unchanged) |

What Sentinel **cannot** express natively: W3CIISLog (AMA) has no custom-header columns, so header-command web shells
(`X-C` / `X-Cmd`) are no web steps here (the EDR step of the same action still counts); the sequence is a scheduled rule
(joins / unions rule out NRT), so it lands within one run (15 min) plus ingestion delay - T0 prevention (ASR / AV, Defender
block mode, Falcon IOA) stays the seconds-scale stop. `dcount()` is HyperLogLog (exact at these sizes).

## 0b. Host kill chain + per-host windows (2026-12-13)

Design decisions 2026-12-13 (SPEC "Host kill chain + per-host windows"): A = every window per host on its own sliding
event-time timeline (a source key may be added, hosts never merge, no fixed buckets); B = the host kill chain with a
FINGERPRINT step; plus the NETRECON step.

| Item | Sentinel |
|---|---|
| **Removed bucket constructs** | AIA-09 `bin(TimeGenerated, 5m)` (two uses): now a sliding 5-min self-join per (`SrcIP`, `TargetHost` = `W3CIISLog.Computer`), the sweep complete at the first qualifying window end (judged at completion, unchanged semantics; lab atk51 - a sweep straddling a 5-min clock boundary - now fires). No `bin()` / `bin_at()` / `startof*()` remains in any rule (test lab S13). |
| **Re-keyed per host** | AIA-05 / AIA-03w corroboration: `prev()` / `next()` ordered by `cIP, Computer` - a source's requests to two servers never corroborate each other. AIA-SCORE tempo: per (`cIP`, `HostKey`) (was per source across hosts; the score never acts). Already per host: AIA-07 (build enumeration and tempo per source + `Computer`), AIA-08w, AIA-09, AIA-10, AIA-06 (anchor per host), AIA-SEQ (`HostKey`, rolling de-dup). |
| **Remaining approximations** | None with an action. The CEF branches of AIA-07 / AIA-10 / AIA-11 key on the firewall's `DestinationHostName` (a WAF may log the requested host; the IP-alias class check still fails closed); per-run lookbacks (40 min / 1 h) are not buckets. |
| **FINGERPRINT (B)** | New in AIA-SEQ: `FpSteps` = W3CIISLog rows of **any** status and **any** source, tied to the **logging server** (`Computer` through the identity map; never `csHost`): the AIA-07 shapes (directive / NemesIIS markers / traversal / build paths), the AIA-08w code shape, the AIA-10 LLM / agent paths (LLMHost allowlist excluded) and the 4xx rows of a sweep (≥ 50 distinct 4xx paths from one source to that server in a sliding 5 min). Never a request that ran code (exec / file / secret tokens: e.g. a `Response.WriteFile` read-back) and never a request already classified as a web post-exploit step (`leftanti WebStepsAll`). **One step**: `StepCount = PostCount + iff(FpN > 0, 1, 0)`, counted when a fingerprint lies in `[FirstStepTime - 24h, TimeGenerated]`; windows end only at post-exploit steps and `EdrSteps` counts post-exploit steps only. `queryPeriod` 26h (FINGERPRINT rows read over `Lookback + 24h`; post-exploit steps keep the 105-min lookback). Background scanners will fingerprint most internet-facing servers daily: two post-exploit steps (≥ 1 EDR) on such a server are now High - a design decision. **Narrowed the same day (design decision, SPEC "FINGERPRINT = targeted probing"):** a fingerprint row counts only when (a) `Exploit` (`Directive07` / `CodeMark07` / `Code08`: the NemesIIS directive, the inline-code / web-shell markers, the AIA-08w code shape - **not** `Enum07` build paths / traversal, sweeps or LLM paths on their own) or (b) its source's `FpBreadth` (distinct servers - resolved `HostKey`, else the logged name - with a probe-shaped or 4xx request from that `cIP` over the whole `FpLookback` read, a superset of the lookback window: can only miss) is at most **`let FpMaxServers = 2;`** (the tunable N; **0 = exploit-shaped only**, recommended when the workspace holds the IIS logs of fewer than three internet-facing servers). |
| **NETRECON** | Command form: a new `case()` line between WRITE and RECON in AIA-02 (no longer reported there; AIA-14's signal), AIA-SEQ `ProcSteps` and the web shell-command classification. Network form: `DeviceNetworkEvents` (EDR) and `CommonSecurityLog` east-west with the server as `SourceIP` (network log; the address names a host only through `AIA_AssetClass`, exactly one host per IP), bursts per `HostKey` **and** evidence source in a sliding 5 min (≥ 20 internal IPs, ≥ 15 ports on one, ≥ 30 LDAP connections from a worker **child**). Identity form: `SecurityEvent` 4625 / 4771 with the server as `IpAddress` (auth log), ≥ 10 distinct accounts in a sliding 10 min. Internal = RFC 1918 + `__AIA_INTERNAL_NET_n__` (+ MDE `RemoteIPType` Private). Excluded: `AIA_Allowlist` and the new **`Role`** column of `AIA_AssetClass` (`scanner` / `management` / `dc`). Only EDR NETRECON satisfies the EDR-step requirement. |
| **AIA-14 (new rule)** | `AIA-14_ServerInternalRecon.yaml`: the NETRECON step signal, every 15 min over 2h, Medium, notify / page only, `BlockOK` false (the source is our own server). |
| Promotion tests (DEPLOY) | Probes from source X at T-20h + `whoami` + `ipconfig` from source Y within 60 min = AIA-SEQ High (lab atk53, 18 h); probes 30 h earlier = Medium (atk54); probes + one step = Medium (atk55); scan / spray from the server after two steps = High (atk56 / atk57). Targeted probing (2026-12-13): background sweep of 3 servers + 2 steps = Medium (atk58); exploit-shaped probe of 4 servers + 2 steps = High (atk59); plain enumeration of 2 servers (narrow) + 2 steps = High (atk60). |
| [ASSUMPTION] | `mv-apply` over an empty `FpTimes` keeps the row (summarize returns FpN = 0); `ingestion_time()` survives the joins; self-join cost of 24 h of 4xx rows (Sweep09) and of the east-west log (pre-filter to server source IPs); 4625 / 4771 `IpAddress` = the attempt's source (no NAT in between). |

Test lab: `sentinel_AIA-SEQ.py`, `sentinel_AIA-14.py`, `sentinel_AIA-09.py` (sliding), S13 entries in
`../../testlab/window_keys/sentinel.py`, named mutations in `../../testlab/named_mutations/sentinel.py` (24-h lookback, FINGERPRINT
once / never a post step, logging-server attribution, per-host AIA-09 / AIA-05 keys, NETRECON thresholds / auth never EDR /
precedence; 2026-12-13 targeted probing: `Exploit` broadened to `Enum07`, `CodeMark07` broadened, `FpMaxServers` 2 -> 3,
the gate dropped, `FpBreadth` keyed per host, 4xx probes dropped from the breadth).

## 1. Rules

| Rule file | AIA | Confidence | Kind / frequency / period | Tables |
|---|---|---|---|---|
| AIA-01_MarkerTokenUnderWebWorker | 01 | Medium (VERIFY step signal, 2026-12-13) | NRT | DeviceProcessEvents |
| AIA-02_KillChainStagesUnderWebWorker (now "risky step under a web worker") | 02 | Medium (one alert per VERIFY-by-whoami / RECON / DOWNLOAD / PRIVESC / PERSIST / lineage IMPAIR step, 2026-12-13) | 5m / 10m | DeviceProcessEvents |
| AIA-03a_MachineKeyExtraction_Process | 03 | High (KEY PROVEN: the aspnet_regiis.exe image under the worker with -pd / -pdf / -px, alone; review 11) | NRT | DeviceProcessEvents |
| AIA-03e_MachineKeyExpression_Process (new, review 11) | 03 | High (KEY EXPRESSION: a PowerShell key expression; **page only**, never an automated action alone; a KEY step for AIA-SEQ) | NRT | DeviceProcessEvents |
| AIA-03w_MachineKeyExtraction_IIS (web view; **formerly AIA-03b**, renamed in v0.1.2-test, same rule ID) | 03 | High when corroborated (≥ 2 distinct secret- or command-bearing requests from the source in a sliding 30 min, shared with AIA-05), else Medium | 10m / 40m | W3CIISLog |
| AIA-04a_WebWorkerWritesScriptPage | 04 | Medium (WRITE step signal, 2026-12-13) | NRT | DeviceFileEvents |
| AIA-04b_DecodeIntoScriptPage | 04 | Medium (DECODE / WRITE step signal, 2026-12-13) | NRT | DeviceProcessEvents |
| AIA-05_HeaderOrParamWebShell | 05 | High when corroborated (same shared rule as AIA-03w), else Medium; command content required (a base64 parameter must decode to a command) | 10m / 1d | W3CIISLog |
| AIA-06_DefenceImpairmentAfterWebExploit | 06 | Medium (IMPAIR step signal after any step signal of the host, 2026-12-13; was High after a High endpoint anchor) | 10m / 2h | SecurityAlert, DeviceProcessEvents, DeviceEvents, DeviceFileCertificateInfo |
| AIA-07_ExploitShapesAtAgentTempo | 07 | Medium | 10m / 40m | W3CIISLog, CommonSecurityLog |
| AIA-08_ReachedCodeWithoutExecution | 08 | Medium | 30m / 2h | DeviceFileEvents, DeviceProcessEvents, DeviceEvents, W3CIISLog |
| AIA-08w_InlineCodeReachedWeb (new) | 08 (web view) | Medium | 10m / 40m | W3CIISLog |
| AIA-09_SystematicProbingThenHit | 09 | Medium | 10m / 40m | W3CIISLog |
| AIA-10_LLMEndpointProbing | 10 | Low | 1h / 1h | W3CIISLog, CommonSecurityLog |
| AIA-11_KnownAgenticInfrastructure | 11 inbound = Low; **AIA-11o** server outbound = Medium (High weight when paired, via the score) | 1h / 1h | CommonSecurityLog, W3CIISLog, DeviceNetworkEvents + watchlists |
| AIA-12_ServerTalksToLLMAPI | 12 | Medium | 1h / 7d (events 1h) | DeviceNetworkEvents, DeviceInfo, CommonSecurityLog |
| AIA-14_ServerInternalRecon (new 2026-12-13) | 14 | Medium (NETRECON step signal; notify / page only, never an IP block) | 15m / 2h (105-min lookback; calls saved functions, §4b) | DeviceProcessEvents, DeviceNetworkEvents, CommonSecurityLog, SecurityEvent, DeviceInfo |
| AIA-SEQ_HostSequence (new 2026-12-13) | SEQ | **High**: ≥ 3 distinct steps on one host in a sliding 60 min (design decision 2026-12-13, was 30), ≥ 1 with EDR evidence (web steps tied to the host by `W3CIISLog.Computer`) | 15m / 26h (105-min step lookback, FINGERPRINT 24 h; calls saved functions, §4b) | DeviceProcessEvents, DeviceFileEvents, DeviceEvents, DeviceFileCertificateInfo, DeviceNetworkEvents, DeviceInfo, W3CIISLog, CommonSecurityLog, SecurityEvent, SecurityAlert |
| AIA-SCORE_AgentScore | score | ≥ 60 High, 30–59 Medium | 10m / 30m | SecurityAlert, W3CIISLog |

**AIA-04a blind spot (2026-12-13):** A page uploaded by a file-transfer service (FTP / SFTP / WebDAV) is written by that service, not the web worker, so AIA-04a cannot see a web shell dropped that way at write time; its later activity may be caught if it matches a rule (AIA-01 / 02 / 03e / SEQ) and that rule's data is collected, but nothing guarantees it - pre-flight 4 (`microsoft/sentinel/preflight/aia_preflight_4_coverage.kql`) lists the web servers where this applies.

**AIA-13** (agent user agents) has no rule of its own, as the SPEC requires: it only adds +5 inside AIA-SCORE. The UA list
comes from ARTEX H3 and NemesIIS Sentinel hunt 17.

Every rule:
- reads `AIA_Config` (mode), `AIA_AssetClass` (class; **untagged = B**; a host or its IP in more than one class = **X**,
  class conflict: fail closed, notify only, paged like A; review 2) and `AIA_Allowlist` (excluded sources and hosts);
- returns `AIA_ID`, `Confidence`, `AssetClass`, `AgentScore`, `AIA_Mode`, `AssetOwner` as custom details;
- sets alert severity from class × confidence (`alertSeverityColumnName`):
  - High → High
  - Medium → High on class A or X, Medium elsewhere
  - Low → Medium on class A or X, Low elsewhere
- writes the title `<rule ID> [ClassX][Confidence][Mode] … on <host>`, which the automation rules match (they test
  `startswith "AIA-"` and the bracket tokens). v0.1.2-test: the rule ID is the **exact** rule - `AIA-03a` / `AIA-03e`,
  `AIA-04a` / `AIA-04b` (custom detail `AIA_Rule`; `AIA_ID` stays the family `AIA-03` / `AIA-04` that AIA-06, AIA-SCORE
  and the playbook read), `AIA-03w`, `AIA-08w`, `AIA-11` / `AIA-11o`, otherwise `AIA-nn`;
- v0.1.2-test: alerts only for the `AIA_AssetClass` rows with `Pilot = yes` when there is any (§11);
- groups alerts into one incident per Host (or IP) and AssetClass over 30 min.

**AgentScore** on a single rule is that rule's own weight (High 40, Medium 20, Low 5, +15 where the rule itself measured
the tempo). The 30-minute total per source IP and per host comes from **AIA-SCORE**:
- It sums distinct AIA IDs from `SecurityAlert` (web views count as their behaviour: AIA-03w = AIA-03, AIA-08w = AIA-08),
  then adds the tempo booster (+15: ≥ 5 exploit-like IIS requests, median gap ≤ 3 s) and the AIA-13 booster (+5).
- The tempo booster is **not added when AIA-07 is the only behaviour** (AIA-07 already requires tempo).
- AIA-11 (inbound) counts 5 and AIA-11o (server outbound) 20; either counts 40 when the same key also has a High AIA alert.
- Bands: ≥ 60 "agent intrusion likely", 30–59 "agent activity", < 30 not alerted. The score never triggers containment
  (automation rule 22 excludes AIA-SCORE).

## 2. Data connector prerequisites

| Source | Connector / collection | Table | Needed by | Notes |
|---|---|---|---|---|
| Defender for Endpoint | **Microsoft Defender XDR** connector. Turn on "Connect incidents & alerts" and the Device* event tables | DeviceProcessEvents, DeviceFileEvents, DeviceEvents, DeviceNetworkEvents, DeviceInfo, SecurityAlert | 01, 02, 03a, 04a, 04b, 06, 08, 11, 12, SCORE | Streaming the Device tables into Sentinel costs ingestion. Without them, use the Defender custom detections (`../defender/`) for those AIA IDs and keep only the IIS/firewall rules here |
| IIS W3C logs | **Windows IIS logs via AMA** (data collection rule) on every IIS server | W3CIISLog | 03b, 05, 07, 08, 09, 10, 11, SCORE | Log the default W3C fields plus `cs-host`, `cs(User-Agent)`, `cs-uri-query`, `sc-substatus`, `time-taken`. Logs arrive 3–10 min late; the 40-min periods absorb that |
| FortiGate / Palo Alto / WAF | **Common Event Format via AMA** (or the vendor connector) | CommonSecurityLog | 07, 10, 11, 12 | URLs appear only if the device inspects inbound HTTP(S): PAN URL/threat logs, FortiGate or FortiWeb IPS/web-filter with SSL inspection. For 12, outbound hostnames come from web-filter/DNS logging |
| ASIM web sessions | ASIM parsers (`_Im_WebSession`) | ASimWebSession | **not used** | Some districts may have no ASIM parsers. If yours has them and your WAF logs request headers, AIA-05 can gain a header clause (X-C / X-Cmd) from `ASimWebSession` |

A table you don't collect makes its rule fail or return nothing. Disable rules whose tables are empty, and check with
`union withsource=T isfuzzy=true W3CIISLog, CommonSecurityLog, DeviceProcessEvents | summarize count() by T`.

## 3. Watchlists

Create these first (four, plus `AIA_Released` if you use the optional playbook) (**Microsoft Sentinel > Configuration > Watchlist > + New**, source: local file, header row,
0 lines before it):

| Alias | File | SearchKey | Notes |
|---|---|---|---|
| `AIA_Config` | `watchlist_AIA_Config.csv` | `Key` | Start with `Mode = Audit`. v0.1.2-test: the site values (`WebRoot`, `CmsExclude`, `DeployTool`, `DeployFolder`, `InternalNet`; one row per value, a key may repeat, empty = none) - §11 |
| `AIA_AssetClass` | `watchlist_AIA_AssetClass.csv` | `Class` | Delete the example rows. One row per host and/or public/NAT IP. `Host` is matched on the short name, case-insensitive. **Every row counts** (review 2): a host and the IP on its row are aliases, and a host/IP with rows in two classes becomes class X (no automated action) - fix the duplicate, don't rely on "last row wins". v0.1.2-test: optional column `Pilot` (`yes` / blank): when any row says `yes`, every rule alerts only for the hosts / IPs of those rows (§11) |
| `AIA_Allowlist` | `watchlist_AIA_Allowlist.csv` | `Value` | Partner and contracted scanner egress, your own vulnerability scanners, CMS hosts that write pages (Type=Host), real LLM servers (Type=LLMHost), load balancers / reverse proxies / NAT egress (Type=Proxy) and the district's own public ranges (Type=OwnNet): Proxy/OwnNet do not suppress alerts, the playbook just never blocks them. IPv4 only |
| `AIA_TI` | `watchlist_AIA_TI.csv` | `ip` | Optional |
| `AIA_Released` | `watchlist_AIA_Released.csv` | `IP` | **Required by the optional playbook** (review 5): the release watermark. Keep the marker row `0.0.0.0` (without it the playbook fails closed). Add one row per released address: `ReleasedUtc`, `WatermarkUtc` = the later of the release time and the released block's newest supporting event |

AIA-11 also reads two watchlists the existing hunts already use. Reuse them rather than make copies:
- `ARTEX_AI`: from the ARTEX block-list feed's `artex_blocklist.csv`, SearchKey = `ip`, column `cluster`. This is the
  same alias as the ARTEX block-list IP hunts.
- `NemesIIS_IOC`: from the NemesIIS project's `iocs/nemesiis_related_ip_iocs.csv`, SearchKey = `ip`, column `category`.
- **Single addresses only (2026-12-13).** AIA-11 compares event addresses with these lists by exact equality, so a
  network (CIDR) row never matches. `analyzer/build_feed_lists.py` writes only single addresses into `ARTEX_AI.csv` and
  `NemesIIS_IOC.csv` and prints how many network entries it left out (`NOTE: ... network (CIDR) entries left out ...`);
  the networks stay in the LogScale lookup `aia_agentic_infra.csv` (matched with `mode=cidr`). If you upload a list from
  another source, remove its CIDR rows first. Their `cluster` / `category` columns are read through `column_ifexists()`
  like every other watchlist column.

A watchlist that doesn't exist returns no rows, so each TI list is optional. Watchlists don't refresh themselves:
re-upload when a feed changes.

**Just-uploaded watchlists (field-confirmed 2026-12-13).** A watchlist that was just created or re-uploaded can return
**zero rows for a few minutes**; a query that names one of its columns directly (`tostring(Class)`) then fails to
compile ("Failed to resolve scalar expression named 'Class'") instead of falling back. Every rule, saved function and
playbook query therefore reads watchlist columns by name only through `column_ifexists("<col>", "")` (`SearchKey`,
always present, is read directly). During that window the defaults hold: an unlisted host is class B, the allowlist
suppresses nothing, Mode is Audit, and the playbook blocks nothing it cannot validate. Test lab S16 fails the run on any
unwrapped read.

## 4. Deploy the rules

0. v0.1.2-test, easiest path: run the pre-flight queries (`preflight/`), then deploy `deploy/stage1-starter/` (watchlists,
   functions and the five starter rules, disabled) with the **Deploy to Azure** button - `deploy/README.md`. The steps
   below are the manual equivalent.
1. Create the watchlists (§3) with `Mode = Audit`.
2. **Deploy the saved functions first** (§4b): AIA-SEQ and AIA-14 call them, and a rule that names a missing function
   fails validation. Order: `AIA_IdentityMap`, `AIA_NetRecon`, `AIA_SEQ_ProcSteps`, then `AIA_SEQ_FileSteps`,
   `AIA_SEQ_WebStepsAll`, `AIA_SEQ_FpSteps`, `AIA_SEQ_ImpairHost` (a function that calls another needs it saved first).
3. Import each rule YAML (2026-12-13: every shipped query is at most 10,000 characters, the Sentinel limit, with nothing
   to strip by hand; the explanations moved from `//` lines in the query to the YAML header, "Query notes"):
   - **Portal:** **Analytics > Create > Scheduled query rule** (or **NRT query rule** for `kind: NRT`). Copy the query,
     frequency/period, tactics and techniques, entity mappings, custom details, alert details (name format
     `{{AIA_Title}}`, severity column `AlertSeverity`) and incident grouping from the YAML.
   - **Import (ARM):** `import/` holds a ready ARM template per rule (**Analytics > Import**; fixed rule IDs, created
     **disabled**) and per saved function (deploy those first), generated from these YAML files by
     `import/gen_sentinel_import.py` (`--pilot`, `--filter`, `--fresh-ids`); see `import/README.md`.
   - **As code:** convert the YAML to ARM with the community `SentinelARConverter` PowerShell module
     (`Convert-SentinelARYamlToArm`), or through a Sentinel repositories connection. Neither has been tested with these
     files.
4. **Configure through the watchlists - never edit a query** (v0.1.2-test; a fixed-ID re-import overwrites query edits,
   so the shipped files carry no placeholder at all; test lab S16 fails on one). Add `AIA_Config` rows (§11):
   - `CmsExclude` = the **full path** of a CMS upload / page folder (e.g. `C:\inetpub\wwwroot\portal\uploads`; a trailing
     `\` is optional, `/` works too, letter case is ignored). Bounded folder prefix: only paths **under** that folder are
     excluded; a neighbouring folder (`uploads2`) or the same folder name in another site still alerts. An empty value
     excludes nothing. Read by AIA-04a and `AIA_SEQ_FileSteps`. Test one intended and one neighbouring folder (replay).
   - `WebRoot` = a site root outside inetpub / wwwroot / htdocs / webapps / /var/www, as a plain full path (e.g.
     `D:\Sites`) - no regex, no escaping. A path counts when it starts with the root. Read by AIA-04a, AIA-04b and the
     AIA-SEQ functions.
   - `DeployTool` (e.g. `msdeploy.exe`) + `DeployFolder` (e.g. `D:\Release`), used as a pair (the process or its parent is the
     tool AND the folder is on its command line; either alone excludes nothing): approved deployment programs / staging
     folders excluded from AIA-04b and the AIA-SEQ DECODE / WRITE step.
   - `InternalNet` = an internal range beyond RFC 1918 (e.g. `100.64.0.0/10`) for AIA-14 / AIA-SEQ NETRECON.
   - A value that names no folder below a drive or share (`C:\`, `\`, a relative name) is ignored, never "everything".
   - AIA-12's LLM domain list stays in the query (add resellers by generating your own import files).
5. Deploy `automation_rules_AIA.json` (`automation_rules.md`).
6. Set up notifications (§7).
7. Run in Audit for about two weeks, then follow the rollout checklist (§5).

Alerts repeat while a hit stays inside a rule's query period (for example, 40-min period every 10 min). Incident grouping
(30 min, by entity and class) folds them into one incident. If the volume bothers you, set **alert suppression** on the
rule in the portal: it's an ARM/portal setting with no field in the community YAML schema.

## 4b. Saved functions and the 10,000-character query limit (2026-12-13)

**The limit.** Microsoft Sentinel accepts at most **10,000 characters** of analytics-rule query (Microsoft Learn,
"Create scheduled analytics rules"; the ARM / API `alertRules` route has the same limit). As shipped before 2026-12-13,
AIA-SEQ (44,577) and AIA-14 (14,329) could not be created at all, and AIA-05 (12,385), AIA-03b (11,027) and AIA-07 (10,239)
only after stripping `//` lines by hand. Microsoft's documented workaround is a **saved function**: the rule calls it by
name, and only the rule's own text counts.

**What changed.** (1) Every `//` comment moved out of the `query:` block into the YAML header ("Query notes": `[let X]` =
that let statement, `[query line N]` = line N of the shipped query). (2) AIA-SEQ and AIA-14 call seven saved functions
(below). Detection logic is unchanged; the test lab binds every predicate to the query text of the rule **and** its
functions (`testlab/emulations/sentinel_AIA-SEQ.py`, `sentinel_AIA-14.py`) and fails the run (S15) when a shipped query or
function body exceeds 10,000 characters, calls a function that is not shipped, or reads further back than the rule's
`queryPeriod`.

| Function (`functions/<alias>.yaml`) | Parameters | Called by | Body (chars) |
|---|---|---|---|
| `AIA_IdentityMap` | `idwindow:timespan = 26h` | the AIA-SEQ functions (26h), AIA-14 (2h), `AIA_NetRecon` | 486 |
| `AIA_NetRecon` | `idwindow:timespan = 26h` | AIA-SEQ (`AIA_NetRecon(26h)`), AIA-14 (`AIA_NetRecon(2h)`) | 5,090 |
| `AIA_SEQ_ProcSteps` | - | AIA-SEQ, `AIA_SEQ_ImpairHost` | 7,745 |
| `AIA_SEQ_FileSteps` | - | AIA-SEQ | 4,998 |
| `AIA_SEQ_WebStepsAll` | - | AIA-SEQ, `AIA_SEQ_FpSteps` | 8,554 |
| `AIA_SEQ_FpSteps` | - | AIA-SEQ | 4,016 |
| `AIA_SEQ_ImpairHost` | - | AIA-SEQ | 3,499 |

Rule queries as shipped (characters, incl. the `column_ifexists()` watchlist reads of §3; limit 10,000, headroom target
9,000): AIA-SEQ **4,993** (was 44,577), AIA-14 **8,189** (was 14,329), AIA-05 **9,458** (was 12,385: the one rule above
the 9,000 target; what remains is query logic), AIA-03b 8,106 (11,027), AIA-07 8,358 (10,239), AIA-02 8,326, AIA-01
7,824; every other rule is at most 7,500.

**Deploy a function.**
- **Portal:** Microsoft Sentinel > **Logs** (the Sentinel workspace) > paste the file's `query` > **Save > Save as
  function**: Function name = `functionAlias`, Legacy category = `AIA`, and for `AIA_IdentityMap` / `AIA_NetRecon` the
  parameter `idwindow`, type `timespan`, default `26h`. Run `AIA_SEQ_ProcSteps | take 10` to check it resolves.
- **As code:** one `Microsoft.OperationalInsights/workspaces/savedSearches` resource per file:

```json
{
  "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
  "apiVersion": "2020-08-01",
  "name": "[concat(parameters('workspace'), '/AIA_NetRecon')]",
  "properties": {
    "category": "AIA",
    "displayName": "AIA_NetRecon",
    "functionAlias": "AIA_NetRecon",
    "functionParameters": "idwindow:timespan = 26h",
    "query": "<the file's query, JSON-escaped>",
    "version": 2
  }
}
```

  Deploy the functions in the order of §4 step 2 (`dependsOn` in one template), then the rules. Changing a function
  changes every rule that calls it: treat `functions/` as part of the rules.

**Identity window (the AIA-SEQ queryPeriod inconsistency, resolved 2026-12-13).** A scheduled rule only sees rows inside
its `queryPeriod`, also inside the functions it calls [ASSUMPTION: the rule's time range bounds every table the query
reads, functions included]. AIA-SEQ's identity map asked for 14 days of DeviceInfo under a 26-hour queryPeriod (AIA-14:
under 2 hours), so it really used the queryPeriod. The window is now stated where it is used:
`AIA_IdentityMap(idwindow)` with **idwindow = the calling rule's queryPeriod** (AIA-SEQ 26h, AIA-14 2h; S15 fails the
run when they differ). Effect: a host whose **full name is in `AIA_AssetClass`** always resolves (a watchlist, not a
log); a short name known only from DeviceInfo resolves when that device reported DeviceInfo inside the window (MDE
reports DeviceInfo at least daily for an onboarded device [ASSUMPTION]). **Put every IIS / web server's full name in
`AIA_AssetClass`** so its web steps never depend on the window. The test lab models exactly this (only the DeviceInfo
rows inside the rule's window resolve a name). The same held for `DeviceFileCertificateInfo` in AIA-06 /
`AIA_SEQ_ImpairHost` (7d in the text, the queryPeriod in effect): now `ago(2h)` / `ago(26h)`.

**[ASSUMPTION / UNVERIFIED]** (no live workspace was used): a saved function's own body has no documented length limit;
the pack keeps every body at or under 10,000 characters too (S15), so each also works pasted as a query. Functions with a
`timespan` parameter and a default value can be called positionally (`AIA_NetRecon(2h)`). `ingestion_time()` inside a
function returns the ingestion time of the function's source rows (the AIA-SEQ / AIA-14 de-dup slices rely on it).

## 5. Rollout-mode switch

One switch: the `Mode` row in `AIA_Config`. Every rule reads it into its title and the `AIA_Mode` custom detail, and the
optional playbook re-reads it before acting.

| Mode | Sentinel | Defender (set by hand, `../defender/README.md` §3) |
|---|---|---|
| **Audit** | Alerts, incidents, tags, severity, notifications. Automation rule 22 never matches `[Audit]` titles; the playbook also refuses on Audit | No actions on any instance |
| **ContainLight** | As Audit, plus (optional) automation rule 22 enabled → FortiGate IP ban for the rest of 7 d from the newest supporting event (classes B–D); class A: human-release hold group or notify-only, never the quarantine | No actions (Defender ships Audit and Full only: its instances stay alert-only until Full) |
| **Full** | Same as ContainLight. Sentinel has no native isolation; it comes from the Defender instances (since 2026-12-13 only on AIA-SEQ / AIA-03 KEY; isolation on a Sentinel AIA-SEQ incident = analyst approval in the portal) | Quarantine file (FILE-SAFE rules) + isolate device / collect package per class, on the hourly `-ACT-<class>` instances behind the action gate (review 3) |

Checklist before each step:
- **→ ContainLight:**
  - The incident count per rule and class over the audit weeks is reviewed:
    `SecurityIncident | where Title startswith "AIA-" | summarize arg_max(LastModifiedTime, Classification) by IncidentNumber, Title | summarize count() by tostring(split(Title, " ")[0]), Classification`.
  - False positives are fixed through the allowlist and exclusions.
  - `AIA_AssetClass` covers every internet-facing server; untagged = B is acceptable for whatever isn't listed.
  - If you use the playbook: a test ban and unban of a documentation IP (192.0.2.x) **directly on the FortiGate API**
    works (the playbook itself refuses documentation addresses since review 3), and the audit comment and row appear
    for a test incident (it ends in the "NO block" comment for a documentation address: that is the expected result).
  - **Class conflict test (review 3):** add a second `AIA_AssetClass` row giving a lab host classes C and D, raise a
    test AIA-05 on it, and confirm the incident title carries `[ClassX]`, automation rule 22 does not run the playbook, and
    (run by hand on that incident) the playbook comments "class conflict true" and blocks nothing. Remove the test row.
  - Class A: decide hold group (`ClassAHoldGroup` + a deny policy, tested with a documentation IP by hand) or notify-only.
  - **Block lifecycle test (review 5, playbook users):** with the playbook and `<PlaybookName>-Revalidate` enabled
    in a lab workspace, write a test `fortigate-ban` row for a documentation address with a target, give that target a
    second class in `AIA_AssetClass` and run the revalidation workflow (Run trigger): it revokes (clear_users) and writes
    `revoke-revalidation`. Re-create it, set `Mode = Audit`, run it again: `revoke-audit`, nothing left. Release a test
    block, add its `AIA_Released` row, re-run the playbook on the same incident: "Released ... true", no block.
- **→ Full:**
  - Defender isolation and release have been tested on a C/D test server.
  - The on-call rota is set for High.
  - The out-of-band access path for an isolated server is documented.

## 6. Optional firewall-block playbook

`playbook_AIA_FirewallBlock_OPTIONAL.json` is **optional and disabled by default**. The SPEC's native-first rule means
districts may skip it entirely. What it does on an AIA incident (not AIA-SCORE, not class E, not class X, not Low):
1. One Log Analytics query (`Select_attacker_IP`) reads `Mode`, `BlockDays`, the allowlist and the server IPs of
   `AIA_AssetClass`, and the incident's alerts (`SecurityIncident.AlertIds` → `SecurityAlert`).
2. **It blocks only the attacker source IP that a triggering AIA rule named in its `AttackerIP` custom detail**
   (review 1). Only the web/edge rules set it, where the source's role is known: AIA-03w, 05, 07, 08w, 09, 10 (the
   remote web client, `cIP` / CEF `SourceIP`) and AIA-11o (the listed remote host). EDR rules (01–04, 06, 08, 12) name
   none, so they never cause a block. The incident's IP **entities are not used**: a correlated incident can hold a
   public server address or an unrelated client next to the attacker.
3. **Fail closed** (no block, an incident comment explaining why) when: there is not exactly one candidate IP; it is not
   a valid IPv4; it is private, loopback, link-local, CGNAT (100.64/10), multicast/reserved; it is one of our own server
   IPs in `AIA_AssetClass`; it is a load balancer / reverse proxy / NAT egress / own public range (`AIA_Allowlist` Type
   `Proxy` / `OwnNet`; review 2); it is allowlisted; the incident's alerts carry a class conflict (`X`, or two
   different classes; review 2); or `Mode` is Audit (or missing/invalid, which reads as Audit). Behind a load
   balancer `cIP` is the balancer: list it as `Proxy`, and the web rules' `AttackerIP` is then never blocked (W3CIISLog
   has no X-Forwarded-For column, so Sentinel cannot recover the client: block at the edge instead).
   Review 3 adds: the rule's own `BlockOK` custom detail must be true (each web/edge rule sets it only for one
   public unicast IPv4 client that is not a proxy / own network / own server / allowlisted, on a single-class target);
   documentation (192.0.2/24, 198.51.100/24, 203.0.113/24), benchmarking (198.18/15) and IETF-protocol (192.0.0/24)
   ranges are rejected too; the incident hosts' classes are **re-read from `AIA_AssetClass` when the playbook runs** and
   any multi-class membership or disagreement with the alerts fails closed; inbound `AIA-11` titles never reach it
   (automation rule 22 and the playbook gate); and the evidence must be fresh (below).
4. **Expiry from the evidence, not the run (review 3).** Every web/edge rule emits `SupportTime` (the newest event
   that supports the alert). The playbook takes the newest `SupportTime` of the qualifying alerts and blocks only for the
   remaining part of `BlockDays` (`SupportTime + BlockDays − now`); missing or expired evidence blocks nothing, so a
   delayed or re-processed incident can never extend a block past 7 days after the last attack event.
5. **Classes B–D:** FortiGate API `POST /api/v2/monitor/user/banned/add_users {"ip_addresses":[ip],"expiry":<remaining seconds>}`.
   `BlockDays` is clamped to 1–7 (default 7); **the FortiGate quarantine timer enforces the expiry**.
   **Class A (review 3): never the quarantine / banned-user API.** If the district sets `ClassAHoldGroup` (an address
   group that a deny policy on the internet-facing interfaces already references; create the group and the policy by hand
   and test them with a documentation IP), the playbook creates the address object `AIA-HOLD-<ip>` (`/32`) and adds it to
   that group: no expiry, released only by a person (`DELETE .../firewall/addrgrp/<group>/member/AIA-HOLD-<ip>`, then
   `DELETE .../firewall/address/AIA-HOLD-<ip>`, and a release row in `AIA_ResponseAudit_CL`). With `ClassAHoldGroup`
   empty (the default) class A is **notify-only**: the incident comment names the validated candidate and a person
   decides.
6. It writes an **incident comment** (who, what, why, undo) and a row in `AIA_ResponseAudit_CL` through the Logs
   Ingestion API.
7. Undo: FortiGate **Quarantine monitor**, or `POST /api/v2/monitor/user/banned/clear_users` (classes B–D); class A hold:
   remove the group member and the address object (step 5).
8. **Release watermark (review 5).** Whoever releases a block (any class) also adds the address to the
   `AIA_Released` watchlist (`WatermarkUtc` = the later of the release time and the block's newest supporting event) and
   writes a `release` row in `AIA_ResponseAudit_CL`. The playbook never blocks that address again from evidence at or
   before the watermark: a re-processed incident inside the 2-day lookback, or an old alert, cannot re-create a released
   class A hold; only a strictly newer `SupportTime` can. A missing `AIA_Released` watchlist (marker row `0.0.0.0`)
   fails closed.
9. **Block lifecycle (review 5).** Every block's audit row keeps its `Targets` (host names + target IPs), `SupportTime`,
   `AlertIDs` and `AssetClass`. The companion workflow **`<PlaybookName>-Revalidate`** (same template, deployed
   Disabled, hourly recurrence; enable it **together with** the playbook and run it by hand after every
   `AIA_AssetClass` upload and every `Mode` change) lists the active blocks from `AIA_ResponseAudit_CL` (bans until
   their expiry, holds until a `release`) and revokes, with a `revoke-revalidation` / `revoke-audit` row and an
   incident comment, every block whose `Mode` is now Audit, whose targets (alias closure) are now in a class conflict
   or class E only, a quarantine whose target became class A, a hold whose target is no longer class A, or a block
   with no stored targets. Grouped rules fail closed when more than 20 target IPs were seen (`TargetIPsTruncated`:
   class `X`, `BlockOK` false), so a block never rests on a truncated alias set.

Prerequisites (in the template metadata):
- a Key Vault secret holding a least-privilege FortiGate REST API token (never in the template);
- a DCE plus a DCR with stream `Custom-AIA_ResponseAudit_CL` (columns: TimeGenerated, Who, Action, Target,
  ExpirySeconds, Why, IncidentId, Mode, Result, Undo, and since review 5 Targets, SupportTime, AssetClass, AlertIDs);
- the `AIA_Released` watchlist (marker row kept) and the companion workflow `<PlaybookName>-Revalidate` (same roles);
- roles for the Logic App identity: Sentinel Responder, Log Analytics Reader, Key Vault Secrets User, Monitoring Metrics
  Publisher on the DCR;
- "Microsoft Sentinel Automation Contributor" for Sentinel on the playbook's resource group.

To use it: enable the workflow, then deploy the automation template with `playbookResourceId` and
`enablePlaybookRule=true`.

**Unverified:**
- `SecurityIncident.IncidentName` equals the trigger's incident `name` (GUID), and `SecurityAlert.ExtendedProperties`
  carries the rule's custom details as `"Custom Details": "{\"AttackerIP\":[\"...\"]}"`. Run the `Select_attacker_IP`
  query by hand on one test incident before enabling the workflow.
- the FortiOS `banned/add_users` body and its `expiry` seconds, and the `cmdb/firewall/address` / `addrgrp/<group>/member`
  calls of the class A hold. Check against your FortiOS version's REST API reference, and test with a documentation IP.
- the `Entities` host names on `SecurityAlert` (the run-time class re-check reads them).
- that banned (quarantined) IPs are enforced on every policy in your FortiGate setup.

Palo Alto alternative: tag-based dynamic address group with a User-ID API `register` timeout. Not included.

## 7. Notifications (native only)

Sentinel incidents appear in the unified Defender portal (onboard the workspace under **Settings > Microsoft Sentinel**).
Use the same incident email notification rules as Defender: **Settings > Microsoft Defender XDR > Email notifications >
Incidents**.

| Rule | Severity | Service source | Recipients |
|---|---|---|---|
| AIA page | High | Microsoft Sentinel (+ Defender for Endpoint) | On-call |
| AIA notify | Medium | same | SOC mailbox |
| (none) | Low | | Daily queue review, tag `AIA-Digest` |

- Sentinel-only incidents have no device group, so filter them by **severity**. That's why the rules encode
  class × confidence in severity: routing is severity **and** class (class A and class-conflict X Medium alerts are
  severity High, so they page). Before promotion, test it: a class-A Medium (one AIA-05 request to a lab host listed as
  A) must reach the on-call page (review 2).
- Including Sentinel incidents in these notification rules assumes the workspace is onboarded to the unified portal;
  **unverified** for every tenant configuration.
- No webhook, Teams card or Logic App is used for notification.

## 8. Assumptions and unverified columns (also in each YAML's header)

- **NRT and watchlists:** `_GetWatchlist()` and `lookup` are assumed allowed in NRT rules.
- **Saved functions (2026-12-13, §4b):** a scheduled rule's queryPeriod bounds the tables read inside the functions it
  calls; a function body has no separate length limit (the pack holds them to 10,000 characters anyway); parameter
  defaults and positional calls work as in Log Analytics functions.
- **`SecurityAlert.Entities` host objects** carry `HostName` and/or `FQDN`. AIA-06 and AIA-SCORE parse them for both
  Sentinel and XDR-synced alerts.
- **`DeviceEvents` fields** are taken from the MDE schema documentation: ActionTypes `DriverLoad`, `ServiceInstalled`,
  `TamperingAttempt`, `AntivirusDetection`, and `AdditionalFields.ThreatName` / `.ServiceName`. Population varies by
  sensor version.
- **`W3CIISLog`** has no custom-field (request header) columns, and behind a load balancer `cIP` is the balancer.
- **`CommonSecurityLog.RequestURL`** vs `AdditionalExtensions request=` varies per vendor. `DestinationHostName` is often
  empty on inbound traffic, so class falls back to the IP match.
- **Windows:**
  - `row_window_session` windows (AIA-02) start at the first stage and are not fully sliding.
  - 2026-12-13: no `bin()` window remains: AIA-09's 5-min probe window is a sliding self-join per (source, logging server).
- **W3C timestamps** have 1 s resolution; sub-second agents show gaps of 0.
- **Community schema details:**
  - `relevantTechniques` uses parent technique IDs; sub-techniques are named in the descriptions.
  - `lookbackDuration: 30m` follows the YAML time format.
- **`DeviceNetworkEvents.RemoteUrl`** is only partly filled for TLS connections (AIA-12).

## 9. Changes 2026-12-12 (integration pass)

From tuning (items cited by number).

| Rule | Change | Why |
|---|---|---|
| AIA-SCORE | Tempo booster needs ≥ 5 exploit-like requests (was ≥ 10 requests of any kind) and is not added when AIA-07 is the only behaviour; AIA-11o weight 20; `AIA-nnx` titles (03w/08w/11o) parsed | Rec. 1 and 7: tempo on AIA-07 alone double-counted commodity exploit scanners into "agent activity" |
| AIA-07 | ≥ 5 shaped requests with at least half the gaps ≤ 3 s, **or** ≥ 3 distinct .NET build paths (`_4.0.<build>_`) in 5 min (tumbling 5-min bins); per-rule AgentScore 20 | Rec. 2: single-target agents sent 5-12 shaped requests; build iteration is agent/kit behaviour at any pace |
| AIA-08w (new) | Inline page-code request answered 200/500 with no exec and no secret token, Medium; route to the patch owner too | Rec. 3 |
| AIA-03b → AIA-03w | Alert ID AIA-03w; code shape widened (End+Sub, Sub+New, __ctrl, #If, #Const, HttpContext, `<%`), secret tokens add ValidationKey/DecryptionKey/web.config; still 200 only | Rec. 4 |
| AIA-05 | New inline-code branch: code shape + exec/file token (AppDomainAppPath, Directory.GetFiles/GetDirectories, Server.MapPath, File.*, Request.Headers(, WScript.Shell, Process.Start …) answered **200 or 500** | Rec. 5: those requests have no script-page stem, so the old rule never saw them; a 500 can still mean the command ran |
| AIA-09 | Root / default page 200 no longer counts as the follow-up (strong follow-ups count anywhere); gap variation measured within bursts (gaps > 20 s dropped) | Rec. 6, and the analyzer fix for a sweep preceded by a pause |
| AIA-11 | Split by direction: inbound = AIA-11 Low; server (class A-D) outbound to a listed IP = **AIA-11o Medium** (block + notify) | Rec. 7 |
| AIA-01 | Marker regex limited to sentinel-like tokens (see the rule description) | Benign app-pool batch wrapper fired it |

**Test notes.** AIA-01 must fire on `cmd.exe /c echo 5f1c9a2e & whoami & echo 5f1c9a2e` and must **not** fire on
`cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe" in.docx out.pdf & echo Done` (cross-platform
vectors: `../../testlab/aia01_marker_check.py`). AIA-09 must not fire when the only 200 after a probe burst is `/?x=../..`.

**What Sentinel can't express exactly.**
- AIA-07's 5-minute build window is sliding (review 2); AIA-09's 5-minute probe window was a tumbling `bin(5m)` bucket until 2026-12-13 and is now sliding (see "Host kill chain + per-host windows").
- The tempo test is a median (or half-of-gaps) over the run's 30-40 min lookback, not a sliding per-event window like the analyzer.
- W3CIISLog (AMA) has no custom request-header columns, so the header-command form of AIA-05 stays IIS-file/WAF/EDR-only.
- AIA-11o needs a **positive** A–D entry in `AIA_AssetClass` (review 1): an unlisted host connecting to listed infrastructure is AIA-11 (Low). List every server, not only the internet-facing ones.
- Not deployed or parser-validated; run each changed query in **Logs** first.

## 9b. Changes 2026-12-12 (review 1)

Findings of an offline review and how they were applied:

| Rule / file | Change | Why |
|---|---|---|
| AIA-05 | **Command content required**: command-like parameter (cmd/command/c/exec/run/x/arg/code with whoami, ipconfig, net user, type, findstr, certutil, powershell, cmd /c …, URL-decoded with `+` = space), base64 parameter on a new / upload-folder / tempo page, or inline code + exec token. Upload-folder page alone and new page at tempo alone = no alert (hunting). **High only when the source sent ≥ 2 command-bearing requests** to the host in the lookback, else Medium | A visitor opening `/files/report.aspx` (200) or a load balancer polling a newly deployed health page every 2 s was High and could trigger a block (test lab bn05 was an accepted deviation; now a real pass, plus new bn12) |
| AIA-03b (AIA-03w) | One secret-bearing request = Medium; High needs ≥ 2 secret/exec-bearing inline-code requests from the source; code shape case-insensitive; URL-decoded request matched | SPEC "Cross-platform rules"; mixed-case `END+SUB` / `__CTRL` and percent-encoded `%4Dachine%4Bey` evaded it (test lab atk12) |
| AIA-08w, AIA-05 | Code shape `(?i)`, `<%` followed by `+` too, `url_decode(replace_string(x, "+", " "))` | Case and encoding evasion |
| AIA-04a | Web roots only (`__AIA_WEBROOT_n__` for other site roots) | Worker writing a script anywhere outside Temporary ASP.NET Files was High |
| AIA-11 | AIA-11o needs a positive A–D class (`PositiveClass`), not the untagged = B default | An unlisted workstation became "server outbound" (test lab atk13) |
| AIA-03w/05/07/08w/09/10/11 | New `AttackerIP` custom detail (the remote client / listed host) | The playbook blocks only that IP |
| AIA-SCORE | Weight capped by the title's confidence token | AIA-05 / AIA-03w now vary per alert (Medium single, High corroborated) |
| Playbook | Selects exactly one `AttackerIP` from the incident's AIA alerts, fails closed otherwise (also on private/server/allowlisted IPs and Audit); `BlockDays` clamped to ≤ 7 | It banned every public IP entity of the incident, including a public server address or an unrelated client |
| Automation rules | No change needed: they only tag, set severity, assign and (optionally) run the block playbook; **no automation rule isolates**, so neither web-only detections nor A/B hosts can reach isolation from Sentinel (isolation is a Defender instance action, C–E only) | review 1 rule 3 / 4 check |
| AIA-06 | No change: it already joins every anchor row (no `min()`), unlike the Defender rule | Checked against the Defender finding |
| AIA-09 | No change: ≥ 50 paths, ≥ 80 % 4xx, burst cadence, exploit-like follow-up, root page excluded (5-min bins = documented approximation) | Checked against SPEC |

## 9c. Changes 2026-12-12 (review 2)

Findings of an offline review and how they were applied:

| Rule / file | Change | Why |
|---|---|---|
| AIA-05 + AIA-03b (AIA-03w) | **One shared qualifying-request block** (identical text in both rules): one row per request; secret-bearing = code shape + secret token (200), command-bearing = code shape + exec token, a command parameter on a script page, or a base64 parameter that **decodes** (`base64_decode_tostring`) to command content (200/500). **Corroboration = ≥ 2 distinct qualifying requests from one source in a sliding 30 min** (min consecutive gap ≤ 30 min), secret and command requests counted together; High when corroborated, else Medium | Finding S4: one request matching inline exec AND a command parameter counted twice (High), and the 40-min aggregate corroborated two requests 39 min apart. Finding S5: the 03w pre-filter accepted WinSxS / aspnet_webadmin + "web.config" without code shape (two documentation-page hits = High). Cross-cutting rules 2 and 3 (an undecodable / non-command base64 token is not evidence; secret + command corroborate each other). Test lab atk14, atk19, bn15 |
| AIA-06 | Anchors carry confidence and provenance (`AnchorIds` = `AIA-0n:Conf:edr|web`); High only with a High **endpoint** anchor (AIA-01..04), otherwise Medium with `EvidenceSource = web` (notify, no host action); ProgramData/temp service branch needs unsigned evidence (`DeviceFileCertificateInfo` IsSigned false) | Finding S3: a single Medium web request anchored a High alert, and a routine signed service installed from ProgramData within 30 min produced it |
| AIA-03a, AIA-04b, AIA-04a | Web-worker lineage on every branch (03a reflection names, 04b certutil); 04b destination must be a web root, approved deployment tools / staging folders excluded (`__AIA_DEPLOY_TOOL_n__`, `__AIA_EXCLUDE_DEPLOY_FOLDER_n__`); 04a's downloader/decoder writer branch needs the worker as parent | Cross-cutting rule 1 (same defect as Defender S1): an admin `certutil -decode` deployment or MachineKeySection key script was High (test lab bn14) |
| AIA-07 | Build enumeration on a **sliding** 5 min (self-join of the source's build requests) | Cross-cutting rule 7: tumbling bins split three builds that straddled a boundary (test lab atk18) |
| AIA-09 | The qualifying 200 must come **after** the sweep's first 4xx (`F4xx`) | Cross-cutting rule 7: a page visited before the 404 sweep counted as the follow-up (test lab bn16) |
| Every rule (class block) | `AIA_AssetClass` keeps every row (`make_set`, no `arg_max`), host and IP aliases resolved together; more than one class = **X** (severity like A, title `[ClassX]`) | Cross-cutting rule 4: "last row wins" silently turned an A/C conflict into C |
| AIA-11 | AIA-11o positive classification = any A–D membership (a conflict is still a server; response stays notify via X) | Follows the class-block change |
| Automation rules | New rules 23–25 for `[ClassX]` (severity High/High/Medium, `AIA-ClassConflict`, `AIA-Page`, `AIA-NoAutoAction`), class X to the on-call owner, playbook rule excludes `[ClassX]` | Cross-cutting rule 4 (notify only, never a block) |
| Playbook | Also fails closed on a class conflict and on `AIA_Allowlist` Type `Proxy` / `OwnNet` (load balancer, reverse proxy, NAT egress, own public range) | Cross-cutting rule 5: exactly one validated public remote-client attacker IP |
| AIA-05 / 03w / 06 | New `EvidenceSource` custom detail (`web` / `edr`) | Response routing by evidence: web-only never isolates or kills |

## 9d. Changes 2026-12-12 (review 3)

Findings of an offline review and how they were applied:

| Rule / file | Change | Why |
|---|---|---|
| Playbook | **Class A never uses the FortiGate quarantine / banned-user API.** Class A goes to a human-release hold (address object `AIA-HOLD-<ip>` in the district's `ClassAHoldGroup`, referenced by a deny policy; no expiry; release steps in §6) or, by default (`ClassAHoldGroup` empty), notify-only | Finding S1 (playbook sent class A through `banned/add_users` with expiry 0); cross-cutting rule 4 |
| Playbook + every web/edge rule | Rules emit `SupportTime` (newest supporting event); the playbook blocks only for `SupportTime + BlockDays − now` and refuses missing or expired evidence | Finding S2: a fresh 7-day duration on every run let a delayed or re-processed incident extend a block; cross-cutting rule 5 |
| AIA-05 + AIA-03b (shared block) | Corroboration is per **request**, in its own sliding 30 min (previous or next qualifying request of the same source within 30 min); results split by that flag | Finding S3: one minimum gap per source over 40 min was applied to every result (00:00 + 00:01 made an isolated 00:39 request on another host High); cross-cutting rule 6. Test lab atk14, atk19, atk26 |
| AIA-02 | Three distinct stages in a **sliding** 120 s window ending at each stage event (self-join) instead of `row_window_session` | Same defect as Defender finding S4; test lab atk24 (fires), atk25 (0/119/121 s spans 121 s: no fire) |
| AIA-09 | The follow-up 200 must come after the sweep **completes** (`Done` = first time of the 50th distinct path in the window), not after its first 4xx | Cross-cutting rule 6: "404, 200, then 49 404s" fired (test lab bn19) |
| AIA-03b/05/07/08w/09/10/11 | `BlockOK` defaults to false and `AttackerIP` is empty unless one public unicast IPv4 client (`NonPublic` list incl. documentation / benchmarking / multicast / reserved), not proxy/own network (`InfraNets`), not one of our servers, not allowlisted, single-class target; AIA-11 only for the outbound (AIA-11o) branch | Cross-cutting rule 3 (IP validity; inbound AIA-11 never in an automated block set). Test lab atk21, atk22 |
| Playbook | Rule `BlockOK` required; documentation / benchmarking / IETF ranges rejected; hosts' classes re-read from `AIA_AssetClass` at run time (conflict or disagreement = no action); inbound `AIA-11` titles refused at the gate | Cross-cutting rules 2 and 3 (conflict-free classification verified at action time). Test lab atk20 |
| Automation rule 22 | Also `NotStartsWith` `AIA-11 ` / `AIA-SCORE` | Inbound AIA-11 (Low) never in the automated block set |
| AIA-06 | No change: already anchors on actual High endpoint alerts (`SecurityAlert` of the AIA-01..04 rules, whose predicates carry their exclusions) | Checked against cross-cutting rule 1 |
| AIA-01..04 | No change: lineage is process ancestry (initiating process or its parent is the worker); no rule uses an account / app-pool identity, and no rule joins script blocks to processes | Checked against cross-cutting rule 1 (test lab bn17, bn18) |

Actual configured actions (test lab action model, `../../testlab/action_model/sentinel.yaml`): Sentinel analytics and
automation rules only tag, set severity and assign; the **only** automated action is the optional playbook (Contain-light
and Full): `block` (FortiGate quarantine, remaining duration) for classes B–D, `block-hold` (hold group) for class A, on
AIA-03w/05/07/08w/09/11o alerts with `BlockOK`. Isolation is a Defender instance action (`../defender/`).

## 9g. Changes 2026-12-12 (review 6)

| # | Finding | Disposition |
|---|---|---|
| S1 | AIA-04b (same logic as Defender) assigned High without the page being the destination | **FIXED**: parsed output destination required (certutil output argument, `>` / `>>`, `Set-Content`/`Out-File`/`Add-Content -Path`, `File.WriteAll*` / `AppendAllText`); otherwise the file-create rule AIA-04a is the corroborating path. bn26, atk34 |
| class | Raw-event matching used for blocks | AIA-07 and AIA-08 matched exploit words on `tostring(pack_all())` - user agent, referer and cookies included - and AIA-07 feeds the IP block. **FIXED**: `Row = strcat(csUriStem, "?", csUriQuery)` (the request fields only). Test lab bn25 (a forum referer naming `End Sub` / `WScript.Shell` at 1 s: pre-fix AIA-07) |
| class | AIA-09 root exclusion on every branch | The `Strong` follow-up branch accepted a 200 on `/` / the default page. **FIXED**: `where not(IsRoot) and (Strong or Shaped)` |
| class | AIA-04a compile output | `work\Catalina` excluded (as LogScale / Falcon / Sigma) |
| class | Native anchors / host score | AIA-06 anchors only on AIA alerts (no native vendor titles); the score takes each behaviour's confidence from its own per-source alert title (no cross-source corroboration). No change |

## 9h. Changes 2026-12-12 (review 7)

| # | Finding | Disposition |
|---|---|---|
| S1 | AIA-04b (same logic as Defender) read a quoted `>` as a page write | **FIXED**: quote-aware destination regex (balanced-quote prefix; `powershell -c "..."` / `cmd /c "..."` wrapper stripped; `'...'` skipped). bn29 (pre-fix: High), atk34 still High |
| class | Command words as substrings | AIA-05 and AIA-03b `CmdTok` / `DecodedCmd`: whole command token (start of value or after a space / metacharacter / quote / `(` / `\`, followed by end, space, `.exe` or metacharacter). `cmd=netstat_report` = no AIA-05 (bn30, pre-fix: High + block); atk35 positive control |
| class | Pre-action alias resolution | Rechecked: grouped rules resolve the host and every target IP together (review 5); atk36 (name C, address D) = class X, no block. No change |

## 10. Provenance (reuse of existing hunts)

| AIA rule | Derives from |
|---|---|
| AIA-01 | NemesIIS Sentinel hunts 9 and 11 (marker clauses); ARTEX H4 (worker list) |
| AIA-02 | ARTEX H4; NemesIIS Sentinel hunts 4, 8 and 11 (process lists), windowed per SPEC |
| AIA-03a / 03b (03w) | NemesIIS Sentinel hunt 11 / hunt 15 (KeysOrConfig + RanCode) |
| AIA-04a / 04b | NemesIIS Sentinel hunt 7, Defender hunts 4 and 13; ARTEX H4 (certutil) |
| AIA-05 | ARTEX H2 (upload-folder script serving); NemesIIS Sentinel hunt 16 (new page after a write) |
| AIA-06 | New, anchored on the AIA-01..05 alerts |
| AIA-07 | NemesIIS Sentinel hunts 1 and 3 (request shapes); ARTEX H3 (tempo, tightened to ≤ 3 s) |
| AIA-08 | NemesIIS Sentinel hunts 12 and 13 |
| AIA-08w | Analyzer AIA-08w |
| AIA-09 | New (SPEC thresholds); the exploit-like 200 list extends ARTEX H2 |
| AIA-10 | ARTEX H1 |
| AIA-11 | ARTEX H6 and the `ARTEX_AI` watchlist hunts; NemesIIS `iocs/` |
| AIA-12 | ARTEX H5 and H7 |
| AIA-SCORE / AIA-13 | SPEC weights; UA list from ARTEX H3 and NemesIIS Sentinel hunt 17 |

## 9e. Changes 2026-12-12 (review 4)

| # | Finding | Disposition |
|---|---|---|
| S2 | Playbook action-time class check misses IP aliases | **FIXED**: the playbook resolves the incident's host names AND every target IP (new `TargetIPs` custom detail) through the watchlist alias closure (rows sharing a Host or an IP), keeps every membership, and fails closed (`Unresolved` = notify only) when no target can be resolved |
| S3 | AIA-05 `take_any(sIP)` before class resolution | **FIXED** on every grouped rule (03w, 05, 07, 08w, 09, 10, 11, 12): `TargetIPStr = make_set(sIP)` kept through the grouping, classes resolved for every target IP (`mv-apply` + `lookup`), `BlockOK` requires a resolved target |
| S1 | Class A quarantine | **REJECTED** (approved matrix; see `../defender/README.md` §3) |
| class | AIA-09 at completion | **FIXED**: Probing statistics (paths, 4xx ratio, cadence) only over requests up to `Done` (the sweep's completion); the 200 must follow `Done` |
| class | Process joins / worker identity | Checked: no PID self-joins (MDE ancestry fields); `java` only with an app-server command line. No change |

**[ASSUMPTION]** `lookup` inside `mv-apply` and `extract_all()` over the joined class string; not parser-checked.

## 9f. Changes 2026-12-12 (review 5)

| # | Finding | Disposition |
|---|---|---|
| S1 | Playbook: a human-released class A IP could be blocked again when the same incident is re-processed inside the 2-day lookback (freshness only) | **FIXED**: per-IP release watermark in the `AIA_Released` watchlist; the playbook refuses evidence at or before it (`Released`), and fails closed without the watchlist (marker row). Applies to every class |
| S2 | `make_set(sIP, 20)`: more than 20 target IPs could drop a conflicting alias from both the rule's and the playbook's class check | **FIXED** on every grouped rule (03w, 05, 07, 08w, 09, 10, 11, 12): the set is collected with cap 21 so overflow is detected exactly (`TargetIPsTruncated`); a truncated set = class `X`, `BlockOK` false. AIA-09's two-level grouping also counts the per-window sets (`count_distinct`) |
| class | Block lifecycle | Audit rows keep targets + evidence; new companion workflow `<PlaybookName>-Revalidate` revokes on Audit, conflict, class E only, class A under a quarantine, a hold whose target is no longer A, or no stored targets (§6 step 9). Test in §5 |
| class | Expiry per behaviour | Checked: each alert's `SupportTime` is the newest event of that alert's own rule; the playbook takes the newest `SupportTime` of the qualifying alerts it blocks on, each of which independently supports a block. No change |
| class | Endpoint rules (01-04, 06, 08) | Resolve the device's host name only; they are notify-only in Sentinel (device actions are Defender's, on the device itself), so no IP alias can drive an action. No change |


## Review 9 (2026-12-13)

- **Host identity (AIA-SEQ):** `HostKey` is the **full** host name. DeviceName and W3CIISLog `Computer` are used as
  written; a dot-less name resolves only through `IdentityMap` (AIA_AssetClass full names + DeviceInfo names) when
  exactly one full name carries it. Ambiguous / unknown short names: web steps dropped, EDR steps keyed `edr:<name>`.
  `web01.a.example` and `web01.b.example` never combine (test lab atk47). Keep full names in `AIA_AssetClass`.
- **One event = one step:** ImpairHost's process branch anti-joins ProcSteps on DeviceId + ReportId (atk44); FileSteps
  drop writers that are themselves a higher step; a shell-command DECODE on the web side needs the parsed page
  destination (`WebPageDest` = the AIA-04b DEST; `certutil -decode a.txt b.txt` is no step: atk46). AIA-01 carries
  `ABOVE_VERIFY` (atk43).
- **Alert de-dup:** each 15-min run reports only window ends whose newest row arrived in the last 15 min
  (`WindowIngested`), the first per host, and none until 60 min after the host's last AIA-SEQ alert (SecurityAlert
  `EndTime`, `HostKey` custom detail) - once per host per **rolling** 60 min, no fixed buckets. **[ASSUMPTION]** custom
  details parsing and `lookup ... on $left.x == $right.y`.
- **KEY:** reflection verb required with the MachineKeySection / internal member names (AIA-02, 03a, SEQ).

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". **AIA-03a = KEY PROVEN** (`FileName =~ "aspnet_regiis.exe"` - the process image,
never a command-line string - with worker lineage and `-pd` / `-pdf` / `-px`; custom details `AIA_Rule` = `AIA-03a`,
`KeyTier` = `PROVEN`); its incident is the only stand-alone KEY incident on which the analyst applies the matrix High host
response. **AIA-03e = KEY EXPRESSION** (new rule `rules/AIA-03e_MachineKeyExpression_Process.yaml`: the PowerShell key
expression, not an output-only literal; `KeyTier` = `EXPRESSION`, `Response` = `page only (no automated action)`, tag
`AIA-PageOnly`): High severity, pages, a KEY step for AIA-SEQ (the sequence rule is unchanged); the analyst does **not**
isolate on it alone. Sentinel takes no host action itself; the optional playbook blocks only a rule's `AttackerIP`, which
process rules never carry.

**Known limits (residual risk, documented):** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

## Changes 2026-12-13 (10,000-character query limit, saved functions, AIA-04a)

- **Query limit (verified HIGH, peer pilot session):** Microsoft Sentinel accepts at most 10,000 characters of rule query;
  AIA-SEQ (44,577) and AIA-14 (14,329) could not be created, AIA-05 / AIA-03b / AIA-07 only with `//` lines stripped by
  hand. Every `//` comment moved to the YAML header ("Query notes"); AIA-SEQ and AIA-14 now call seven saved workspace
  functions (`functions/`, §4b; deploy them first). Shipped lengths: AIA-SEQ 4,993, AIA-14 8,189, AIA-05 9,458, all
  others <= 8,358; function bodies <= 8,554. Detection logic unchanged (test lab: same matrix, every predicate bound to
  the query text of the rule and its functions; comments in the header never bind).
- **Identity window:** AIA-SEQ's identity map read DeviceInfo over 14 days under a 26-hour queryPeriod (AIA-14: 2 hours):
  it is now `AIA_IdentityMap(idwindow)`, idwindow = the calling rule's queryPeriod (26h / 2h), documented in §4b; the
  test lab emulates exactly what the rule can see. Same for the certificate lookback of AIA-06 / AIA_SEQ_ImpairHost (7d in
  the text -> `ago(2h)` / `ago(26h)`).
- **AIA-04a** (and `AIA_SEQ_FileSteps`): the downloader / decoder branch carries the `__AIA_WEBROOT_n__` placeholders
  (the hard-coded list ignored them; the branch is a subset of the parent-is-worker branch, so no detection changes);
  `__AIA_EXCLUDE_CMS_FOLDER_n__` is a bounded folder prefix (normalised separators, trailing separator, case-insensitive)
  instead of `has_any` (a term match): fill in the **full folder path** (§4 step 4). Lab: `atk82` (uploads2 and another
  site's uploads still fire), `bn56` (the configured folders, written with a trailing separator / in another case, never fire).
- **Watchlist columns through `column_ifexists()`** (field-confirmed: a just-uploaded watchlist returns no rows for a
  few minutes and a by-name column read fails to compile): every rule, saved function and playbook query (Class, Value,
  Type, Owner, Role, Host, IP, ReleasedUtc, WatermarkUtc, Category; `SearchKey` unchanged); fallbacks unchanged (§3).
  Lengths after it: AIA-05 9,458, AIA-07 8,358, AIA-02 8,326, AIA-14 8,189, AIA-SEQ under 5,000; functions <= 8,554.
  Test lab S16 (fixed check, 6 mutations).
- **Test lab guardrail S15** (`testlab/run_tests.py`): query / function body <= 10,000 characters, every called function
  shipped and every function used, every `ago()` inside the rule's queryPeriod, identity window = queryPeriod;
  mutation-tested every run.

## Changes 2026-12-13 (NETRECON distinct event counting; AIA-11 TI lists)

- **NETRECON LDAP burst counted joined rows (verified HIGH).** `AIA_NetRecon` (used by AIA-SEQ and AIA-14) self-joins the
  connection events and grouped the left-hand rows by `HostKey, Via, TimeGenerated, Ing`. Rows sharing a timestamp formed
  one group, each joined every row of the window, and `countif(L2)` counted JOINED rows: 6 LDAP connections from a worker
  child in the same second = 36 >= 30, a false EDR-evidenced NETRECON step that could complete an AIA-SEQ High. Every
  NetConn row now carries `EvKey` (EDR: `DeviceId` + `ReportId` + `Timestamp`; firewall: a hash of the session fields) and
  the LDAP count is the number of DISTINCT keys per window end (`make_set_if(K2, L2)`, summed over the per-IP sets, which
  are disjoint). The internal-IP sweep and port forms (`dcount`) and the spray form (`dcount` of accounts) were never
  affected. Defender's copy (RULE AIA-SEQ / AIA-14) grouped by `ReportId` and was not exposed to the same-timestamp case,
  but counted joined rows too (a duplicated row counted twice): it now uses the same key and distinct count.
- **AIA-09 (same self-join class):** the left-hand side is now the DISTINCT window ends (`SrcIP, TargetHost,
  TimeGenerated`). W3C rows have 1-second resolution, so m requests in one second multiplied `N` / `N4xx` by m and repeated
  every request time m times in the cadence list; the path count and the 4xx share were not affected.
- **AIA-11:** `cluster` (ARTEX_AI) and `category` (NemesIIS_IOC) are read through `column_ifexists()` (they were read by
  name; a just-uploaded list returning no rows made the rule fail to compile). The two lists hold single addresses only
  (§3; `build_feed_lists.py` omits and reports CIDRs).
- Lengths after it: `AIA_NetRecon` 5,090; AIA-09 7,548; AIA-11 7,429; AIA-14 8,189 (unchanged); all <= 10,000. Import
  templates regenerated (`import/`, `--check` OK). Test lab: `bn57`, `atk83`, `atk84`, 8 named mutations, S16 + 2
  mutations (`testlab/README.md`, "NETRECON distinct event counting (2026-12-13)").

## 11. Changes 2026-12-13 (v0.1.2-test "easy import", part A: Microsoft)

**Goal:** a district imports the **same unedited** rule and function files (`import/`) and configures everything through
watchlists, so a fixed-ID re-import of a newer version never wipes a local change.

- **Pilot scope from `AIA_AssetClass`.** Optional column `Pilot` (`yes` / blank; matched as the term `yes`, any letter
  case). When **any** row says `yes`, every Sentinel rule - AIA-SEQ and AIA-14 included - raises alerts **only** for the
  `Host` short names and `IP` addresses on those rows (no alias expansion: put both on the pilot row; a Pilot row WITHOUT a
  Host is invalid and ignored - if only such rows exist, everything alerts); when no row says
  `yes` (or the column is missing), every host alerts. The filter is the line right before the title, applied to the
  alert target **after all correlation** (`HostKey`; web / edge rules also any `TargetIPs`; AIA-SEQ / AIA-14 `ShortKey`;
  AIA-SCORE: scores whose alerts target a pilot host, §11b). Inputs stay complete:
  the FINGERPRINT breadth, the per-host windows and the identity map still see every server (test lab atk87). AIA-06 and
  AIA-SCORE read `SecurityAlert`, i.e. only the pilot hosts' alerts. Test lab S16 checks the column read, the `PilotSet`
  line and that the filter is the last step before the title. `import/gen_sentinel_import.py --filter` still exists for a
  one-off copy, but the watchlist column is the supported way (no re-import needed to change the pilot).
- **Site values from `AIA_Config`** (keys `WebRoot`, `CmsExclude`, `DeployTool`, `DeployFolder`, `InternalNet`; several
  rows per key; read at query time through `column_ifexists`; empty = none). Replaces `__AIA_WEBROOT_n__`,
  `__AIA_EXCLUDE_CMS_FOLDER_n__`, `__AIA_DEPLOY_TOOL_n__`, `__AIA_EXCLUDE_DEPLOY_FOLDER_n__` and `__AIA_INTERNAL_NET_n__`
  in every Sentinel rule and function. Values are plain paths: `/` -> `\`, trailing separators trimmed, one `\` added,
  lower-cased; a value that names no folder below a drive / share is ignored. File paths (AIA-04a, `AIA_SEQ_FileSteps`):
  web root = built-in root **or** the path starts with a configured root (`startswith`); CMS = the same bounded prefix.
  Command lines (AIA-04b, `AIA_SEQ_ProcSteps`, `AIA_SEQ_WebStepsAll`): each configured root (and its `/` spelling) is
  replaced by the built-in token `\wwwroot\` in the lower-cased line, then the **unchanged** destination regex decides -
  district text is only ever compared with `startswith` / `replace_string` / `has_any` / `in~`, never spliced into a regex.
  `DeployTool` = file name (`!in~`), `DeployFolder` = a validated folder (same rules as WebRoot) matched as a fixed string
  (`contains_cs` of the normalised folder + `\` on the lower-cased command line with `/` -> `\`; was `has_any`), `InternalNet` = IPv4 /
  CIDR (`ipv4_is_in_any_range`). Lengths: max rule query 9,794 (AIA-05; 9,830 with the import's version line), max
  function body 9,111 (`AIA_SEQ_WebStepsAll`).
- **Exact rule ID in the title.** `AIA-03a` / `AIA-03e` / `AIA-04a` / `AIA-04b` (were `AIA-03` / `AIA-04`), with the custom
  detail `AIA_Rule`; `AIA_ID` keeps the family ID for AIA-06 (`^AIA-0[1-5][a-z]?`), AIA-SCORE (first 6 characters) and
  the playbook. Defender titles already use `AIA-03` (KEY PROVEN), `AIA-03e`, `AIA-04a`, `AIA-04b`; Sentinel's KEY PROVEN
  is `AIA-03a`. The 04a / 04b rule names now start with their ID.
- **Analyst descriptions + version.** Each YAML has `analystDescription` (2-4 plain sentences: what it catches, severity,
  first step; written to match `docs/RULES-GUIDE.md`); the import templates' `description` is that text under the first
  line `AgenticDetect-Toolkit v0.1.2-test, rule AIA-xx. AIA = AI-agent attack: an intrusion run by an AI agent (an
  LLM-driven attack tool) rather than a person typing commands.` (`--check` requires the definition on every rule), and every query ends with `| extend AIA_Version = "v0.1.2-test"`
  (custom detail `AIA_Version`). The long developer `description` stays in the YAML. `--check` / `--selftest` verify it.
- **In-tenant replays** (`replay/gen_replay.py` -> `replay/queries/<rule>_replay.kql`): the rule's exact shipped logic
  (the import query) with its tables shadowed by `datatable` lets of synthetic events (>= 2 should-fire and >= 2
  near-miss cases from the test lab scenarios, hosts renamed `f1-*` / `n1-*`, documentation addresses, `datetime()`
  literals; `ago()` / `now()` / `ingestion_time()` become `AIA_Ago()` / `AIA_Now()` / `AIA_Ingested()`, no blank line),
  your real watchlists, saved functions carried as `let` functions, expected result in the header (the lab emulation
  over exactly those rows with empty watchlists). Paste one into **Logs** and run it: it reads only. Expect no rows while
  `Pilot` rows exist (the replay hosts are not pilots); AIA-11's fire cases need their addresses on a TI list (header).
- **Test lab:** scenarios atk85-88 / bn58 (pilot host fires / non-pilot silent, no pilot rows = all fire, correlation
  inputs unaffected, configured root + neighbouring CMS folder + empty values, root-only values / neighbour root / CMS
  case / deploy folder near misses), `expected.host_scope`, S16 extended (Pilot, AIA_Config keys, no placeholder, filter
  placement, exact title ID; 17 mutations), 17 named mutations, `checks/sentinel_import.py` (import + replay `--check`,
  drift, mutations). Defender is unchanged: it cannot read watchlists, so its scope stays the device-group / `DeviceName`
  filter and its placeholders stay (`../defender/README.md`).

### 11b. Review fixes (2026-12-13, v0.1.2-test)
- **Folder values (HIGH):** `WebRoot` / `CmsExclude` / `DeployFolder` must name at least one real directory below a drive or
  a UNC share (`C:\x\`, `\\server\share\x\`). A share root (`\\server\share`), a drive root, wildcards
  (`*`, `?`), `..` / `.` components, empty components and other non-path characters are ignored - an ignored value never
  widens an exclusion.
- **DeployFolder (HIGH):** validated like the folders above and compared as a bounded path: the normalised folder with a
  trailing `\`, `contains_cs` on the lower-cased command line with `/` -> `\` (fixed string; never `has_any`, never a
  regex). `C:\` used to become the term `C:` and exclude any command line naming drive C. A folder named on a command line
  without a trailing separator no longer matches.
- **Pilot (MEDIUM):** a `Pilot = yes` row without a `Host` is invalid (the host-keyed rules could never match it). If the
  only pilot rows are IP-only, the pilot scope is off and everything alerts - never nothing.
- **AIA-SCORE (MEDIUM):** the host entities of the alerts behind each score are kept (`ScoreTargets`); while a pilot is
  active a score - host or source IP - is raised only when one of those target hosts is a pilot (was: every source-IP score).
- **AIA-03b renamed AIA-03w (MEDIUM):** file `rules/AIA-03w_MachineKeyExtraction_IIS.yaml` (formerly
  `AIA-03b_MachineKeyExtraction_IIS.yaml`), import file and replay renamed to match; the fixed rule ID (GUID) is unchanged, so
  a re-import updates the same rule. Delete an old `AIA-03b_...json` copy you kept locally.
- Lab: atk89 (share-root / wildcard / `..` CmsExclude and a `C:\` DeployFolder ignored, AIA-04a / AIA-04b still fire), atk90
  (IP-only pilot row = everything alerts), atk91 (a source-IP score whose alerts target no pilot host is not raised),
  `host_scope absent`, named mutations for each fix.
- **review:** the deployment exclusion needs BOTH: the process or its parent is a configured
  `DeployTool` AND a configured `DeployFolder` is on the command line (`not((FileName in~ (DeployTools) or
  InitiatingProcessFileName in~ (DeployTools)) and InDeploy)` in AIA-04b and `AIA_SEQ_ProcSteps`). With no `DeployTool`,
  `DeployFolder` excludes nothing; a junk deploy-folder argument on a worker's decode still fires (lab atk92; bn58 now runs
  its release step under msdeploy).
- **Pilot, what to expect:** During a pilot, AIA-06 and AIA-SCORE are built from `SecurityAlert`, which then holds only the pilot servers'
  alerts, so scores and the multi-alert view can read lower than in a full deployment. That is expected: a pilot is
  watch-only and nothing acts on it. Pilot rows need a Host: IP-only `Pilot = yes` rows are ignored, and if they are the
  only pilot rows the pilot is off and everything alerts (fail-open, never silent); the pre-flight query
  `preflight/aia_preflight_2_watchlists.kql` flags IP-only Pilot rows (WARN).

### 11c. Deploy to Azure + pre-flight (2026-12-13, v0.1.2-test)

- **`deploy/`** (`gen_deploy.py`, stdlib, `--check` / `--buttons`): watchlist templates for every watchlist the rules read
  by name (`AIA_Config`, `AIA_AssetClass` incl. `Pilot`, `AIA_Allowlist`, `AIA_TI`, `ARTEX_AI`, `NemesIIS_IOC`; derived from
  the `_GetWatchlist()` calls) plus `AIA_Released`; header + one fake placeholder row (template rows for `AIA_Config` and
  the `AIA_Released` marker). Stage 1 = 3 watchlists + 7 functions + 5 starter rules (15 resources, 99 KB); stage 2 = all
  19 rules + 7 functions (30 resources, 264 KB). review: every rule and watchlist is behind an opt-in parameter -
  `createPlaceholderWatchlists_OverwritesExisting` (both stages, default false: it replaces existing lists),
  `deployRules` (stage 1, default true for the first deployment; false on a re-deployment),
  `deployStage2Rules_DisablesIfRedeployed` and `includeStage1Rules_DisablesIfRedeployed` (stage 2, default false). Rule /
  function resources come from `import/gen_sentinel_import.py` (identical properties, checked). Limits: 4 MB, 800
  resources (checked). Watchlist apiVersion `2023-02-01` (review 5: `source` = `Local file`, no `sourceType`, per the
  Microsoft ARM reference; checked).
- **`preflight/`** (review: a check is OK only on evidence - recent rows for a table, health rows for the rule
  checks, SecurityAlert rows for the alert count, AIA_AssetClass rows for the pilot / class checks; otherwise WARN
  "unknown"): three read-only queries (each < 10,000 characters, no blank line, time range in the query; Sentinel
  Logs and unified Advanced hunting): data sources + per-rule table readiness (rule -> table map derived from the
  shipped rules by the lab) + IIS fields + IIS-server identity; watchlists, placeholders, Pilot rows (IP-only = WARN),
  classes, Mode and every `AIA_Config` value the rules ignore (the rules' own validation text, verbatim) plus folders
  without a drive or share (field report: `\SharedData\Websites\` passes the validation but never matches a Windows file
  path), DeployFolder / DeployTool pairing; SentinelHealth, AIA rule runs / failures / duplicates and a portal row for
  disabled rules and functions. Web-root finder (+ Defender twin): candidate roots per server from w3wp `\bin\` loads,
  `web.config` and page writes and worker writes, and an explicit "NO EVIDENCE FOUND" row for every known server without
  evidence (field report: PHP servers).
- Test lab: `testlab/checks/sentinel_preflight.py` (gen_deploy `--check`, query hygiene, drift guard against the rules'
  expressions, the evidence-or-unknown semantics, a behaviour battery, 19 mutations), one line in `run_tests.py`.
- **review + field input (2026-12-13):** standalone watchlist templates also create nothing unless
  `createPlaceholderWatchlists_OverwritesExisting` = true; pre-flight 2's missing-list fix says wait 10-15 min, check
  Settings > Watchlists, upload rows when the alias exists, deploy the template only when it does not; pre-flight 3 says
  WARN "no AIA rule runs recorded" when health holds no AIA row and adds one row per AIA rule (successful run observed or
  not); the web-root finders test the ORIGINAL path with the rules' built-in-root regex; new **pre-flight 4** (coverage gaps: web servers that also run FTP / SFTP / WebDAV, the AIA-04a blind spot
  above; InternalNet values with octet 0-255 / prefix 0-32 checks, moved out of pre-flight 2).
- **Review 3:** pre-flight 4 says WARN "coverage unknown" when an evidence table has no rows in 24 h;
  the web-root finders and pre-flight 4 use the rules' exact web-worker list (incl. httpd / apache2 / nginx, php-fpm,
  Java app servers; drift-guarded); pre-flight 1 matches each IIS server against the DeviceInfo / DeviceNetworkInfo
  identities and WARNs without Defender identity data or without a match.

## 12. Role hosting = alert only (design decision 2026-12-13)

`AIA_AssetClass` gets the documented `Role` value **`hosting`** (shared / student web hosting servers; several roles:
`iis;hosting`, any case). The cap lives in the response logic, not in the rules (no analytics-rule query changed, S15 /
S16 untouched): the optional playbook resolves the incident's targets and, when any of them has a `Role` holding the whole
role `hosting` (read through `column_ifexists`), blocks nothing in any Mode or class and comments **"hosting: alert only"**
on the incident; the revalidation workflow revokes an active block whose target became hosting. Alerts, severity,
incidents and the unified-portal notifications are unchanged. Isolation was already an analyst action here: do not
isolate a hosting server from an AIA incident without a person's decision. Test lab S17 (`atk93` / `atk94` / `atk95`).
- **Review 4:** pre-flight 1-4 say in their header that they need Microsoft Sentinel (a Defender-only
  tenant has no `_GetWatchlist`, and a fuzzy union does not cover a missing function; such tenants use
  `aia_find_webroots_defender.kql`); pre-flight 2 says WARN when no pilot host is active (every rule alerts for every host).
- **Hosting role (2026-12-13):** `watchlist_AIA_AssetClass.csv` has an `example-stuweb01` row with `Role = hosting` (alert only,
  no automated action); pre-flight 2 lists the hosting hosts in an INFO row (same word predicate as the playbook,
  drift-guarded) and flags the example row like the others. The deploy watchlist template is unchanged (header + one
  placeholder row; the header did not change).
- **Review 6:** the pre-flight 2 hosting row is WARN unknown on an empty `AIA_AssetClass`; the web-root
  finders keep full device names (a short name is resolved only when it maps to exactly one device, else an "AMBIGUOUS
  NAME: check by hand" row).

review (2026-12-13): the playbook resolves the incident's targets over **all** `AIA_AssetClass` rows first (a row
without a valid Class still links an old name to an address; up to 3 hops, a longer chain = no block), then reads classes
and roles from that set; the revalidation workflow does the same. For AIA-11o the targets are the **source** server, so a
hosting server's outbound connection never gets its remote address blocked.
- **Review 7:** saved functions in both bundles are gated by `deployFunctions_ReplacesExisting` (stage 1
  default true, stage 2 default false; a redeploy replaces local edits and changes enabled rules); pre-flight 3 reports each
  AIA rule's LATEST run (OK only when it succeeded; auto-disable events [ASSUMPTION]; enabled state = portal); pre-flight 4
  keeps full device names with an AMBIGUOUS NAME row like the finders.

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).
- **Unknown Role values + release pinning (2026-12-13, deploy kit):** pre-flight 4 WARNs on `AIA_AssetClass` Role values
  outside dc / scanner / management / hosting (`;`-separated, whole value, any case; list drift-guarded against DEPLOY's
  Role table); every Deploy-to-Azure button and `az deployment group create --template-uri` line is pinned to the release
  tag (`RELEASE_TAG` in `deploy/gen_deploy.py`, checked); there are no Sentinel hunting queries in the pack, so none are
  deployed.

Review 8: `AIA_NetRecon` excludes `scanner` / `management` / `dc` as whole `;`-separated Role values
(`dc;hosting` stays excluded). Re-import the functions; the deploy bundles are regenerated by the deploy kit.

Review 9: the playbook normalises alert host names and stored target names (full + short) before the
alias closure, and the Role regexes accept tabs (`[[:blank:]]`), in the playbook, `AIA_NetRecon` and pre-flight 2.

Review 10: the playbook adds canonical address keys (`IpKeyOf()` = `parse_ipv6`) next to the raw ones, at
action time and in revalidation, so two spellings of one IPv6 address resolve to the same host.
