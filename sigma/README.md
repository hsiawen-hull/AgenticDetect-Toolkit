# Sigma

**Description:** vendor-neutral rules and correlations for each kill-chain step and the host sequence, with an example placeholder pipeline, for SIEMs not covered by a dedicated folder.

**Prerequisites:** sigma-cli / pySigma and the backend for your SIEM.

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

1. Install `sigma-cli` with the backend for your SIEM.
2. Convert the rules **with the example placeholder pipeline**. Replace its documentation-range values with your own
   test lists. For example, replacing BACKEND with your backend's name and EXAMPLE with the pipeline file name:
   `sigma convert -t BACKEND -p pipelines/EXAMPLE.yaml .`
3. Load the converted queries into a **test** SIEM instance as scheduled searches or alerts, with notification only.
4. Correlation rules need a backend that supports Sigma correlations; check yours first.
5. Review results and record false positives per rule.

## Contents

Sigma rules for the AI-agent intrusion behaviours (AIA-01 to AIA-13) of the AIA detection-and-response pack. Every rule
is `status: experimental`, has a UUID `id`, MITRE `attack.*` tags and an `aia.NN` tag so platform notification filters
can route by behaviour. Rules that other rules correlate on carry a `name:`. Correlations use the Sigma v2
correlation format (`event_count`, `value_count`, `temporal`, `temporal_ordered`).

## Files

| File | Log source | Content |
|---|---|---|
| `aia01_web_worker_marker_command.yml` | process_creation | Web worker runs a command that echoes a sentinel-like marker token. Medium VERIFY step signal since 2026-12-13 (was High). Revised 2026-12-12: ordinary words no longer count |
| `aia02_web_worker_risky_steps.yml` | process_creation | 2026-12-13: six Medium step-signal rules `aia02_step_{verify,recon,download,privesc,persist,impair}` ("risky step under a web worker", worker parent required, each excluding the higher-precedence step patterns so one event is one step); `aia02_apppool_identity_hunt` (informational). The 2026-12-12 stage rules and their 3-stages-in-120-s correlations are superseded by `aia_seq_host_sequence` |
| `aia03_machinekey_secret_extraction.yml` | process_creation, ps_script, webserver | review 11: `aia03_key_proven` = KEY PROVEN (the `aspnet_regiis.exe` image under the worker with `-pd/-pdf/-px`; High, the only KEY rule to contain on), `aia03_key_expression` = KEY EXPRESSION (High, **page only**). Before: `aia03_key_read` = KEY (High on its own, 2026-12-13): an ACTUAL key / config-secret read under the worker (MachineKeySection reflection, ValidationKey / DecryptionKey property access, `aspnet_regiis -pd/-pdf/-px`, findstr / Select-String for the `<machineKey>` / `<connectionStrings>` element of web/machine/`*.config`, GetSection, ConfigurationManager.ConnectionStrings); bare key-name tokens = `aia03n_keyname_hunt` (informational; `MachineKeyMonitor.exe` round-8 finding), whole-file `type web.config` = RECON; `aia03_regiis_admin` / `aia03_reflection_admin` without lineage (informational); `aia03_ps_script_machinekey` (informational: 4104 has no lineage); web view: request code reading MachineKey/ConnectionStrings answered 200 (Medium) + `aia03w_corroborated` and `aia03w_mixed_corroborated` = High (IP block + page only) |
| `aia04_web_worker_writes_script_page.yml` | file_event, process_creation | Worker (or verified app-server JVM) writes .aspx/.ashx/.php/.jsp into a web root (WRITE), certutil -decode / FromBase64String into a web-root page under worker lineage (DECODE), new `aia04_write_into_page` (echo / Set-Content / WriteAllBytes into the parsed page destination, no decode verb = WRITE); all Medium step signals since 2026-12-13 (were High); `aia04_decode_admin` without lineage (informational) |
| `aia_seq_host_sequence.yml` | process_creation + file_event | 2026-12-13 **AIA-SEQ (High)**: `temporal` correlation, condition `gte: 3` over ten precedence-filtered step inputs `aia_seq_in_*` (no alerts of their own), group-by `Computer`, 60 min - three distinct steps on one host |
| `aia05_webserver_command_web_shell.yml` | webserver | Command-bearing requests, each Medium: request code that executes / reads a command header (200/500); command parameter to a script page; base64 command parameter (`|base64offset`: the encoded value must contain a command word); logged X-C/X-Cmd headers (X-Path = hunting only, review 7). Union correlation inputs `aia05_command_request` / `aia05_command_nosecret` (no alerts); `aia05_corroborated` (2+ distinct requests from one client in 30 min) and `aia05_mixed_corroborated` (command + secret request) = High; `event_count` web shell at machine tempo (critical). Script served from an upload folder = informational (path-only hunting) |
| `aia07_webserver_exploit_shape_tempo.yml` | webserver | Exploit-shaped request and WinSxS build probe (base rules, informational); `event_count` agent tempo (5 in 15 s, Medium); `value_count` build enumeration (3 distinct paths in 5 min, Medium) |
| `aia08_webserver_injected_code_reached.yml` | webserver | Code-shaped request answered 200/500 without exec/secret code (web view of AIA-08) |
| `aia09_webserver_systematic_probing.yml` | webserver | 4xx base, `value_count` 50 distinct 4xx paths in 5 min, exploit-like 200, `temporal_ordered` burst then 200 |
| `aia10_webserver_llm_endpoint_probe.yml` | webserver | LLM / agent endpoint probing (derived from the ARTEX research rule H1) |
| `aia11_firewall_known_agentic_infra.yml` | firewall | Inbound / non-server traffic with listed infrastructure (low); server-initiated connection to it (`aia11o`, medium) |
| `aia12_server_to_llm_api.yml` | proxy, dns_query | Server reaches or resolves an LLM API / reseller host |
| `aia13_webserver_agent_user_agent.yml` | webserver | Tool/agent UA on an exploit-like request: booster only, `informational` |
| `pipelines/aia_placeholders_example.yaml` | (pipeline) | Example `value_placeholders` pipeline with documentation-range values, so the folder converts out of the box |
| `aia_score_correlations.yml` | (correlations) | Score stand-ins: tempo then shell; verify (AIA-08) then execute (AIA-05); LLM probe and command-parameter shell |
| `aia14_server_internal_recon.yml` | process_creation, network_connection, Windows Security (service security) | 2026-12-13 NETRECON (AIA-14, Medium, alert only): `aia14_netrecon_command` (command form under the worker), `aia14_internal_address_sweep` / `aia14_internal_port_scan` (value_count over Sysmon 3, per `Computer`, 5m), `aia14_auth_spray` (4625 / 4771 value_count per source `IpAddress`, 10m); inputs `aia14_in_internal_connection`, `aia14_in_logon_failure` (informational) |

Not expressible in Sigma and therefore left to the analyzer (`../analyzer/aia_analyze.py`) and the native
Sentinel/Defender/LogScale/FortiSIEM content: AIA-06 (defence impairment within 30 min of AIA-01..05 on one host needs a
join with a "seen" condition across rule families; since 2026-12-13 only its lineage tamper form is a Sigma step), the weighted agent score itself, the
AIA-09 4xx ratio and gap variance, distinct .NET build numbers (AIA-07 counts distinct WinSxS stems instead), and the
asset-class response matrix.

## Placeholders

Rules that need district lists use `|expand` placeholders, resolved at conversion time or mapped to a SIEM
watchlist/lookup:

| Placeholder | Meaning |
|---|---|
| `%aia_ti_ips%` | Agentic-infrastructure IPs: ARTEX feed, NemesIIS attacker list, district TI |
| `%aia_server_ips%` | Server addresses (asset classes A-D) |
| `%aia_server_hosts%` | Server host names as they appear in `Computer` |

Unresolved placeholders make every backend refuse the rule ("Attempt to convert unhandled placeholder"), which is the
safe failure. Supply them with a pySigma processing pipeline passed to sigma-cli with `-p` (several `-p` are allowed:
the placeholder pipeline plus your backend's field-mapping pipeline):

- **Literal lists** - `type: value_placeholders` with the lists under `vars:`. Copy
  `pipelines/aia_placeholders_example.yaml` (documentation-range values; it exists so conversion and tests work out of
  the box), replace the lists, regenerate it from your TI feed and asset list when they change:

  ```bash
  sigma convert -t <backend> -p sigma/pipelines/aia_placeholders_example.yaml -p <backend pipeline> sigma/
  ```
- **SIEM lookup / watchlist** - `type: query_expression_placeholders` with an `expression` your backend understands,
  e.g. for KQL `"{field} in (_GetWatchlist('AIA_TI') | project SearchKey)"`, so the rule follows the list without
  re-conversion. `include:` the three names as in the example.
- **Strip** - `type: wildcard_placeholders` turns them into `*` (rule then matches any address): only for syntax
  checks, never deploy that.

The example pipeline is named `.yaml` on purpose: sigma-cli recurses into `sigma/` with `--file-pattern *.yml` and would
read a `.yml` pipeline as a broken rule.

## Field names

- **webserver:** Sigma web taxonomy (`c-ip`, `cs-method`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs-user-agent`).
  IIS logs spaces as `+` and keeps the NemesIIS payload in `cs-uri-stem` (with U+2028 separators inside the field), so
  the rules match `End+Sub` as well as `End%20Sub`/`End Sub`. Sentinel's `W3CIISLog` uses `csUriStem`, `csUriQuery`,
  `scStatus`, `csUserAgent`, `cIP`: the pipeline must map them.
- **Custom headers:** `cs-x-c`, `cs-x-cmd`, `cs-x-path` exist only if IIS custom logging (or a WAF) records the X-C /
  X-Cmd / X-Path request headers. Without them `aia05_header_command` never fires; the other AIA-05 rules still see the
  payload that reads the header. Since review 7 `cs-x-path` (a filesystem path) is **not command evidence**: it is
  the informational hunting rule `aia05_header_path_hunt` and is in no correlation input.
- **process_creation / file_event / ps_script / dns_query:** standard Sigma Windows taxonomy. The kill-chain
  correlations group by `Computer`; map it to `DeviceName` (Defender), `ComputerName` (Falcon) or the backend's host
  field.
- **firewall / proxy:** `src_ip`, `dst_ip`, `c-ip`, `cs-host`.

## Converting (sigma-cli)

Checked 2026-12-12 with the approved engine (sigma-cli 4.0.1, pySigma 2.1.2, pysigma-backend-sqlite 2.2.0;
venv `~/.local/venvs/aia-sigma`, lock `../testlab/requirements-sigma.lock`):

```bash
~/.local/venvs/aia-sigma/bin/sigma convert -t sqlite --without-pipeline \
    -p sigma/pipelines/aia_placeholders_example.yaml sigma/          # whole folder, one collection: converts clean
```

The test lab runs the converted SQL over its synthetic data (`../testlab/sigma_engine.py`, via `run_tests.py`). Other
backends (kusto, splunk, elasticsearch) were not converted here; check each target before deploying:

```bash
pipx install sigma-cli
sigma plugin list                       # see which backends/pipelines your version offers
sigma plugin install kusto              # Microsoft Sentinel / Defender XDR (KQL)
sigma plugin install splunk
sigma plugin install elasticsearch
sigma check sigma/                      # syntax + validators (convert the folder as one collection)
sigma convert -t kusto -p microsoft_xdr sigma/aia04_web_worker_writes_script_page.yml
sigma convert -t kusto -p sentinel_asim sigma/aia05_webserver_command_web_shell.yml
sigma convert -t splunk -p splunk_windows sigma/                 # correlation support depends on backend version
```

Notes:

- **Correlations reference rules by `name`, across files.** Convert the whole folder in one call, or the references
  in `aia_score_correlations.yml` will not resolve.
- **Backend support for correlations varies.** Some backends convert `event_count` / `value_count` / `temporal` but not
  `temporal_ordered` or chained correlations (a correlation that references another correlation, as in AIA-09 and
  the score file). Where conversion fails, use the native content in `../microsoft/sentinel`, `../microsoft/defender`, `../crowdstrike`,
  `../fortinet/fortisiem` or the analyzer.
- **Custom tags** (`aia.05`, `aia.score`) are outside the Sigma tag namespaces some validators know; if `sigma check`
  warns on them, keep them (the notification routing depends on them) and disable that validator.
- **The `aia.NN` tag and `level` drive routing.** Map level to severity and the tag to the AIA confidence used by the
  response matrix (2026-12-13): high = `aia_seq_host_sequence` (AIA-SEQ), `aia03_key_proven` (KEY PROVEN, tag `aia.response.contain`),
  `aia03_key_expression` (KEY EXPRESSION, tag `aia.response.page_only`: page, never contain; review 11) and the corroborated web
  correlations (`aia05_corroborated`, `aia03w_corroborated`; web-only = IP block + page), medium = the step signals
  AIA-01 / AIA-02 / AIA-04, single AIA-05 / AIA-03w requests, AIA-07/08/09/12 and AIA-11 outbound, low =
  AIA-10/11 inbound, informational = AIA-13 (booster), correlation inputs (AIA-07 base rules) and hunting signals
  (`aia05_upload_dir_script`, `aia03_regiis_admin`) - never route, block or contain on informational.
- **Web-only rules never contain a host** (SPEC, review 1): a High web detection blocks the client IP and pages;
  isolation / kill needs EDR evidence or a human.
- **What a district may automate from these rules (review 3).** Sigma itself acts on nothing; the district's SIEM
  does. Notify on every level except informational. **Role hosting = alert only (design decision 2026-12-13): automate
  nothing - no block, hold, kill, quarantine or containment - for an alert whose target (any alias: `cs-host`, `s-ip`,
  the endpoint host) has an inventory Role holding the whole role `hosting` (`;`-separated, any case)** (shared / student web hosting: users upload
  and run code; coursework `shell_exec` looks like a web shell), whatever the mode or class; notify and page only, and
  revoke an active block whose target became hosting. **Automated IP block** only from a High or Medium webserver /
  firewall rule, and only when the SIEM has computed `block_ok` for the alert: exactly one candidate (`c-ip`, or the
  trusted-proxy client), a **public unicast** address (reject loopback, link-local, multicast, reserved, documentation,
  CGNAT, private and missing), not a proxy / load balancer / own server / allowlisted address, and every targeted host
  in exactly ONE asset class (any conflict = notify only). Expiring 7-day block for classes B-D; **class E = no
  block, notify only** (SPEC matrix: E Medium = notify, E High = isolate on endpoint evidence; a source that reached only
  class E hosts is never blocked, 2026-12-12 matrix fix); **class A = a
  separate human-release block** (its own address object + policy, never an expiring quarantine). Low and
  informational never block; inbound AIA-11 never blocks. **AIA-09 never blocks from Sigma** (review 4 class
  check: Sigma can't express the 80 % 4xx ratio or the burst cadence, so the AIA-09 ordered correlation ("AIA-09 Systematic Probing Followed By An Exploit-Like 200") is an approximation; SPEC
  keeps approximations out of auto-block: notify only). Re-check every active block against the current asset classes
  on each run and revoke it when a targeted host gains a second class (review 4). **Block lifecycle (review 5):**
  keep each block's target (the `cs-host` **and** `s-ip` of every request, memberships combined: a Host header can
  hide a classified address) and its newest supporting event; on every inventory change, and daily, revoke blocks
  whose targets are now conflicted, unresolved, class E only, class A under an expiring block, or no longer class A
  under a hold; **entering Audit revokes every automated block** (empty the block group / EDL and every copy of it a
  firewall loads). **Release watermark:** when a person releases a block, record the address with a watermark (the later
  of the release time and the block's newest supporting event); evidence at or before it never blocks that address
  again, only newer evidence does. Test both before contain-light (`../docs/DEPLOY.md` Phase 2). Sigma alerts never kill, quarantine or isolate (process
  rules included): host actions belong to the EDR-native content (`../microsoft/defender`, `../crowdstrike`). **2026-12-13 (High =
  sequence):** a person (or the district's EDR playbook) may contain a host only on `aia_seq_host_sequence` (AIA-SEQ) or
  `aia03_key_proven` (KEY PROVEN; review 11 - never on `aia03_key_expression`, KEY EXPRESSION, which pages only); never on a step signal (AIA-01 / AIA-02 / AIA-04: notify, plus the validated single-IP block
  of the web rules where they already allowed it).

## Known limits

- Single exploit-shaped requests (`aia07_exploit_shape`) are internet background: dozens of scanner sources per week
  on one host. They are `level: low` and exist to feed the correlations.
- `aia07_tempo` also fires on commodity exploit scanners (about one to four sources per day per host in observed web logs). It is Medium: block with expiry per the matrix, never page on it alone.
- AIA-13 is a booster. Most agents in observed intrusions sent full browser user agents.
- Behind a reverse proxy or load balancer with SNAT, `c-ip` is the proxy for every client: correlations collapse onto
  one address and IP blocks would cut off everyone. Log X-Forwarded-For and group by it instead.
- Web logs reach a SIEM 3 to 10 min late and an agent chain can finish in about 90 s, so these rules notify and drive
  network-wide blocks; prevention belongs to EDR and edge controls (see `../docs/SPEC.md`).

## Changes 2026-12-12 (review 3)

| # | review finding / principle | Change | Status |
|---|---|---|---|
| A4 | base64 command-word match applied to the whole query (benign `p=abcdefgh` plus an encoded `whoami` in another parameter = Medium block) | `aia05_param_b64_command`, `aia05_command_request`, `aia05_command_nosecret`: the three `base64offset` encodings of every command word are written out in ONE regex anchored on `p=`/`c=`/`cmd=`/`x=`/`code=` and the parameter's own value (`[A-Za-z0-9+/%_-]*`), so the word must sit inside the selected value. Test lab bn20 | FIXED |
| A5 | mixed 03w/05: a command+secret request plus a secret-only request gave no High AIA-05 | Three DISJOINT correlation inputs (command-only `aia05_command_nosecret`, both `aia05_both_request`, secret-only `aia03w_secret_nocommand`); new temporal `aia05_both_plus_secret` (both + secret-only, sliding 30 min) = High AIA-05. Coverage of ">= 2 distinct qualifying requests with at least one command": `aia05_corroborated` (command-only/both x2), `aia05_mixed_corroborated` (command-only + any 03w), `aia05_both_plus_secret` (both + secret-only); 03w side unchanged (`aia03w_corroborated` covers both + secret-only) | FIXED |
| rule 1 | lineage = verified process ancestry, never a shared service identity | `IIS APPPOOL\*` identity branches removed from every High rule (AIA-02 stages, AIA-03 process rule, AIA-04 decode rule). A worker PARENT is required; the worker's direct shell child counts through its own command line (`cmd /c whoami`, `cmd /c certutil -decode ...`). Identity-only matches: new `aia02_apppool_identity_hunt`, and `aia03_*_admin` / `aia04_decode_admin` (informational). `aia03_ps_script_machinekey` stays informational: promotion needs a ProcessId + lifetime join in the backend, never host-only. Test lab bn17 | FIXED |
| rule 6 | AIA-02 sliding 120 s | `aia02_stage_download` also matches `certutil.exe -urlcache` (the stage was missed when the binary name carried `.exe`); `aia02_stage_discovery` also matches the command on the worker child's command line. Temporal `timespan: 2m` is sliding on the lab backend: atk24 (0/60/130/170 s) fires, atk25 (0/119/121 s, span 121 s) does not | FIXED |
| rule 6 | AIA-09: the 200 must follow COMPLETION of the sweep | Verified: `aia09_probe_burst` (value_count, 50 distinct 4xx stems) is the first element of a `temporal_ordered` pair, so the exploit-like 200 must come after the burst qualified; test lab bn19 (404, 200, then 49 404s) gives nothing | VERIFIED, no change |
| rule 3 | block eligibility | New "What a district may automate" note above: block only High/Medium web/fw with a validated single public-unicast candidate and a conflict-free target; class A = separate human-release block; Low / inbound AIA-11 never | FIXED (documented; Sigma has no actions of its own) |

## Changes 2026-12-12 (review 2)

| # | review finding / principle | Change | Status |
|---|---|---|---|
| A2 | Routine shell activity can trigger AIA-02 (any `cmd.exe` / PowerShell parent counted as a stage) | Every stage needs verified worker ancestry: a worker parent, or cmd / PowerShell / pwsh as parent **and** `User` = `IIS APPPOOL\*` (the app-pool identity exists only in the worker and its descendants; Sysmon process_creation has no grandparent). Installer / admin shells drop out. Limit: after privilege escalation to SYSTEM a stage loses the identity; the EDR-native rules keep the lineage | FIXED |
| A6 | Sigma misses mixed secret/command corroboration (03w counted only secrets, 05 only commands) | New `aia03w_mixed_corroborated` / `aia05_mixed_corroborated` (`temporal`, 30 min, per `c-ip`) over `aia03w_secret_request` and `aia05_command_nosecret`; the two inputs are mutually exclusive, so one request can never corroborate itself | FIXED |
| rule 3 | Distinct requests, sliding window | `aia05_corroborated` and the tempo correlation count ONE union rule (`aia05_command_request`): a request matching inline exec AND a command parameter is one event on every backend. The sqlite backend evaluates `timespan` as a sliding window (checked in the generated SQL); other backends: check yours | FIXED |
| rule 1 | Host-evidence High needs worker lineage | AIA-03 reflection branch now needs lineage (new `aia03_reflection_admin`, informational); `NT AUTHORITY\NETWORK SERVICE` no longer counts as worker identity; AIA-04 decode rule needs lineage + web-root target, excludes `msdeploy` / Octopus `Tentacle` / Azure DevOps agent (extend), new `aia04_decode_admin` (informational); PowerShell `FromBase64String` into a page added. `aia03_ps_script_machinekey` (4104) is informational: a script block carries no parent, so it cannot prove worker execution; join on ProcessId in the backend to promote it | FIXED |
| rule 2 | Long base64 parameter is not command evidence | `aia05_param_b64_command` already required an encoded command word (`|base64offset`, Sigma's decode-equivalent); documented. An opaque token matches nothing | no logic change |
| rule 7 | AIA-09 200 must follow the sweep; AIA-07 sliding 5-min builds | already `temporal_ordered` (burst, then 200) and `value_count` over a sliding 5 min (sqlite) | no change |
| test lab | ps_script had no lab input | the lab now generates 4104 rows; the ps_script rule executes (informational) | - |

## Changes 2026-12-12 (review 1)

| review finding / principle | Change | Status |
|---|---|---|
| Normal application pages trigger AIA-05 (`aia05_upload_dir_script` High on any 200 in /media/, /files/) | Path-only rule is `informational` (hunting) and no longer feeds the tempo or score correlations; every command-bearing AIA-05 rule is `medium` per request; new `aia05_corroborated` (`event_count` >= 2 command-bearing requests per `c-ip` in 30 min) is the High | FIXED |
| Routine administration triggers AIA-03 (`aspnet_regiis -pd` High regardless of lineage) | `-pd/-pdf/-px` is High only with the worker as parent or cmd/PowerShell as the app-pool identity; standalone use = new `aia03_regiis_admin` (informational) | FIXED |
| Encoding and placement evade the High web rules (inline `<% ... Process.Start ... %>`, `__ctrl` + `File.ReadAllText` in the query, percent-encoding) | `aia05_inline_code_exec`, `aia03w_web_secret_code`, `aia08w_code_reached`: the analyzer's full code / exec / secret token sets as case-insensitive regexes on BOTH `cs-uri-stem` and `cs-uri-query`, accepting the common percent-encodings of the punctuation (`%3C%25` = `<%`, `%2E`, `%23`, `%20`/`%2B`/`+`, `%28`, `%2F`) and bare `ReadAllText` / `MapPath`-style tokens. **Limit:** Sigma has no URL-decode modifier (pySigma 2.1.2 offers none), so percent-encoded letters (`%50rocess`) still evade Sigma; the analyzer decodes, native platforms use `url_decode()` / `urlDecode()` | FIXED (limit documented) |
| AIA-07 base event deployable at Medium (`aia07_winsxs_build_probe`) | Both AIA-07 base rules `informational` (correlation inputs); Medium only on `aia07_tempo` / `aia07_build_enum` | FIXED |
| (principle) AIA-03w single request is not High | `aia03w_web_secret_code` medium + `aia03w_corroborated` (2+ in 30 min) high | FIXED |
| (principle) URL-decoding / case | see above; `contains` matches are case-insensitive in Sigma already, the `|re` rules carry `(?i)` | FIXED (limit documented) |
| `aia07_build_enum` counts distinct stems, not builds | Unchanged: Sigma cannot extract a sub-field; the test lab keeps atk04's ACCEPTED fire | unchanged (documented limit) |

## Changes 2026-12-12 (integration pass)

| Rule / file | Change | Why |
|---|---|---|
| `aia01_web_worker_marker_command` | Condition `... 1 of a, b, c` (not valid Sigma; the real engine refused it, our linter missed it) replaced; marker logic is now one case-sensitive `CommandLine|re` (the pack-wide AIA-01 MARKER): sentinel-like tokens after echo / Write-Output / Write-Host next to a delimiter - UPPER/digit/_ tokens >= 4 chars ending -END/_END/:OK/:FAIL, `...END-<hex>`, ENDNMSS, NEMESIIS*, `__X_DONE__`, mixed hex >= 4 chars - or `whoami & echo X & set /a` | The generic echo sandwich and the case-insensitive `contains '-END'` fired on a benign app-pool batch wrapper. Must NOT match: `cmd.exe /c echo Converting & "C:\Program Files\ExampleConv\conv.exe" in.docx out.pdf & echo Done`; must match `cmd.exe /c echo 5f1c9a2e & whoami & echo 5f1c9a2e` (vectors: `../testlab/aia01_marker_check.py`) |
| `aia12_dns_llm_api` | Same invalid `1 of a, b` condition fixed to `selection_dest and (selection_server or selection_worker)` | Real-engine conversion error |
| `aia11_ti_edge` | Now inbound / non-server only; a server-initiated connection to a listed IP is left to `aia11o` (Medium) | Tuning (direction split) |
| `aia03` process rule | The "shell reads web.config" branch needs the worker as parent, or cmd/powershell running as the app-pool identity (`User` IIS APPPOOL\ / NETWORK SERVICE) | An admin's own PowerShell running `findstr connectionString web.config` fired it (test lab bn01) |
| `aia05_param_b64_command` (new) | Base64 OS command in p/c/cmd/x/code to a script page, `|base64offset|contains`, 200 | The `cmd` shell with base64 parameter `p` (public NemesIIS reporting) was invisible to Sigma (test lab atk02) |
| `aia05_inline_code_exec` | Code shapes also `Sub+New`, `#If+P=` (tokens and 200/500 were already per recommendation 5) | Recommendation 5 parity with the analyzer |
| `aia09_exploit_like_200` | Explicitly excludes `/`, `/default.aspx`, `/index.html` | Recommendation 6 |
| AIA-05 tempo and score correlations | `generate: true` | Without it the referenced High/Medium base rules (inline exec, parameter, upload shell, AIA-08w, AIA-10) are not emitted on their own by sigma-cli |
| `pipelines/aia_placeholders_example.yaml` (new) | Example placeholder pipeline | Whole-folder conversion failed on unhandled placeholders |
| `aia07_build_enum` | Unchanged, limit documented: counts distinct stems, not build numbers | Narrowing the base rule missed real attackers; the test lab records the resulting atk04 fire as ACCEPTED |

Already at the validated values before this pass: AIA-07 5 in 15 s and 3 builds in 5 min (rec. 2), `aia08w_code_reached`
(rec. 3), `aia03w_web_secret_code` (rec. 4). Sigma cannot express the score arithmetic (rec. 1): the tempo booster rule
is the analyzer's / native score queries' job.

## Changes 2026-12-12 (review 4)

| # | Finding | Disposition |
|---|---|---|
| A3 | Any `java.exe` writing a script page fires AIA-04 High | **FIXED**: `java.exe` removed from the High writer list (a file event has no command line); new `aia04_java_appserver_writes_page` (High) matches only the district's **verified** app-server JVM images (`%aia_java_appserver_images%`), excludes `work\Catalina` and `%aia_deploy_paths%` (WAR unpacking). Example pipeline values match nothing until filled. Test lab atk31 / bn22 |
| A1, A2 | Analyzer state / expiry | see `../analyzer/README.md` (v0.14.0) |
| class | AIA-09 approximation | Sigma cannot express the ratio / cadence: AIA-09 is **notify-only** in the district automation guidance (never blocks). Test lab bn21 accepted for Sigma |
| class | Active-block revalidation | district automation guidance: re-check active blocks against current classes each run, revoke on a new conflict |

## Changes 2026-12-12 (review 5)

| # | Finding | Disposition |
|---|---|---|
| class | Block lifecycle / release watermark / alias resolution | District automation guidance extended: every block keeps its targets (Host header AND server IP) and evidence time, is revalidated on every inventory change and revoked on entering Audit (every published copy), and a released address is never re-blocked from evidence at or before its release watermark. Sigma itself acts on nothing; the test lab models it (`testlab/action_model/sigma.yaml`, S10) |

## Changes 2026-12-12 (review 6)

| # | Finding | Disposition |
|---|---|---|
| class | Page-write destination | `aia04_decode_into_page` `selection_target` now requires the script page to be the **parsed output destination** (certutil output argument, `>` / `>>`, `Set-Content` / `Out-File` / `Add-Content -Path`, `File.WriteAll*` / `AppendAllText`), not merely named on the command line. The file-event rules (`aia04_*writes*`) already use the written `TargetFilename`. bn26, atk34 |
| class | Anchor / compile output | `aia04_web_worker_writes_script_page` excludes `\work\Catalina\` as well (the tomcat9/10 service images are writers there) |
| class | Raw-event matching | Every rule names its field (`cs-uri-stem`, `cs-uri-query`, `cs-x-cmd`, `CommandLine`); no keyword (whole-event) searches. AIA-09's root filter covers every follow-up selection. No change |

## Changes 2026-12-12 (review 7)

| # | Finding | Disposition |
|---|---|---|
| S2 | `cs-x-path` (a filesystem path alone) counted as command evidence: `X-Path: C:\reports\annual.pdf` = AIA-05 Medium + block, two such requests = High through the duplicated union predicates | **FIXED**: removed from `aia05_header_command` and from every correlation input (`aia05_command_request`, `aia05_command_nosecret`, `aia05_both_request`, `aia03w_secret_nocommand`); new informational `aia05_header_path_hunt`. Test lab bn30 (pre-fix: Sigma AIA-05 Medium + High) |
| class | Command words as substrings (`cmd=netstat_report`) | `aia05_param_command` / header rules and all four duplicated union inputs: whole command token (start of value or after `+` / `%20` / metacharacter / quote; followed by end, space, `.exe` or metacharacter); `net user`, `cmd /c`, `type` / `echo` + argument keep their shape. bn30, atk35 |
| class | Quoted destination (`echo ">C:\...\status.aspx"`) read as a page write | `aia04_decode_into_page` `selection_target` is quote-aware: anchored at the start, the verb / redirection must be outside quotes (balanced prefix, `^`-escapes skipped; `powershell -c "..."` / `cmd /c "..."` wrapper stripped, its `'...'` strings skipped). bn29 (pre-fix: High), atk34 still High |

## High = sequence (2026-12-13)

Design decision, single definition in `../docs/SPEC.md` "High = sequence (2026-12-13)". What it means in Sigma:

| Rule | Step | Level |
|---|---|---|
| `aia01_web_worker_marker_command` | VERIFY (marker) | medium (was high) |
| `aia02_step_verify` / `_recon` / `_download` / `_privesc` / `_persist` / `_impair` | VERIFY (`whoami` / `hostname`), RECON, DOWNLOAD, PRIVESC, PERSIST, IMPAIR (lineage tamper) | medium (one alert per step event) |
| `aia04_web_worker_writes_script_page`, `aia04_java_appserver_writes_page`, `aia04_write_into_page` | WRITE | medium (were high) |
| `aia04_decode_into_page` | DECODE | medium (was high) |
| `aia03_key_proven` | KEY (KEY PROVEN: the aspnet_regiis.exe image under the worker; review 11) | **high on its own**; the only KEY rule a district may contain on (tag `aia.response.contain`); treat as a key compromise: rotate machineKey and connection strings (review 12) |
| `aia03_key_expression` | KEY (KEY EXPRESSION: a PowerShell key expression; on Sigma also the aspnet_regiis command-position string of the worker's shell child) | **high, page only** (tag `aia.response.page_only`): never contain on it alone; verify the read (executed, or a printed / quoted string?), treat as a potential exposure, rotate when confirmed or unresolved (review 12) |
| `aia_seq_host_sequence` | >= 3 distinct steps, one host, 60 min | **high** (AIA-SEQ) |

- **One event = one step.** Each step rule excludes the higher-precedence step patterns (KEY > PRIVESC > PERSIST >
  IMPAIR > DOWNLOAD > DECODE > WRITE > RECON > VERIFY): `cmd /c net user & echo ENDNMSS` is RECON (it still fires the
  AIA-01 marker alert, which is a separate Medium signal, not a sequence input), `... DownloadFile(...); echo
  NEMESIIS-DL:OK` is DOWNLOAD. A page written by certutil / a decoder is never also WRITE: the file-event WRITE input
  only accepts the worker or a verified app-server JVM as the writer.
- **The sequence = `temporal` with `condition: gte: 3`.** pySigma evaluates a temporal correlation's count as the number
  of DIFFERENT referenced rules in the window (sliding, ending at each event; the lab's SQLite backend reports the
  alert at the event that completes the third step). The first draft used an extended boolean condition (the OR of all
  84 three-step combinations); pySigma 2.1.2 accepts it, but the SQLite backend's compiled query exceeds SQLite's view
  nesting limit above four terms, so the count form ships. Nine inputs, ONE per step: the count is of distinct input
  RULES, so a second WRITE input would count one step twice. WRITE is the file form only (the worker or a verified JVM
  writes the page); a shell echoing / `Set-Content`-ing into a page is a WRITE the native platforms count and Sigma's
  sequence does not (conservative: it under-counts, never over-counts; `aia04_write_into_page` still alerts Medium).
- **Cross-category correlation.** The inputs are process_creation and file_event rules: the backend must support a
  correlation over several log sources (map `Computer` in both). The test lab runs such correlations over one combined
  table with a per-category condition added by its pipeline (what a backend pipeline does with EventID); backends that
  cannot correlate across log sources should drop `aia_seq_in_write_file` (WRITE then does not count in Sigma) or use
  the native `AIA-SEQ` of `../microsoft/sentinel`, `../microsoft/defender`, `../crowdstrike` or `../fortinet/fortisiem`.
- **EDR-only.** Sigma has no web step tied to the host (SPEC: web steps join only where the SIEM holds the server's own
  web log and EDR rows) and cannot express the host-scoped IMPAIR form (driver load / unsigned service after an
  anchor). An in-process chain (case ordering: marker and MapPath inside w3wp, only the page write on the host) stays Medium in
  Sigma. **Lineage limit:** process_creation has no grandparent, so a step counts through the worker's direct child
  (`cmd /c whoami`); a grandchild (w3wp -> cmd -> certutil) counts only through the shell's command line.
- **District automation:** host containment only on `aia_seq_host_sequence` or `aia03_key_proven`; step signals notify (and
  the web rules keep their validated single-IP block path). Web-only Highs still never contain a host.
- **Removed:** `aia02_stage_*` and the two 120-s triple correlations (superseded); the bare `machinekey|validationkey`
  and whole-file config-read branches of the AIA-03 High rule (KEY tightened; round-8 finding).


## Review 9 (2026-12-13)

- **KEY:** `aia03_key_read` (since review 11 `aia03_key_expression` / `aia03_key_proven`), the sequence input `aia_seq_in_key` and every precedence `filter_key` need a reflection
  verb (GetMethod / GetField / GetProperty / GetMember / InvokeMember / BindingFlags) with the MachineKeySection /
  internal key member names, property access or a targeted element read - `MachineKeySectionMonitor.exe --health` is no
  KEY (hunting `aia03n`).
- **Precedence:** `aia01_web_worker_marker_command` carries the same higher-step filters as `aia_seq_in_verify`
  (a marker on a RECON / DOWNLOAD / ... line is that step's signal only).
- **Throttle (deployment requirement, tested):** Sigma cannot throttle. Your backend MUST suppress
  `aia_seq_host_sequence` per `Computer` for a **rolling** 60 min after each alert (once per host per 60 min, never fixed
  buckets) and act only on the first alert; a backend that cannot must route the rule to a person only. The test lab's
  engine implements exactly this (`testlab/sigma_engine.py` `THROTTLE`) and prints the throttled alert count per run.

## Host kill chain + per-host windows (2026-12-13)

Design decisions 2026-12-13 (SPEC "Host kill chain + per-host windows"):
- **Per-host windows (A).** Every web correlation now groups by the source **and** the server-logged identity
  (`group-by: [c-ip, s-ip]`; never the client `cs-host`): AIA-03w / AIA-05 corroboration, AIA-05 tempo, AIA-07 tempo and
  build enumeration, AIA-09 sweep and follow-up, the score correlations. The sequence groups by `Computer`, the AIA-14
  correlations by `Computer` (+ `DestinationIp`) / `IpAddress` (the source host). **Window semantics are
  backend-dependent:** Sigma's `timespan` says how long, not how the backend slides it. Configure the backend to evaluate
  every correlation as a **sliding** window per group (the pySigma sqlite backend the test lab runs does); a backend that
  evaluates fixed, non-sliding intervals can split a chain or a burst across a boundary - on such a backend treat the
  correlations as **alert-only approximations** (route to a person, no automated block / containment). Reviewed window
  entries: `testlab/window_keys/sigma.py` (S13; removing any group-by key is detected).
- **FINGERPRINT (B) is not expressible in Sigma:** the sequence would need a 24-h lookback for the web probes around a
  60-min window of post-exploit steps (two windows), and a temporal correlation cannot take another correlation (the
  AIA-07 / 09 correlations) as an input. `aia_seq_host_sequence` stays EDR steps only; the AIA-07 / 08w / 09 / 10 rules
  still alert on their own (source-IP logic unchanged). The 2026-12-13 narrowing (FINGERPRINT = targeted probing only:
  exploit-shaped, or a source that probed at most `FP_MAX_SERVERS` = 2 servers of the site) changes nothing here; a
  district building its own sequence on a SIEM must apply it (SPEC "FINGERPRINT = targeted probing").
- **NETRECON (design addition):** the command form (`net ... /domain`, `nltest`, `dsquery`, `Get-AD*`, PowerView-style,
  scanners, ping / Test-Connection loops, `_ldap._tcp`) is a new sequence input `aia_seq_in_netrecon` and a Medium step
  signal `aia14_netrecon_command`; it ranks between WRITE and RECON (`aia02_step_recon`, `aia02_step_verify`, `aia01` and
  the RECON / VERIFY sequence inputs exclude it: one event = one step). New file `aia14_server_internal_recon.yml`:
  `aia14_internal_address_sweep` (Sysmon 3 network_connection, Initiated, internal destination: value_count of
  `DestinationIp` >= 20 per `Computer` in 5m), `aia14_internal_port_scan` (value_count of `DestinationPort` >= 15 per
  `Computer` + `DestinationIp` in 5m), `aia14_auth_spray` (Windows Security 4625 / 4771 on the DC: value_count of
  `TargetUserName` >= 10 per `IpAddress` in 10m; normalise `::ffff:` IPv4-mapped addresses). All Medium, **alert only,
  never an IP block** (the source is our own server). New placeholders: `%aia_internal_prefixes%` (RFC 1918 + your
  ranges), `%aia_netrecon_excluded_hosts%` / `%aia_netrecon_excluded_ips%` (district scanners, monitoring / backup /
  management servers, SCCM / Intune, domain controllers) - see `pipelines/aia_placeholders_example.yaml`.
  **Not covered in Sigma:** the LDAP burst from a child of the worker (Sysmon 3 carries the image, not its parent) and the
  burst / spray forms as sequence steps (a correlation cannot feed the temporal sequence; the EDR / SIEM platforms count
  them). Test lab: atk56 (AIA-14 at the 20th address, +139 s; AIA-SEQ accepted as not expressible), atk57 (auth spray via
  the new lab `security` category from `windows_security.jsonl`), bn33 / bn34 (nothing).

## Review 11 (2026-12-13): KEY PROVEN vs KEY EXPRESSION (design decision)

SPEC "Cross-platform rules". `aia03_key_read` is split: **`aia03_key_proven`** (Image endswith
`\aspnet_regiis.exe` + the decrypt / export switch + a web-worker parent; level high, tags `aia.key.proven`,
`aia.response.contain` - the only stand-alone KEY rule a district may contain on) and **`aia03_key_expression`** (the
round-10 predicate: PowerShell key expression, and on Sigma also the aspnet_regiis command-position string of the worker's
shell child; level high, tags `aia.key.expression`, `aia.response.page_only` - page, never contain on it alone). Sysmon
process_creation has no grandparent: `w3wp -> cmd -> aspnet_regiis` is KEY PROVEN only with a backend ParentProcessGuid
join; without one it pages through `aia03_key_expression`. `aia_seq_in_key` is unchanged.

**Known limits (residual risk, documented):** a printed key string inside a larger script (a mixed statement, a here-string, a comment, a double-quoted `$x.ValidationKey`) still matches KEY EXPRESSION and still counts as **one KEY step** in AIA-SEQ. A sequence High also needs two other distinct steps on the same host within 60 min, at least one EDR-seen; the KEY step alone never acts.

## Role hosting = alert only (design decision 2026-12-13)

The district automation guidance ("What a district may automate") now says: automate nothing for an alert whose target
has an inventory Role containing `hosting` (shared / student web hosting servers), in any mode or class; the rules
themselves are unchanged. Test lab S17 (`action_model/sigma.yaml` `hosting_cap`).

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).
