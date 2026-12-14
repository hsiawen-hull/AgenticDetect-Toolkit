# Raw-log analyzer

**Description:** a standard-library Python tool that reads exported IIS and firewall logs, applies the web-side detections, scores sources, and recommends (never performs) a response, including an expiring block-list file.

**Prerequisites:** Python 3 and exported logs; for sites without a SIEM.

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

1. Export IIS W3C logs (and, optionally, firewall logs) from a **test** or historical period to a local folder.
2. Run the analyzer in its default **audit** mode. It writes a report and a list of block **candidates** only; it never
   acts on anything.
3. Review the report, then tune the allowlist and asset-class CSV.
4. **Don't feed its output to a firewall** during testing.

## Contents

For sites without a SIEM, or for a second look at raw logs. Standard-library Python 3 (tested on 3.14), one file,
no dependencies. Run it with `python3 -I`.

**What it does:** reads raw IIS W3C logs and firewall exports, scores each source IP for AI-agent / machine-driven
intrusion behaviour over sliding 30-minute windows, and writes a JSON report, a Markdown report and an EDL-style block
list. **What it does not do:** it sends nothing on the network, executes nothing found in a log and changes nothing.
Every "action" in its output is a recommendation for your own change process.

## Quick start

```bash
python3 -I aia_analyze.py selftest
python3 -I aia_analyze.py analyze --iis /path/to/W3SVC1 /path/to/W3SVC2 \
    --fw fw_export.csv --assets assets.csv --allowlist allow.txt --ioc blocklist_ip.txt \
    --mode audit --out-dir ./aia-out --prefix site_20260105
```

Outputs in `--out-dir`: `<prefix>.json` (everything), `<prefix>.md` (readable report), and depending on `--mode`:

- **`audit`** (default): `<prefix>_AUDIT_block_candidates.txt` only, a labelled report of what contain-light / full
  *would* block. Every line is a `#` comment, so it is not a loadable list. No block list, no state file, no EDL.
- **`contain-light` / `full`**: the block state `aia_block_state.json` (or `--block-state PATH`) is updated, expired
  and allowlisted entries are dropped, and the loadable lists are **regenerated from the state** with unexpired entries
  only: `aia_edl.txt` (one IP per line with `# expires=... score=... aia=...`) and `aia_edl_plain.txt` (bare IPs) next to
  the state file, plus the same content as `<prefix>_blocklist.txt` / `<prefix>_blocklist_plain.txt`. Point the
  firewall's EDL / threat feed at `aia_edl_plain.txt`. Every change to the state is logged to
  `aia_block_state.json.log.jsonl` (who, what, why, undo).

**Expiry is enforced by regeneration, not by a reviewer.** A block expires 7 days after the **newest qualifying
event** of its source (not after the run time), and re-analysing the same or older logs never renews it (review 2).
Class A entries never expire and leave only through `release`. Review 3: the expiry counts only from events
that **independently support the block** (a High or Medium behaviour hit; boosters, AIA-10 and inbound AIA-11 list hits
never move it), and `release` leaves a **tombstone** in the state (`released.<ip>.watermark_utc` = the newer of the
release time and the entry's newest supporting event): replaying the same or older logs never re-blocks a released
address; only strictly newer qualifying evidence does (and clears the tombstone; audit-log `reblock-after-release`).

**Mandatory before contain-light / full (review 2):** a scheduled `refresh` (cron / Task Scheduler, at least daily)
**and** a firewall EDL / threat-feed reload at least as often (FortiGate external threat feed refresh rate, PAN EDL
recurring check). Without both, a 7-day block stays enforced for as long as the analysis stops running. Test it end to end
**with no new logs**: put a test entry (documentation address, e.g. `203.0.113.9`) in the state with an expiry a few
minutes ahead, wait, confirm that `refresh` alone drops it from `aia_edl_plain.txt` and that the firewall's loaded list
no longer has it after its own reload. Record the test.

**Release watermark.** A released address is never re-blocked from evidence at or before its release: only strictly newer qualifying evidence re-blocks (the tombstone above; verified again in review 5).

**Active blocks are re-validated every run (review 4).** A block is only as good as the classification it was
made under. Each block-state entry stores the hosts the source targeted. Every `analyze` run, and every `refresh
--assets <assets.csv>`, re-resolves those targets (plus any host the current logs show the source reaching) against
the **current** asset list: a target now in two classes (any combination) or a target set that is now class E only
**revokes** the entry (audit log `revoke-revalidation`; it leaves the EDL at once). **Review 7 (v0.17.0): the
hold / expiry mechanism must match the current class.** An entry with **no stored targets** (written before v0.14.0,
or by hand) cannot be re-checked and is **revoked** (was: kept and logged once). An **expiring** entry whose target is
now class A is **revoked**; it becomes a class A human-release hold only through fresh evidence - a qualifying event
newer than the stored one in the current run, whose own decision is class A (`convert-to-hold` in the merge, audited);
replayed evidence never does (was: every such entry silently became indefinite). A class A **hold** whose target is no
longer class A is **converted** only to the current run's own expiring decision for that source (current class, 7 d
from its newest supporting event, unexpired; `convert-hold-to-expiring`, audited, never extended), otherwise
**revoked** - so `refresh --assets` (no new evidence) revokes it (was: the hold stayed indefinite). Pass `--assets` to
the scheduled `refresh` so an inventory change takes effect without new logs. **Expiry** counts only from events whose own
confidence (High / Medium) **and own target class** permit a block: a later Medium on a class E endpoint never
extends a server's block.

**Switching to Audit revokes (review 2).** `analyze --mode audit` with an existing block state (`--block-state`, or
`aia_block_state.json` in `--out-dir`) archives the state to `aia_block_state.json.audit-revoked-<as-of>.json`, empties
it, regenerates `aia_edl.txt` / `aia_edl_plain.txt` as header-only files (the firewall loads an empty list) and logs a
`revoke` entry per IP plus a `mode-transition` entry (undo: restore the archive and run `refresh`).
**Review 5: every published copy.** `analyze` also writes `<prefix>_blocklist.txt` / `<prefix>_blocklist_plain.txt`
next to the report, and a firewall may load one of those. Each copy is registered in the state (`published_copies`)
when it is first written, and **every** later state change regenerates **all** registered copies together with
`aia_edl*.txt`: `analyze`, `refresh` (expiry), `refresh --assets` (revalidation), `release` and the Audit revocation
(header-only; Audit never creates a block-list file, it only empties existing ones and logs
`mode-transition-copies`). So no loadable copy stays stale or keeps blocking. A copy written by v0.14.0 or earlier under
the current `--prefix` is emptied on the Audit switch as well; any other old copy must be deleted by hand once.

```bash
# crontab: 05:15 daily
python3 -I aia_analyze.py refresh --block-state /srv/aia/aia_block_state.json --allowlist /srv/aia/allow.txt --assets /srv/aia/assets.csv
python3 -I aia_analyze.py release --block-state /srv/aia/aia_block_state.json --ip 203.0.113.9 --by jdoe --why "FP"
```

## Inputs

| Input | Notes |
|---|---|
| `--iis` | Files or directories (recursive), plain `.log`, `.gz`, or `.zip` (one nested zip level, read in place). `--member-glob` narrows the files (e.g. `'u_ex2610*.log'`). Every `#Fields:` header is honoured, including a change mid-file. Records are split on `\n` only, because U+2028/U+2029/U+0085 occur inside fields of real exploit requests (Python's `splitlines()` would break them). Records with extra spaces in `cs-uri-stem` are realigned from the right. |
| `--iis-clock-offset-hours` | Added to W3C times (W3C is UTC). Use it when a server clock is skewed; gaps and scores do not depend on it. |
| `--xff-field`, `--trusted-proxy` | Behind a reverse proxy / load balancer with SNAT, `c-ip` is the proxy for every client. Log X-Forwarded-For as a custom field and name it here (`X-Forwarded-For` or `cs(X-Forwarded-For)`). **X-Forwarded-For is client-controlled (review 2):** it is used only when the immediate peer (`c-ip`) is a `--trusted-proxy`; without `--trusted-proxy` it is ignored (warning). Through a trusted proxy the chain is read right to left, skipping trusted proxies, and the first untrusted hop is the client; a missing / malformed chain, or a selected hop that is internal or not unicast, fails closed: the source is reported as `xff-unattributed(via <proxy>)` and never blocked. Trusted proxies themselves are never blocked. Prerequisites before any automatic block behind a proxy: the proxy overwrites or appends XFF (never passes a client's value through unchecked), every proxy address is in `--trusted-proxy`, and an end-to-end test (a request with a forged XFF straight to the server and one through the proxy) shows the right attacker address. Otherwise keep IP blocking off for those sites. The analyzer warns when one internal address carries more than half the requests. |
| `--fw` | FortiGate `key=value` text logs (auto-detected), or CSV. CSV profiles: `pan-session` (TimeGenerated, SourceIP, DestinationIP, DestinationPort, DeviceAction, ApplicationProtocol, ...), `pan-hourly` (Hour/FirstSeen aggregates with Sessions), `pan-native` (PAN-OS GUI export: Receive Time, Source address, ...), `fortigate-csv` (date, time, eventtime, tz, srcip, dstip, dstport, action, app, hostname; `eventtime` - an s/ms/us/ns epoch, always UTC - wins and is used alone, `date`+`time`+`tz` is the fallback when it is empty). Validated on real data: FortiGate key=value, `pan-session`, `pan-hourly`; `pan-native` and `fortigate-csv` are mapped from vendor column names and exercised on the synthetic test-lab exports and the selftest, not yet on a real export. `--fw-map time=COL,src=COL,dst=COL,...` for anything else. `--fw-tz-offset-hours` for times without a zone (FortiGate `tz=` is used when present). |
| `--assets` | CSV with columns `Host`, `IP`, `Class` (A-E). Every row is kept and a row's Host and IP are aliases (review 2): a host in more than one class (any combination, e.g. A+C or C+D, by name or by address) is a **conflict** and fails closed: notify only, no block / kill / isolation, `response.asset_class` = `conflict:C+D`, `response.class_conflict` = true. Untagged hosts (absent, or with an empty / unknown class) are class B **for the response only**. "Is a server" needs a positive A-D class: AIA-11o and AIA-12 only consider hosts tagged A-D (AIA-12: or every internal source with `--aia12-all-internal`). Asset addresses are never put on the block list. |
| `--allowlist` | IPs/CIDRs (partners, the district's own vulnerability scanners and MDR, security-center egress). Allowlisted sources are still scored and reported, never put on the block list. UA-based exemptions are deliberately not supported (UAs are spoofable). |
| `--ioc` | One IP or CIDR per line, `#` comments allowed (the NemesIIS-Project `iocs/blocklist_ip.txt` format). Several files allowed. |
| `--internal-nets` | Defaults to RFC 1918, CGNAT, loopback, link-local, ULA. Internal sources are never put on the block list. |

Example `assets.csv`:

```csv
Host,IP,Class
dc01,10.0.0.10,A
www,10.0.5.20,B
dept-web,10.0.5.30,C
```

## Behaviours and score

| ID | Seen as | Confidence / weight |
|---|---|---|
| AIA-05 | **Command content required:** request carries page code that executes / reads a command header / writes or downloads files (200 or 500); command-like `c`/`cmd`/`exec`/... parameter (plain or base64) to a script page (200); logged custom header with a command. A script page served from an upload/attachment folder with no command content is a *hunting signal* (report section "Hunting signals"), never scored or blocked | High 40 when corroborated (2+ distinct command requests from the source in the window); a single request Medium 20 |
| AIA-03w | Request code touching MachineKey / ValidationKey / DecryptionKey / ConnectionStrings / web.config, answered 200 | High 40 when corroborated (2+ distinct secret- or command-bearing requests in the window), else Medium 20 (`tuned` only) |
| AIA-07 | Exploit-shaped requests (inline page code, WinSxS/aspnet_webadmin, dot-segment and cookieless traversal, encoded traversal, SQLi/JNDI/LFI shapes) in the window at agent tempo, or 3+ distinct .NET build paths within 5 min (`aia07.build_window_min`) | Medium 20 |
| AIA-08w | Code-shaped request answered 200/500 with no exec/secret code in it (the injected page compiled; e.g. marker probes) | Medium 20 (`tuned` only) |
| AIA-09 | 50+ distinct paths in 5 min, 80%+ 4xx, gap CV <= 1.0 (tuned: CV over in-burst gaps only; a gap > 20 s splits bursts, so one pause cannot hide a steady sweep), then a 200 on an exploit-like path (exec/shell/secret/sensitive file, or an exploit shape on a path other than the site root `/`) within 30 min | Medium 20 |
| AIA-10 | LLM / agent endpoint paths (`/v1/models`, `/api/chat`, `/.well-known/ai-plugin.json`, ...) | Low 5 |
| AIA-11 | Source (web) or peer (firewall) on an `--ioc` list | Low 5 |
| AIA-11o | An internal host with a positive class A-D in `--assets` connects out to a listed address (firewall); an unlisted host is AIA-11 | Medium 20 (`tuned` only) |
| AIA-12 | Asset-file server to an LLM API host or app (firewall hostname/app fields) | Medium 20 |
| AIA-13 | Tool/agent UA on an exploit-like request | Booster 5 |
| tempo | At least half the gaps <= 3 s across >= N signal (exploit-like) events in the window | Booster 15 |

Score = the best 30-minute window per source: each distinct behaviour adds its weight once; boosters count only when
a non-booster behaviour is present. Bands: >= 60 "agent intrusion likely", 30-59 "agent activity", < 30 "noise".
Per-host scores (all sources against one host) are reported too.

**Profiles:** `--profile spec` reproduces the SPEC values as first written. `--profile tuned` (default) applies the
changes from the 2026-12 tuning: AIA-07 needs 5 (not 10) shaped requests or 3+ build paths, the tempo booster needs
5 signal events and does not add to AIA-07 alone (AIA-07 already contains tempo), and the web views AIA-03w, AIA-08w
and AIA-11o are on. `--config file.json` overrides any value, for example:

```json
{"weights": {"Medium": 20, "tempo": 15}, "aia07": {"min_events": 5}, "block": {"expiry_days": 7, "min_score": 0}}
```

## Response recommendation

Per source: confidence = the highest confidence among the behaviours in its best window (boosters excluded); asset
class = the most critical class among ALL the hosts it hit (any conflict on any of them = notify only; review 3); the SPEC matrix (class x confidence) gives the actions;
`--mode` filters them:

- `audit` (default): everything is shown as "AUDIT (notify only), would: ..."; no block list is written.
- `contain-light`: blocks are recommended; isolation is marked "needs human approval".
- `full`: the matrix as written, except host-side isolation / kill / quarantine, which this tool always marks
  "human-approved (web/firewall evidence only; needs EDR confirmation)": web-only evidence never contains a host.

An IP goes on the block list (contain-light / full) when the matrix says block, it is the source of the activity, it
is not allowlisted, not internal, not one of the asset-file addresses and a **public unicast** address (review 3:
private, documentation, CGNAT, multicast, reserved, loopback, link-local and malformed addresses are never blocked), the
confidence is High or Medium (Low never blocks), and its score is at least `block.min_score` (default 0, so Medium
detections block per the matrix). Expiry is 7 days after the source's newest event that independently supports the
block (a High / Medium hit; evidence already more than 7 days old blocks nothing); class A has no expiry (human
release, which leaves a tombstone so the same evidence never re-blocks).
A source behind a trusted proxy that cannot be attributed, a trusted proxy and a host with conflicting asset classes are
never blocked. Each `sources[].response` carries `block` plus `block_reason` or `no_block_reason`; each
`behaviours[]` entry carries its own `confidence` and `via` (web / fw). Never recommended on any class: disabling
accounts, deleting files, wiping.

## Safety notes

- Log content is hostile. It is only matched with regular expressions; base64 values are decoded (bounded) for
  classification and never run. The Markdown report escapes control, bidi and line-separator characters and wraps
  target text in code spans.
- Zip members larger than `--max-member-mb` (default 1024) are skipped with a warning.
- The block list is a recommendation. Review it before loading it into a firewall, and keep the allowlist current: a site's own vulnerability scanner and its MDR scanner are typically the main non-attacker entries.

## Changes 2026-12-12 (review 3, v0.13.0)

| # | review finding / principle | Change | Status |
|---|---|---|---|
| A1 | class resolution saw only the 5 most-hit hosts | `respond()` resolves the class over EVERY targeted host (`all_hosts`); `targeted_hosts` in the report stays the top 5 (display only). A conflict on any targeted host = notify only. Selftest: 6th host C+D | FIXED |
| A2 | expiry from the newest hit of any behaviour | `last_event` = newest event whose behaviour is High or Medium at that moment (independently supports the block); boosters, AIA-10 and inbound AIA-11 (Low) never renew. A window with no supporting event blocks nothing. Selftest: Medium command day 0 + Low IOC hit day 3 -> expiry day 7 | FIXED |
| A3 | class A exempt from stale-evidence check; replay after release re-blocks | `release` writes a tombstone (`released` in the state, watermark = max(release time, entry's newest supporting event); `release --as-of` optional); `merge_state` skips evidence at or before the watermark (the report's `block` is cleared too) and re-blocks only on strictly newer evidence. Audit-mode revocation keeps the tombstones. Selftest + test lab atk23 | FIXED |
| rule 3 | block eligibility | Defaults false; true only for ONE public unicast address (`public_unicast()`: loopback, link-local, multicast, reserved, unspecified, private, documentation, benchmarking and CGNAT rejected; IPv4-mapped unwrapped) that is not internal / own / trusted proxy / allowlisted, at High or Medium. Low never blocks. **Test-only switch** `--lab-public-nets CIDR ...` (hidden from `--help`): the test lab and selftest treat the documentation ranges their synthetic attackers use as public. Never set it in production | FIXED |
| rule 3 | AIA-11o destination blocks | The listed remote address goes through the same validation, the conflict check on the internal server, and the class A lifecycle (no expiry, human release + tombstone). Test lab atk22 | VERIFIED |
| rule 6 | AIA-09: the 200 must follow COMPLETION of the sweep | The follow-up must come strictly after (by position) the request that made the sweep qualify, so a 200 inside the sweep or the 200 that itself completes the distinct-path count never counts. Selftest + test lab bn19 | FIXED |

Selftest: 83 checks (was 75).

## Changes 2026-12-12 (review 2, v0.12.0)

| # | review finding / principle | Change | Status |
|---|---|---|---|
| A1 | Spoofed X-Forwarded-For can block a victim (XFF trusted from any client without `--trusted-proxy`; one address picked from ambiguous chains) | `select_client()`: XFF used only when `c-ip` is a configured trusted proxy (ignored + warning without `--trusted-proxy`); right-to-left walk skipping trusted proxies; malformed / missing / internal client hop = `xff-unattributed(via proxy)`, never blocked; trusted proxies never blocked; `--xff-field` accepts `cs(Name)` | FIXED |
| A3 | Audit leaves an existing active EDL in place | `--mode audit` with an existing state revokes: state archived and emptied, EDL files regenerated header-only, `revoke` + `mode-transition` audit-log entries with undo | FIXED |
| A4 | Reprocessing old logs extends blocks indefinitely (expiry from run time; merge extended it) | Expiry = newest qualifying event + 7 d; `merge_state` renews only on a strictly newer `last_event_utc`; evidence older than 7 d creates no block; README requires scheduled `refresh` + firewall EDL reload, tested end to end without new logs | FIXED |
| A5 | Conflicting asset classes silently overwritten (last CSV row wins) | `load_assets` keeps every membership, resolves Host/IP aliases together; any multi-class host = `conflict:<classes>`, notify only, no block / host action | FIXED |
| A6 (analyzer side) | Mixed secret + command corroboration | AIA-05 is now High on >= 2 distinct 03w-or-05 requests (AIA-03w already counted the union); host score counts the union of distinct requests | FIXED |
| rule 2 | Long base64 parameter is not command evidence | already decoded and required command content; an undecodable long base64 value in a command-style parameter is now a hunting entry (never scored or blocked) | FIXED (hunting signal added) |
| rule 7 | AIA-09 follow-up must FOLLOW the sweep | the qualifying 200 must be at or after the moment the sweep qualified (was: up to 5 min before) | FIXED |
| rule 7 | AIA-07 build window | already a sliding 5-min window ending at each shaped request | no change |

Report additions: `behaviours[].via`, `response.block_reason` / `no_block_reason` / `last_event_utc` /
`class_conflict`, `blocklist[].last_event_utc`, state entries `last_event_utc`, `meta.audit_revocation`. Selftest 60
-> 75 checks.

## Changes 2026-12-12 (review 1, v0.11.0)

| review finding / principle | Change | Status |
|---|---|---|
| Audit mode emits block entries (`respond()` set `block` before the mode check; the EDL included them) | `response.block` is false in audit; `response.block_candidate` carries the would-block decision; audit writes only `<prefix>_AUDIT_block_candidates.txt` (all lines `#`), no block list, no state | FIXED |
| Normal application pages trigger AIA-05 (`/media/gallery.aspx`, `/files/download.php` answered 200 = High) | AIA-05 needs command content; upload-folder page hits without it are hunting signals only; a single command request = Medium, High needs 2+ distinct command requests from the source in the window | FIXED |
| Trivial encoding / placement evade High web rules | Code-shape regexes case-insensitive (`RE_SHAPE`, `RE_CODE`), `<%+` (IIS logs spaces as `+`) accepted, matching over raw + percent-decoded (2 passes) + plus-as-space copies of stem and query; parameter names decoded | FIXED (the analyzer already applied the token sets to stem and query) |
| Build enumeration uses the 30-min scoring window | `aia07.build_window_min` = 5 (both profiles) | FIXED |
| Plain EDL has no enforced expiry | Block state + EDL regenerated with unexpired entries every run; `refresh` (cron) and `release` subcommands; audit log | FIXED |
| (principle) AIA-03w single request is not High | 03w High only when corroborated (2+ secret- or command-bearing requests) | FIXED |
| (principle) AIA-11o needs a positive A-D class | unlisted / blank-class hosts are AIA-11 (Low); blank-class rows no longer count as servers for AIA-12 either | FIXED |
| (principle) block only the attacker source IP, fail closed | never blocks asset-file addresses or non-unicast addresses (plus the existing allowlist / internal checks) | FIXED |
| (principle) web-only detections never contain a host | host isolation / kill / quarantine always "human-approved, needs EDR confirmation" | FIXED |
| (principle) AIA-09 per SPEC | already ratio + burst cadence + exploit-like follow-up excluding `/` | no change |

CLI: new `--block-state` (analyze), new subcommands `refresh` and `release`. `r.json` keeps its shape and adds
`response.block_candidate`, `behaviours[].confidence` (now per source: Medium / High for AIA-05 / 03w),
`audit_block_candidates`, `hunting`, `summary.audit_block_candidates`, `summary.hunting_signals`,
`meta.block_state`. Selftest 40 -> 60 checks (case/encoding, corroboration, hunting-only, 5-min build window,
11o positive class, state/refresh/release, audit output).

## Changes 2026-12-12 (integration pass, v0.10.0)

| Change | Why |
|---|---|
| FortiGate CSV exports carrying both `eventtime` and `time`: the epoch is used alone (never `epoch + " " + time`); `date`+`time`+`tz` is the fallback for an empty `eventtime`. FortiGate key=value lines fall back to `eventtime` when `date`/`time` are missing | Such exports parsed 100% malformed (test lab: every scenario's `fw/fortigate_traffic.csv`) |
| AIA-09 gap variation measured within bursts in the tuned profile (`aia09.burst_split_s` = 20; spec profile unchanged) | One 26 s pause between LLM probes and a 70-path sweep pushed the whole-window CV to ~1.25 and hid the sweep (test lab atk10) |
| `selftest` extended (40 checks): FortiGate CSV with eventtime + time (+ empty-eventtime fallback), paused probe burst (tuned fires, spec documents the old miss) | Regression tests for the two fixes |

Validation re-run after the change: every metric and every per-source score/behaviour set is identical to the earlier
tuned results (the case FortiGate export is key=value, and no case source had a long in-window pause).

## Review 4 (2026-12-12, v0.14.0)

| Finding | Change | Status |
|---|---|---|
| A1 An IP already in the block state stays in the EDL after a targeted host gains a conflicting class (pruning removed only expired / allowlisted entries) | Entries store their targets; `revalidate_state()` re-checks every ACTIVE entry against the current asset list on every analyze run and on `refresh --assets`; conflict or class-E-only targets revoke (audited), class A converts to a hold | FIXED |
| A2 Class E: a newer, unrelated Medium on an endpoint extended a block set by an older High | `supports()` needs the event's own confidence High/Medium AND its own target host's class to permit a block (not E, not conflicted) | FIXED |

Selftest 83 -> 88 checks (`[round4]`: targets stored, class E expiry, revalidation revoke + EDL, `refresh --assets`).

## Review 5 (2026-12-12, v0.15.0)

| Finding | Change | Status |
|---|---|---|
| IIS parser kept `cs-host` **or** `s-ip`: an unknown or attacker-chosen Host header hid a target IP in a class conflict, the name resolved as untagged B and the source could be blocked | The target is now `name|ip` (both aliases kept; `join_aliases`). `resolve_target()` combines the memberships of every alias (an untagged alias adds nothing; untagged on every alias = the default B; more than one class = conflict, fail closed). Used for the response, expiry support, AIA-11o / AIA-12 server checks, the stored block targets and the revalidation (`classes_of`). Note: the Host header is client-controlled; list `s-ip` addresses in the asset file so the classification never depends on it | FIXED |
| Audit emptied `aia_edl*.txt` but left `<prefix>_blocklist*.txt` loadable (and refresh / release left them stale) | `published_copies` in the state; every write regenerates every registered copy; the Audit revocation empties them (and an unregistered copy under the current prefix), never creates one | FIXED |
| class: release watermark | Verified: the tombstone (round 3) holds for every class; `merge_state` refuses evidence at or before the watermark | VERIFIED |
| class: expiry per behaviour | Verified: the analyzer blocks per source; expiry = newest event of any behaviour that independently supports a block with its own confidence and target class (`supports()`), so no behaviour extends a block it does not support | VERIFIED |

Selftest 89 -> 98 checks (`[round5]`: Host header + C+D `s-ip` = conflict, C name + D address = conflict, untagged Host + C
address = blocked, targets keep both aliases, `refresh --assets` revocation leaves the per-run copy, Audit empties every
published copy and creates none, transition logged). Upgrade note: run `analyze` once (any mode but Audit) to register
existing copies, or delete stale `*_blocklist*.txt` files by hand.

## Review 6 (2026-12-12, v0.16.0)

| # | Finding | Disposition |
|---|---|---|
| A1 | AIA-09's root-page exclusion applied only to the shape branch: after a qualifying sweep, a 200 on `/` carrying an exec / secret token satisfied the strong branch | **FIXED**: `is_root_or_default()` (`/`, `-`, `/default|index|home.aspx/asp/htm/html/php`) excludes the request on **every** follow-up branch. Selftest (`/` and `/default.aspx` with exec code: no AIA-09; control on a real page: AIA-09) |
| A2 | Host scoring corroborated AIA-05 / AIA-03w across sources: one command request from each of two unrelated clients scored High on the host | **FIXED**: `_host_corroborated()` - a request of the behaviour from one source to this host, with ≥ 2 distinct command / secret requests from the **same source to the same host** inside that request's own 30-min window. Selftest (two sources = 20, one source twice = 40) |

## Review 7 (2026-12-12, v0.17.0)

| # | Finding | Disposition |
|---|---|---|
| A1 | Block-state revalidation left blocks active on invalid classifications: an entry without stored targets was kept; an expiring entry whose target became class A was turned into an indefinite hold; a class A hold whose target became class C stayed indefinite | **FIXED** (`revalidate_state`, `merge_state`): no targets = revoke; expiring + now A = revoke unless the current run's newer class A evidence already made it a hold through the normal decision (audited `convert-to-hold`); hold + now non-A = convert to the current run's own expiring decision (audited `convert-hold-to-expiring`, never extended) or revoke. Selftest `[round7]` (verified failing on v0.16.0 first: 6 FAIL) |
| class | Command evidence = a whole command token | `RE_CMDLIKE` (parameters, logged custom headers, decoded base64): bare command words need a trailing boundary (end, space, `.exe`, metacharacter); `cmd=netstat_report`, `c=whoamiReport`, `run=hostname-lookup`, a bare path are not commands. Selftest, test lab bn30 (pre-fix: AIA-05 High + block), atk35 positive control |

Selftest 120/120 (was 103).

## High = sequence (2026-12-13, no code change; v0.17.0)

SPEC "High = sequence": host containment (isolation, kill, quarantine) now needs `AIA-SEQ` (>= 3 distinct risky steps
on one host in a sliding 60 min - design decision 2026-12-13, was 30 - at least one seen by the EDR) or an `AIA-03` key read. **The analyzer reads web and
firewall logs only, so it never sees an EDR step and never raises `AIA-SEQ`.** Nothing in its decisions changes:
- Its "High" is the web corroboration (>= 2 distinct command- / secret-bearing requests from one source in a sliding
  30 min, AIA-05 / AIA-03w). That High has always meant **IP block + report only** (no host action exists here), which
  is exactly what the sequence model keeps for web-only evidence (SPEC "Web steps and the web-only rule").
- Medium stays Medium (block-list candidate through the validated single-attacker-IP path, report).
- What to do with its output: a target host that shows code-ran requests of three different SPEC web steps (marker probe,
  MapPath / directory listing, in-code page write, key / connection-string read ...) inside 60 min is a host to check on
  the EDR now. With one EDR step of its own, the same activity is `AIA-SEQ` High on Sentinel, LogScale and FortiSIEM.

## Host kill chain + per-host windows (2026-12-13, v0.18.0)

Design decisions 2026-12-13 (SPEC "Host kill chain + per-host windows"):
- **Per-host windows (A).** Every window is now evaluated per (source, **target host**) on that host's own sliding
  timeline: AIA-07 tempo count and build enumeration (`_aia07_host`, builds carry their host), the AIA-09 sweep, its
  completion and the follow-up 200 (`_aia09_host`), the AIA-05 / AIA-03w corroboration (only requests to the same target
  host count, each request's own 30 min), the tempo booster and the score window (a source's result = its best host
  window). A source probing two servers no longer adds their requests together. The target host is the server-logged
  identity already used since review 5 (`s-ip` with `cs-host` as an alias; never the client header alone). The
  analyzer has no fixed time buckets (bisect over sorted event times). The block decision stays per source address.
- **FINGERPRINT (B).** The analyzer reads web and firewall logs only and still never raises AIA-SEQ. Its AIA-07 / AIA-09 /
  AIA-10 detections are the FINGERPRINT-class activity the SIEM sequences (Sentinel / LogScale / FortiSIEM) count as one
  step up to 24 h before a host's first post-exploit step; their source-IP logic is unchanged (FINGERPRINT never acts on
  its own). Since 2026-12-13 (design decision) the SIEM sequences count it only for **targeted** probing - exploit-shaped (the
  NemesIIS directive / inline-code markers, the AIA-08w code shape) or from a source that probed at most
  `FP_MAX_SERVERS` = 2 servers of the site (SPEC "FINGERPRINT = targeted probing"); the analyzer's
  own output is unchanged by that (it reports per (source, target host) and never builds a sequence).
- **AIA-14 NETRECON (firewall view, new).** From FortiGate / PAN exports: an **internal** source server with >= 20 distinct
  internal destinations, or >= 15 distinct ports on one internal destination, in a sliding 5 min (per source server,
  `netrecon()`; deny / drop attempts count). Excluded sources: the allowlist and inventory `Role` scanner / management /
  dc (`--assets` CSV, new optional column). **Report only, never in the block list** (the source is our own server:
  `respond()` refuses it and AIA-14 never supports a block expiry). Not visible here: the command form, the LDAP burst
  (no process in a firewall log) and the authentication spray (no Windows Security input) - they are EDR / SIEM views.
- Test lab: window entries `testlab/window_keys/analyzer.py` (S13; every literal-removal mutation detected); atk51 (sweep
  straddling a 5-min boundary: AIA-09), atk52 (two hosts never combine), atk56 (AIA-14 from the east-west firewall
  log), bn33 (allowlisted / management backup server: nothing), bn34 (web app talking to its DB / DC: nothing).

## Review 11 (2026-12-13, no code change)

SPEC "Cross-platform rules": the KEY tiers (KEY PROVEN = the `aspnet_regiis.exe` image; KEY EXPRESSION =
page only) concern EDR process events. The analyzer reads web and firewall logs only (AIA-03w: injected page code that ran,
IP block + page, never a host action), so nothing changes here; selftest OK.

## Role hosting = alert only (design decision 2026-12-13, v0.19.0)

`assets.csv` column `Role` (optional): a targeted host whose Role holds the whole role `hosting` (`;`-separated, trimmed, any case, any row of the
host, aliases resolved: shared / student web hosting servers) gets **no block, no hold and no block candidate** in any
mode or class; the source is still scored and reported with its behaviours and confidence, `response.hosting = true`,
`no_block_reason = "hosting: alert only"`. An active block whose target becomes hosting is revoked on the next `analyze`
run and by `refresh --assets`. Selftest: four new checks in round 4. Test lab S17.

**Role vocabulary (fixed, design decision 2026-12-13):** `Role` is a `;`-separated list of values from a fixed list - `dc`, `scanner`, `management`, `hosting` - each compared whole, in any case. Role values must come from this list. Any other value is ignored and flagged by the pre-flight (e.g. `student hosting` is NOT hosting; write `hosting`).

Review 8: the NETRECON role exclusion compares each `;`-separated Role value whole (`dc;hosting` is still
`dc`); adding `hosting` to a row never changes a detection.

Review 10: every parsed address is canonicalised (`canon_ip`: IPv6 compressed, IPv4-mapped -> IPv4) in the
hosting keys, the targets, the block address and revalidation; selftest +1.

Review 12: `load_roles()` unions the whole Role values of every row and alias of a host (a `dc` row plus a
`hosting` row is `dc;hosting`); selftest +1.

Review 18: per detection - a detection on a Role hosting target never supports a block, but a source that
also has a qualifying detection on a non-hosting server is blocked on that evidence; revalidation revokes only when every
stored target is hosting (or the blocked address is). Selftest +1.

Review 19: blocks rest on per-target evidence. The block decision uses only qualifying non-hosting targets
(their own score, confidence, class and newest supporting event); every block stores that evidence per target and
revalidation keeps it only while a non-hosting target still qualifies on its own evidence. Selftest +3.
