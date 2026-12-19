# Changelog

## Unreleased
- Non-Microsoft web stacks (Linux, Apache and Nginx, PHP and WordPress, Tomcat): in progress.

### Known issues in 0.1.2-test (found 2026-12-19 in a production pilot; fixes planned for 0.1.3-test)
- **Regular expressions with more than 16 capture groups.** KQL `matches regex` accepts at most 16, so these fail with
  `SEM0213 ... matching groups`: rules **AIA-01, AIA-02, AIA-04b, AIA-14** and saved functions **AIA_SEQ_FileSteps,
  AIA_SEQ_ProcSteps, AIA_SEQ_WebStepsAll** (so **AIA-SEQ** too). Workaround: in the failing `matches regex` pattern,
  change each capturing group `(` to a non-capturing `(?:`. Do not change `\(`, `(?`, or `(` inside `[...]`. Matching
  is unchanged, because `matches regex` never reads the groups.
- **Replay queries do not run in Microsoft Defender Advanced hunting** ("Advanced Plugin analyze should be skipped in
  this scope"). They redefine real table names (`let DeviceProcessEvents = datatable(...)`). Workaround: rename each
  fake table, for example to `Sim_DeviceProcessEvents`, everywhere in the replay file.
- **A `lookup` inside `mv-apply`** is rejected by Advanced hunting with the same message. Confirmed for **AIA-12**;
  other rules use the same pattern and are being checked. Whether scheduled analytics rules accept it is not yet
  confirmed. Workaround for AIA-12: do the `mv-expand`, then the `lookup`, then `summarize ... by TargetHost` as a
  separate step, and join the result back on `TargetHost`.
- **AIA-06 can raise the same alert repeatedly.** It runs every 10 minutes over 2 hours with suppression off, so one
  tampering event can alert on every run for up to 2 hours. Workaround: turn on suppression for 2 hours. Other
  scheduled rules are being reviewed for the same effect.

## 0.1.2-test - 2026-12-14

"Easy import" release. Still a **test release**: the same "move into testing before going live" rules apply, and
everything still ships in **Audit** mode with every automated action off.

**Microsoft Sentinel: import first, configure through watchlists.**
- **No more query edits.** The Sentinel rules and saved functions now read your site's values from the `AIA_Config`
  watchlist: `WebRoot` (extra site roots), `CmsExclude` (content-system folders), `DeployTool` + `DeployFolder`
  (approved deployments, only as a pair) and `InternalNet` (extra internal ranges). Write them as plain full paths or
  ranges: no regular expressions, no escaping. A value that names no real folder (a drive root, a share root, a
  wildcard, `..`) is ignored, never read as "everything". The `__AIA_..._n__` placeholders are gone from every
  Sentinel rule and function.
- **Pilot column.** `AIA_AssetClass` has a new `Pilot` column. While at least one `Pilot = yes` row has a `Host`, every
  Sentinel rule raises alerts only for those servers, while still reading every server's data. IP-only pilot rows are
  ignored: **if no `yes` row has a Host, there is no filter and every rule alerts for every server.** Pre-flight 2 lists
  the active pilot servers. No pilot filter line to add by hand any more, and no re-import to widen the pilot.
- **Exact rule IDs in alert titles.** Sentinel titles now start with the exact rule: `AIA-03a`, `AIA-03e`, `AIA-04a`,
  `AIA-04b` (they used to say `AIA-03` or `AIA-04`). The family ID stays in the `AIA_ID` custom detail. Update any
  alert filter or route that matched the old titles.
- **Analyst descriptions.** Every rule's description is now a few plain sentences: what it catches, how severe it is,
  and the first step. Every alert carries the custom detail `AIA_Version`.
- **Replay queries** (`microsoft/sentinel/replay/queries/`): one per rule. Each runs the rule's exact logic over a few
  made-up events with your real watchlists, read-only, and its header says what it should return. An optional
  in-tenant check of each rule.
- **Deploy kit** (`microsoft/sentinel/deploy/`): **Deploy to Azure** buttons and matching `az` CLI commands, pinned
  to this release's tag. Stage 1 creates the seven saved functions and the five starter rules; stage 2 adds the other
  14 rules later. Every rule arrives **disabled**. Options that overwrite are named for it. Placeholder watchlists and the stage-2 rules
  are **off** by default. Stage 1's `deployRules` and `deployFunctions_ReplacesExisting` are **on** by default, because
  a first deployment needs them: **re-deploying stage 1 with the defaults writes the five starter rules back disabled
  (replacing local edits) and replaces the saved functions, which changes every enabled rule that calls them at once.**
  To re-deploy safely, set both to false.
- **Pre-flight queries** (`microsoft/sentinel/preflight/`): four read-only checks that answer OK / WARN / FAIL with a
  plain fix: data sources per rule, watchlists and their values, rule health, and coverage gaps.
- **Web-root finder** (`aia_find_webroots.kql`, and `aia_find_webroots_defender.kql` for Defender without Sentinel):
  suggests `WebRoot` rows per server from evidence, and says "NO EVIDENCE FOUND" for a server it can't judge.
- **Re-deploying or re-importing disables rules.** Rule IDs are fixed, so a re-deploy or re-import updates the same
  rule and writes it back as **disabled**, replacing local edits. Rules you left out of a re-deploy (their option set to false) are
  untouched. Your pilot scope and site values live in the watchlists and survive as long as
  `createPlaceholderWatchlists_OverwritesExisting` stays false. After a re-deploy that did write rules, check the
  watchlist rows, the pilot scope (pre-flight 2), each rule's settings and any automation, then enable again what was
  enabled.
- **Renamed:** the Sentinel file `AIA-03b_MachineKeyExtraction_IIS.yaml` is now `AIA-03w_MachineKeyExtraction_IIS.yaml`
  (it always raised `AIA-03w`). Same fixed rule ID, so a re-import updates the same rule (don't delete the deployed rule). Only an old local
  `AIA-03b_...` file can go; a separate hand-made portal copy (different rule ID) is disabled first, then deleted.
- **Defender XDR is unchanged:** its custom detections can't be imported or read watchlists, so they keep their
  placeholders and their device-group or `DeviceName` pilot scope. `microsoft/defender/README.md` describes creating
  them by hand.

**CrowdStrike and SentinelOne: import loaders.**
- **CrowdStrike** (`crowdstrike/import/`): the custom IOA rules as one rule group (Terraform or the
  `falcon_loader.py` loader), and the LogScale starter alerts and saved searches as a package. **SentinelOne**
  (`sentinelone/import/`): the STAR rules as API bodies and the `s1_loader.py` loader.
- **Safety model:** a dry run is the default (nothing is sent until you add `--apply`). Everything is created
  **disabled** (Falcon) or as **Draft** (SentinelOne), detect or alert only: Falcon rules use the Detect action only,
  and SentinelOne rules have Treat as Threat and Network Quarantine off. The loaders **never** attach a rule group to a
  prevention policy and **never** enable a rule; you do that by hand, one rule at a time.
- **Creation record:** each loader keeps a local, owner-only record of exactly what it created, and only ever lists,
  disables or deletes objects in that record that still read back unchanged. Keep the record. Each loader's README
  lists the field shapes still to be confirmed on a first run, and the accepted residual risks (for example, run the
  loader from one place at a time).

**All platforms.**
- **Role `hosting`.** New Role value for shared or student web servers where users upload and run their own code:
  **alert only, never any automated action** on any platform, in any mode, whatever the class. Alerts and severity
  are unchanged. The Role vocabulary is now fixed: `dc`, `scanner`, `management`, `hosting` (several separated by `;`,
  any letter case); any other value is ignored and flagged by the Sentinel pre-flight. The role stops this pack's own
  automated actions only: each platform's own protection (Defender automated investigation, FortiEDR prevention,
  Falcon prevention policies, SentinelOne policy) stays exactly as you set it. **Known limits in this test release:**
  - LogScale doesn't automatically block any IPv6 address, or any source whose target has an IPv6 address (alert
    only), because LogScale can't reliably match two spellings of the same IPv6 address.
  - FortiEDR can't limit the pack's actions per device, so while any hosting server exists the pack's FortiEDR
    queries don't trigger playbooks; their alerts reach you through FortiSIEM (test that path first).
  - A hosting server is recognised by its inventory names and addresses; a name the inventory doesn't know is
    matched through the server's address. Keep every name and address of a hosting server in `AIA_AssetClass`.
  - The hosting rules have been tested in the lab only, not yet in a live tenant.
- **File-transfer coverage check.** A page uploaded by FTP, SFTP or WebDAV is written by that service, not the web
  worker, so `AIA-04a` can't see it being written (its later activity may be caught if it matches a rule and that rule's data is collected; not guaranteed). Sentinel
  pre-flight 4 lists the web servers where this applies, and the rules guide names the blind spot.
- **Guides:** the Microsoft quickstart now follows the import-first path; the rules guide covers the exact titles, the
  Pilot column, the `hosting` role and the file-transfer blind spot; the CrowdStrike and SentinelOne quickstarts point
  at the loaders.

## 0.1.1-test - 2026-12-13

Fix release for the Microsoft Sentinel content, plus guides. Still a **test release**: the same "move into testing
before going live" rules as 0.1.0-test apply, and everything still ships in **Audit** mode.

- **Sentinel query size:** every analytics rule query is at most 10,000 characters (Sentinel's limit) as shipped;
  nothing has to be deleted by hand any more. The query comments moved into each rule file's header.
- **Sentinel saved functions:** `AIA-SEQ` (the attack chain) and `AIA-14` now call 7 saved workspace functions
  (`microsoft/sentinel/functions/`), which must be deployed **first**. With them, `AIA-SEQ` and `AIA-14` can be created
  as analytics rules. The identity window equals the calling rule's lookback (26 hours for `AIA-SEQ`).
- **Sentinel import files:** `microsoft/sentinel/import/` holds ARM templates for the functions (`functions/`, deploy
  with "Deploy a custom template" or the Azure CLI; `AIA_all_functions.json` deploys all seven in order) and the rules
  (`rules/`, Analytics → Import). Rules have **fixed IDs**, arrive **disabled**, use the production incident grouping
  and carry no pilot filter. The generator `gen_sentinel_import.py` writes your own copies: `--pilot` (incident
  grouping off), `--filter` (adds a final pilot line), `--fresh-ids`, and `--check`. Fixed IDs mean that re-importing a
  newer version updates the same rule and overwrites local edits, and that a rule created by hand in the wizard (random
  ID) gets a second copy on import: disable or delete the hand-made one first.
- **Watchlist reads:** rules and functions read the columns of the `AIA_` watchlists through `column_ifexists()`, so
  an empty or just-uploaded list falls back to defaults instead of failing the query (still wait until each list
  returns its rows before enabling a rule). `AIA-11` reads the `ARTEX_AI` and `NemesIIS_IOC` columns
  the same way.
- **Network-recon counting:** the Sentinel and Defender network-recon steps (`AIA_NetRecon`, used by `AIA-SEQ` and
  `AIA-14`) and `AIA-09` now count distinct events, so several events with the same timestamp can no longer inflate a
  count and complete a sequence on a benign server.
- **AIA-04a:** the web-root placeholder now applies on every branch of the rule, and the CMS-folder exclusion is a
  bounded folder prefix (the full folder path; a neighbouring folder such as `uploads2` still alerts), in AIA-04a and
  in the AIA-SEQ file steps.
- **analyzer/build_feed_lists.py:** builds CrowdStrike's `aia_agentic_infra.csv` and the Sentinel `ARTEX_AI` and
  `NemesIIS_IOC` watchlist files from the public ARTEX and NemesIIS feeds (requires `--exclude` with your own networks,
  or `--no-own-networks`; writes a new dated folder; never writes an empty list), (the Sentinel lists hold single addresses only; network ranges are left out and counted), so `AIA-11` can be used once those
  lists exist.
- **Guides:** vendor quickstarts for Microsoft, CrowdStrike, Fortinet and SentinelOne (`*/QUICKSTART.md`), and the
  production pilot guide (`docs/PRODUCTION-PILOT.md`). The Microsoft quickstart now imports the rules (functions
  first) and includes the attack-chain rule `AIA-SEQ` among its five starter rules.

## 0.1.0-test - 2026-12-13

First **test release**, for the Microsoft web stack (Windows Server, IIS, ASP.NET / .NET Framework). **Move into
testing before going live:** run everything in a lab, a non-production environment or a watch-only production pilot
(docs/PRODUCTION-PILOT.md) first, with automated responses off. Use it in production, or turn on blocking, kill, quarantine or isolation, only after you have validated it in
your own environment. Every platform ships in **Audit** mode.

- **docs/:** `SPEC.md` (current-state specification: behaviour catalogue, step model, cross-platform rules, host
  kill chain and per-host windows, response matrix, rollout modes, per-platform implementation), `DEPLOY.md`
  (deployment guide: asset classification, log sources, allowlists, rollout and promotion checklists, first 15
  minutes, undo), and short guides `KILL-CHAIN.md` and `RESPONSE-MATRIX.md`.
- **microsoft/defender/:** Defender XDR custom detection rules (`aia_custom_detections.kql`) for each step, the host
  sequence (`AIA-SEQ`) and key extraction, with Strict (default) and Near-real-time response variants.
- **microsoft/sentinel/:** 18 analytics rules (Device tables, IIS W3C logs and firewall logs), watchlist templates
  (asset class, allowlist, rollout configuration, threat intelligence, released blocks), automation rules, and an
  optional firewall-block playbook that ships disabled.
- **crowdstrike/:** Falcon custom IOA rule groups, Falcon Fusion workflow definitions, LogScale queries for the
  steps, the host sequence and the agent score, and lookup-file templates.
- **fortinet/fortisiem/:** FortiSIEM rules for each step and the host sequence (including FortiEDR-fed steps), and
  response guidance with FortiGate remediation (automatic block disabled until a site verifies an expiry).
- **fortinet/fortiedr/:** FortiEDR scheduled Threat Hunting queries per step and key extraction, and Collector Group
  playbook guidance per asset class.
- **fortinet/fortigate/:** FortiGate IPS signatures for exploit and web-shell request shapes, and quarantine guidance.
- **sentinelone/:** SentinelOne STAR single-event and correlation rules, scheduled PowerQuery sequence detections and a
  coverage health check.
- **sigma/:** 15 Sigma rule files (step rules, correlations, the host sequence and the agent score) and an example
  placeholder pipeline.
- **analyzer/:** `aia_analyze.py`, a standard-library raw-log analyzer for IIS and firewall exports that recommends,
  and never performs, a response (report and expiring block-list candidates), with a built-in self-test.
- **testlab/:** the synthetic test lab: 94 scenarios (60 attack chains, 34 benign look-alikes), a data generator,
  emulations of every production rule, per-platform action models checked against fixed safety invariants, per-host
  window checks and a mutation self-test. All data is synthetic.
