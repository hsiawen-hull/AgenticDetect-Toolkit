# Changelog

## Unreleased
- Non-Microsoft web stacks (Linux, Apache and Nginx, PHP and WordPress, Tomcat): in progress.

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
