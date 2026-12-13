# Changelog

## Unreleased
- Non-Microsoft web stacks (Linux, Apache and Nginx, PHP and WordPress, Tomcat): in progress.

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
