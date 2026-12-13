# SentinelOne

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
> lab or non-production environment first, with automated responses off. Use it in production, or turn on blocking,
> kill, quarantine or isolation, only after you have validated it in your own environment. See **How to integrate**
> below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

> Integrate the rules first in a lab or non-production environment, with
> **every automated response action turned off**, and check field names and syntax marked `[ASSUMPTION]` in the
> rule files on your platform version. Production use, and turning on blocking, killing, quarantine or isolation,
> come only after testing shows the rules behave in your environment, following the rollout in `docs/DEPLOY.md`.
>
> **Before testing, check your existing automation.** Rules from this pack create alerts named `AIA-…`. Make sure no
> automation already in your environment will act on them: automated investigation and remediation, SOAR playbooks,
> automation rules, Fusion workflows, SIEM remediation policies, or EDR policy-driven mitigation. Exclude `AIA-`
> alerts from that automation, or test in an isolated environment. If you can't confirm this, don't test there.

1. **STAR custom rules** (single-event and correlation): create each one with the query language set **explicitly**
   to S1QL 2.0. **Scheduled sequence detections** are separate: they are PowerQuery scheduled queries in the Data Lake,
   created where your console manages scheduled detections. The rule file says which type each rule is.
2. Scope each rule to a **test group** only.
3. Keep **Treat as Threat** off and **Network Quarantine** off.
4. Leave new rules in **Draft**, use **Simulate** where available to estimate volume, then enable them alert-only.
5. Allow about an hour for a new rule to activate. Events before activation aren't evaluated.
6. Set **site notifications** (email or syslog) to a test recipient.
7. Review alerts and record false positives per rule.
