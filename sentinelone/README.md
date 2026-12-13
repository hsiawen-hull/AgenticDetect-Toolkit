# SentinelOne

This folder will show how the toolkit uses the **SentinelOne Singularity** platform to detect and respond to AI-agent-driven
intrusions against Windows / IIS / ASP.NET web servers.

| Capability | Planned role in this toolkit |
|---|---|
| **STAR custom rules** (single-event) | One rule per risky kill-chain step on the web server (verification, recon, page writes, decoding, downloads, privilege escalation, persistence, defence tampering), plus key extraction |
| **STAR correlation rules** on the **Storyline** | Fast detection of a multi-step chain within one process tree. Storyline groups related activity the agent records under the web server, which suits this model; the scheduled detection and other log sources are planned to help with activity outside the agent's visibility |
| **Scheduled PowerQuery** detections in the Data Lake | Broader "any three distinct steps on one host within the window" coverage, as an alert |
| **Dynamic groups** | Asset classes, so each response is scoped to the right systems |
| **Network Quarantine** | Reversible containment for lower-impact systems, after validation |
| **Site notifications** (email / syslog) | Native alert routing |

**Design notes (planned):**
- Responses are kept **reversible**: network quarantine can be released.
- Identity and critical servers always go to a person.
- New rules start as drafts and alert-only, and are promoted only after each site validates them.

**Prerequisites (planned):** Singularity Complete (STAR); Data Lake access for scheduled queries; dynamic groups for
asset classes.

Product names are trademarks of their owners. This is independent community work; it is not affiliated with or
endorsed by SentinelOne. Feature names and behaviour should be checked against your product version.

> **Move into testing before going live.** Nothing is published here yet. When content lands, run it in a lab or
> non-production environment first, with automated responses off. Production use waits for the reviewed release. See **How to
> integrate** below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

> Integrate the rules first in a lab or non-production environment, with
> **every automated response action turned off**, and check field names and syntax marked `[ASSUMPTION]` in the
> rule files on your platform version. Production use, and turning on blocking, killing, quarantine or isolation,
> wait for the reviewed release and come after testing shows the rules behave in your environment, following the rollout in `docs/DEPLOY.md`.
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
