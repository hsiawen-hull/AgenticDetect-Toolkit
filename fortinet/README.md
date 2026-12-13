# Fortinet: FortiSIEM, FortiEDR and FortiGate

This folder will show how the toolkit uses the **Fortinet Security Fabric** to detect and respond to AI-agent-driven
intrusions against Windows / IIS / ASP.NET web servers. The design gives each Fortinet product the part of the kill
chain it sees best, with the three working together:

| Product | Planned role in this toolkit | Native capabilities it is designed around |
|---|---|---|
| **[FortiEDR](fortiedr/)** | Sees what happens **on the web server**: commands launched by the web server, pages written into the web root, key extraction, persistence and defence tampering. | Scheduled **Threat Hunting** queries (one per kill-chain step); event **classification**; **Collector Groups** mapped to asset classes; **playbooks** for notification and, after validation, device isolation; **Simulation** mode for safe rollout |
| **[FortiSIEM](fortisiem/)** | **Connects the steps into one host kill chain.** It combines FortiEDR step events with IIS logs and FortiGate traffic, so several distinct steps on the same server within the window are intended to become one high-confidence incident (thresholds pending validation). | **Rules** with sub-patterns, aggregation and time windows; **CMDB device groups** for asset classes; **Notification Policies**; **remediation** to FortiGate after validation |
| **[FortiGate](fortigate/)** | Stops what it can **at the edge**: exploit-shaped and web-shell request patterns, and blocking of a validated attacker address. | **IPS custom signatures** and sensors (Monitor first, block after validation); **quarantine with expiry**; inbound **SSL inspection** so HTTPS requests can be inspected |

> **Move into testing before going live.** Nothing is published here yet. When content lands, run it in a lab or
> non-production environment first, with automated responses off. Production use waits for the reviewed release. Each sub-folder's **How to
> integrate** section explains how.

## How the pieces are designed to fit together

1. **FortiGate** is intended to inspect inbound requests and log exploit-shaped and web-shell patterns. After validation, it can
   quarantine a validated attacker address for a limited time.
2. **FortiEDR** is intended to report each risky step on the web server as a classified event, subject to its
   telemetry and collection profile: verification, recon, page writes,
   decoding, downloads, privilege escalation, key extraction, persistence, defence tampering.
3. **FortiSIEM** receives FortiEDR events, IIS logs and FortiGate logs, and correlates them per host:
   - one or two steps page an analyst, and after validation FortiGate can block the single validated attacker address
     (the same medium-confidence response as the other platforms; never host isolation);
   - three distinct steps on the same host, including one seen by FortiEDR, are intended to raise a high-confidence incident;
   - key extraction is intended to raise one on its own;
   - all thresholds are pending validation.
4. **Response follows the asset class.**
   - Notifications use native features: FortiSIEM Notification Policies and FortiEDR playbooks.
   - Containment is reserved for lower-impact systems and validated detections.
   - Identity and critical servers always go to a person.

## Design notes

- The **host sequence lives in FortiSIEM**. Each FortiEDR Threat Hunting query evaluates single events, and FortiSIEM
  is the natural place to correlate them with web and network evidence.
- **Responses are chosen to be reversible**:
  - device isolation can be removed;
  - FortiGate quarantine expires;
  - responses that can't be undone are not used.
- **Rollout starts in FortiEDR Simulation and FortiGate Monitor**, and only promotes after each site has validated
  results in its own environment.
- Planned prerequisites:
  - the FortiEDR **Threat Hunting** add-on;
  - a collection profile that records enough activity on web servers;
  - FortiEDR → FortiSIEM integration;
  - IIS and FortiGate logs in FortiSIEM.

Product names are trademarks of their owners. This is independent community work; it is not affiliated with or
endorsed by Fortinet. Feature names and behaviour should be checked against your product version.

See [docs/KILL-CHAIN.md](../docs/KILL-CHAIN.md) for the step model and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for responses by asset class.
