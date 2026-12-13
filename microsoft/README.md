# Microsoft: Defender XDR and Sentinel

This folder will show how the toolkit uses **Microsoft Defender XDR** and **Microsoft Sentinel** to detect and respond
to AI-agent-driven intrusions against Windows Server / IIS / ASP.NET web servers, the stack where the intrusions behind
this work took place.

| Product | Planned role in this toolkit | Native capabilities it is designed around |
|---|---|---|
| **[Defender XDR](defender/)** | Sees what happens **on the web server** and can contain it: commands from the IIS worker process, pages written into the web root, key extraction, persistence and defence tampering. | **Advanced hunting** custom detection rules (continuous and scheduled); **device groups and tags** for asset classes; native **response actions** (isolate device, collect investigation package, quarantine file) after validation; built-in **email notifications** |
| **[Sentinel](sentinel/)** | **Connects endpoint and web evidence into one host kill chain**, joining Defender device data with IIS W3C logs and firewall logs, and routes incidents by asset class. | **Analytics rules** (NRT and scheduled); **watchlists** for asset classes, allowlists and rollout mode; **automation rules** to tag and route; an optional **playbook** for firewall blocking, disabled by default |

> **Move into testing before going live.** Nothing is published here yet. When content lands, run it in a lab or
> non-production environment first, with automated responses off. Production use waits for the reviewed release. Each sub-folder's **How to
> integrate** section explains how.

## How the pieces are designed to fit together

1. **Defender XDR** is intended to report each risky step on the web server, subject to its telemetry and
   configuration: verification, recon, page writes, decoding, downloads,
   privilege escalation, key extraction, persistence, defence tampering.
2. **Sentinel** adds the IIS request view: request evidence of fingerprinting against the host, and requests that may
   indicate activity inside the web server process that starts no new processes. It correlates per host:
   - three distinct steps on the same host, including one seen by Defender, are intended to become a high-confidence incident;
   - key extraction is intended to be high-confidence on its own.
   - All thresholds are pending validation.
3. **Response follows the asset class.** After validation, Defender can isolate lower-impact servers. Identity and
   critical servers always go to a person.

Defender will ship in two response variants, a strict default and an optional near-real-time variant. Sentinel and
Defender share the same asset classes, so both platforms respond consistently.

Product names are trademarks of their owners. This is independent community work; it is not affiliated with or
endorsed by Microsoft. Feature names and behaviour should be checked against your product version.

See [docs/KILL-CHAIN.md](../docs/KILL-CHAIN.md) for the step model and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for responses by asset class.
