# Microsoft: Defender XDR and Sentinel

Detection and response for AI-agent-driven intrusions against Windows Server / IIS / ASP.NET web servers, built on
**Microsoft Defender XDR** and **Microsoft Sentinel**.

> **New here? Start with [QUICKSTART.md](QUICKSTART.md)**: a plain, step-by-step walkthrough that is safe to follow in
> production.

> **New in v0.1.1-test:** every Sentinel rule query fits Sentinel's 10,000-character limit as shipped, so the
> attack-chain rule `AIA-SEQ` can now run as an analytics rule. It and `AIA-14` call saved workspace functions
> ([sentinel/functions/](sentinel/functions/)) that must be deployed first, and ready-made import files are in
> [sentinel/import/](sentinel/import/). See the [CHANGELOG](../CHANGELOG.md).

## The effective workflow

**Sentinel is the focal point.** Endpoint and web-server evidence flow into it, because a host kill chain is only
fully visible when the two are joined; firewall logs add the edge and east-west view. Defender XDR keeps its own, faster path for endpoint containment.

1. **Onboard the telemetry.**
   - Onboard every web server to **Defender for Endpoint**.
   - Connect **Defender XDR to Sentinel** with the Microsoft Defender XDR connector: incidents and alerts, plus the
     Device* tables.
   - Send **IIS W3C logs** from every internet-facing server to Sentinel through the **Azure Monitor Agent**.
   - Send **firewall / WAF** logs (CEF) and **Windows logon-failure events** from servers and domain controllers.
2. **Tag your assets once, in both places.** Use the same classes A–E for Defender device tags or groups and the
   Sentinel `AIA_AssetClass` watchlist. Untagged servers are treated as class B (critical, a person decides).
3. **Defender XDR watches the server.** Its custom detections flag each risky step on the web server (commands from
   the IIS worker, pages written into the web root, key extraction, persistence, defence tampering). After validation,
   it can act on lower-impact servers directly, without waiting for the SIEM.
4. **Sentinel connects the steps into one kill chain per host.**
   - IIS logs add what the EDR can't see: targeted probing of the host, and suspicious requests that may have
     reached code inside the web server process without starting a new one (request evidence, not proof of
     execution).
   - Firewall logs add the edge and east-west view.
   - One or two steps raise a Medium incident.
   - Three distinct steps on the same host within an hour (one seen by Defender; a targeted fingerprint of the host
     may come up to 24 hours earlier), or key extraction on its own, are intended to raise a High incident.
5. **The Sentinel incident is where the analyst works.** Automation rules tag, assign and route it by asset class and
   confidence. Notifications use the built-in **Defender XDR incident email notification rules**, which include
   Sentinel incidents once the workspace is onboarded to the unified portal; no Logic App is needed. In the unified Microsoft Defender portal,
   Sentinel and Defender XDR incidents appear together.
6. **Response follows the asset class.**
   - Lower-impact servers can be contained automatically once validated.
   - Identity and critical servers are never isolated or contained automatically; a person decides (narrower actions such as a
     process kill or file quarantine may still apply, per the [response matrix](../docs/RESPONSE-MATRIX.md)).
   - The optional firewall-block playbook ships disabled.
   - The analyst follows the "first 15 minutes" steps in [docs/DEPLOY.md](../docs/DEPLOY.md).

```mermaid
flowchart LR
  subgraph WebServer["Web server"]
    MDE[Defender for Endpoint sensor]
    IIS[IIS W3C logs]
    WEL[Windows Security events]
  end
  FW[FortiGate / firewall / WAF]
  MDE --> DXDR[Defender XDR<br/>custom detections]
  DXDR -- "device actions<br/>(isolate, collect, quarantine)" --> MDE
  DXDR -- "alerts + Device* tables<br/>(Defender XDR connector)" --> SEN[Microsoft Sentinel<br/>analytics rules, AIA-SEQ]
  IIS -- "Azure Monitor Agent (DCR)<br/>W3CIISLog" --> SEN
  WEL -- "Azure Monitor Agent<br/>SecurityEvent" --> SEN
  FW -- "CEF via AMA<br/>CommonSecurityLog" --> SEN
  SEN --> INC[Incidents<br/>automation rules route by asset class]
  INC --> NOTE[Defender XDR incident<br/>email notification rules]
  INC -. "optional playbook, disabled by default" .-> FW
```

> **Move into testing before going live.** This folder is part of the test release (v0.1.1-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. Each sub-folder's **How to
> integrate** section explains how.

> **Linux web servers: keep them out of automated response for now.** This test release is built for Windows/IIS; on
> Linux web servers (PHP-FPM, Tomcat) some rules also fire on normal WordPress updates, template caches and CI tools.
> Until the Linux rules ship, **don't enable any AIA automated action for a scope that contains Linux hosts**, and treat
> their AIA alerts as watch-only. Do this by leaving AIA actions off for those scopes, never by moving hosts or
> changing their existing policies, and check that existing automation can't act on those alerts. **How:** Defender's AIA actions run on per-class rule instances scoped to device
> groups. If a class instance with actions (or its `-ACT-` copy) is scoped to a device group that contains Linux
> devices, keep that instance alert-only. Keep the Sentinel automation rules and the optional playbook from acting on
> alerts for Linux hosts; if you can't tell them apart reliably, leave those actions off.

## Telemetry and data flow

### What to onboard

| Source | How it is onboarded | Lands in | What it enables | Priority |
|---|---|---|---|---|
| Defender for Endpoint on every web server | Onboard the servers to Defender for Endpoint | Defender XDR advanced hunting (Device* tables) | Every endpoint step, key extraction, the Defender custom detections and device response actions | **Required** |
| Defender XDR → Sentinel | **Microsoft Defender XDR** data connector: incidents and alerts, plus the Device* tables (DeviceProcessEvents, DeviceFileEvents, DeviceEvents, DeviceNetworkEvents, DeviceInfo) | SecurityAlert, Device* tables | Endpoint steps inside the Sentinel host sequence, and one incident queue | **Required** for the host sequence in Sentinel. Streaming Device* tables costs ingestion; without them, keep the endpoint rules in Defender and the web and firewall rules in Sentinel |
| IIS W3C logs from every internet-facing server | **Windows IIS logs via AMA** (data collection rule). Log the default fields plus `cs-host`, `cs(User-Agent)`, `cs-uri-query`, `sc-substatus`, `time-taken` | W3CIISLog | Targeted fingerprinting, web shells, exploit shapes, requests that may have reached code without starting a process (request evidence, not proof of execution). Without them, chains that run inside the web server process are only partly visible | **Strongly recommended**; required for fingerprinting and the web steps |
| Windows Security events on servers and domain controllers | AMA data collection rule (logon failures 4625 / 4771) | SecurityEvent | Password spraying from a compromised server (network recon step) | Recommended |
| Firewall / WAF (FortiGate, Palo Alto or other) | **CEF via AMA**, or the vendor connector. URL fields need inbound SSL inspection | CommonSecurityLog | Exploit shapes at the edge, known agentic infrastructure, server-to-LLM traffic, east-west scans | Recommended |

Logs reach Sentinel after an ingestion delay that varies by source and environment (IIS logs are commonly several
minutes behind), so Sentinel rules use lookbacks sized to absorb it. Measure the delay in your workspace during
testing. Defender's own detections don't depend on it.

### Where alerts appear and who acts

| Path | Fires in | Timing | Can act |
|---|---|---|---|
| Endpoint step and key-extraction detections | Defender XDR | the rule's frequency (continuous or scheduled) | Device actions on validated asset classes (isolate lower-impact servers; never identity or critical servers automatically) |
| Host kill chain (AIA-SEQ), web and firewall rules | Sentinel | one rule period plus ingestion delay | Automation rules tag, assign and route by asset class; the optional firewall-block playbook ships disabled |
| Analyst view | Sentinel incidents (or the unified Microsoft Defender portal) | | People decide on anything beyond the automated tier |

## Product roles

| Product | Role in this toolkit | Native capabilities it is designed around |
|---|---|---|
| **[Defender XDR](defender/)** | Sees what happens **on the web server** and can contain it. | **Advanced hunting** custom detection rules (continuous and scheduled); **device groups and tags** for asset classes; native **response actions** (isolate device, collect investigation package, quarantine file) after validation; built-in **email notifications** |
| **[Sentinel](sentinel/)** | **Connects endpoint, web and firewall evidence into one host kill chain** and routes incidents by asset class. | **Analytics rules** (NRT and scheduled); **watchlists** for asset classes, allowlists and rollout mode; **automation rules** to tag and route; an optional **playbook** for firewall blocking, disabled by default |

### Known limits

- **Activity entirely inside the web server process.** Some NemesIIS exploitation runs .NET code inside `w3wp.exe`
  without starting a process. Page writes are normally visible as Defender file events where Defender for Endpoint is deployed and reporting, but a key read done purely in
  process shows only as suspicious IIS requests. That is request evidence, not proof of execution. Such a host can
  stay at **Medium** in Sentinel, because High needs at least one step seen by Defender. Treat a Medium with
  key-bearing requests (AIA-03w) as urgent and investigate by hand.
- **Defender's own automatic attack disruption** is a separate Microsoft feature. It can contain devices and users
  on its own, outside this toolkit's asset tiers, and the toolkit's "never automatically" rule for classes A and B
  does not govern it. Review how it is configured in your tenant and what Microsoft documents about it, and decide
  separately whether that is acceptable for identity and critical servers. See
  [automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption).
- **Slow operations.** The post-exploit steps of the host kill chain must fall within 60 minutes (a targeted
  fingerprint may come up to 24 hours earlier, and a proven key read is High on its own). An operator who spreads the
  post-exploit steps over many hours raises separate Medium alerts instead of one High; review repeated Mediums on the
  same server together.

Defender ships in two response variants, a strict default and an optional near-real-time variant. Sentinel and
Defender share the same asset classes, so both platforms respond consistently. All thresholds still need validation
in your own environment.

Product names are trademarks of their owners. This is independent community work; it is not affiliated with or
endorsed by Microsoft. Feature names and behaviour should be checked against your product version.

See [docs/KILL-CHAIN.md](../docs/KILL-CHAIN.md) for the step model and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for responses by asset class.
