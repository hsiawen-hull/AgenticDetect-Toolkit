# Fortinet: FortiSIEM, FortiEDR and FortiGate

Detection and response for AI-agent-driven intrusions against Windows / IIS / ASP.NET web servers, built on the
**Fortinet Security Fabric**: FortiGate at the edge, FortiEDR on the server, FortiSIEM in the middle.

> **New here? Start with [QUICKSTART.md](QUICKSTART.md)**: a plain, step-by-step walkthrough that is safe to follow in production.

## The effective workflow

**FortiSIEM is the focal point.** Endpoint and web-server evidence flow into it, because a host kill chain is only
fully visible when the two are joined; FortiGate logs add the edge and east-west view. FortiEDR and FortiGate keep their own paths for acting on the server
and at the edge.

1. **Onboard the telemetry into FortiSIEM.**
   - **IIS W3C logs** from every internet-facing server, through the FortiSIEM Windows agent (or syslog).
   - **Process and system events** from the web servers through the same agent: Sysmon (recommended; 4688 with command
     lines covers process steps only), PowerShell 4104, System 7045. These are required where FortiEDR isn't deployed
     or its events aren't yet confirmed in FortiSIEM.
   - **FortiEDR security events** by syslog, if FortiEDR covers the servers. Confirm in your lab that every step
     query's events actually arrive in FortiSIEM before relying on them (see the table below).
   - **FortiGate** traffic, IPS and web-filter logs by syslog.
   - **Logon-failure events** (4625 / 4771) from domain controllers.
2. **Tag your assets once.** Classes A–E become FortiSIEM CMDB device groups and matching FortiEDR Collector Groups.
   Untagged servers are treated as class B (critical, a person decides).
3. **FortiGate watches the edge.** Custom IPS signatures log exploit-shaped and web-shell requests (Monitor first),
   and with inbound SSL inspection they can see HTTPS traffic.
4. **FortiEDR watches the server.** One scheduled Threat Hunting query per kill-chain step is designed to raise a
   classified event for each risky step (commands from the IIS worker, page writes, key extraction, persistence, defence tampering).
   Its Collector Group playbooks notify, and after validation can isolate lower-impact servers.
5. **FortiSIEM connects the steps into one kill chain per host.**
   - It joins FortiEDR or Sysmon steps with IIS requests and FortiGate logs.
   - One or two steps raise a Medium incident.
   - Three distinct steps on the same host within an hour (one seen on the endpoint; an exploit-shaped probe of the
     host may come up to 24 hours earlier), or key extraction on its own, are intended to raise a High incident.
6. **The FortiSIEM incident is where the analyst works.** Notification Policies route it by asset class and
   confidence (email, SMS, SNMP, syslog).
7. **Response follows the asset class.**
   - After validation, FortiSIEM can push an expiring quarantine of the validated attacker address to FortiGate.
   - FortiEDR can isolate lower-impact servers.
   - Identity and critical servers are never isolated or contained automatically; a person decides (narrower actions such as a
     process kill or file quarantine may still apply, per the [response matrix](../docs/RESPONSE-MATRIX.md)).
   - The analyst follows the "first 15 minutes" steps in [docs/DEPLOY.md](../docs/DEPLOY.md).

```mermaid
flowchart LR
  subgraph WebServer["Web server"]
    COL[FortiEDR collector]
    IIS[IIS W3C logs]
    WEL[Sysmon / Windows events]
  end
  FGT[FortiGate<br/>IPS, traffic, web filter]
  COL --> EDR[FortiEDR central manager<br/>scheduled Threat Hunting queries]
  EDR -- "playbooks<br/>(notify; isolate after validation)" --> COL
  EDR -- "security events, syslog<br/>(confirm in lab)" --> FSM[FortiSIEM<br/>rules, AIA-SEQ]
  IIS -- "FortiSIEM Windows agent<br/>(or syslog)" --> FSM
  WEL -- "FortiSIEM Windows agent" --> FSM
  FGT -- "syslog" --> FSM
  FSM --> INC[Incidents<br/>CMDB groups = asset classes]
  INC --> NOTE[Notification Policies<br/>email, SMS, SNMP, syslog]
  INC -. "remediation after validation<br/>expiring address quarantine" .-> FGT
```

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. Each sub-folder's **How to
> integrate** section explains how.

> **Linux web servers: keep them out of automated response for now.** This test release is built for Windows/IIS; on
> Linux web servers (PHP-FPM, Tomcat) some rules also fire on normal WordPress updates, template caches and CI tools.
> Until the Linux rules ship, **don't enable any AIA automated action for a scope that contains Linux hosts**, and treat
> their AIA alerts as watch-only. Do this by leaving AIA actions off for those scopes, never by moving hosts or
> changing their existing policies, and check that existing automation can't act on those alerts. **How:** FortiEDR's AIA actions run through the class Collector Groups' AIA playbooks: if
> a group with an AIA isolate playbook contains Linux collectors, keep that playbook notification-only. Keep FortiSIEM
> remediation from acting on incidents for Linux hosts; if you can't tell them apart reliably, leave remediation off.

## Telemetry and data flow

### What to onboard

| Source | How it is onboarded | Lands in | What it enables | Priority |
|---|---|---|---|---|
| IIS W3C logs from every internet-facing server | FortiSIEM Windows agent (or syslog), with `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)`; optional custom fields for `X-C` / `X-Cmd` request headers | FortiSIEM | Targeted fingerprinting, web shells, exploit shapes, requests that may have reached code without starting a process (request evidence, not proof of execution). Without them, those rules return nothing, and that does not mean the server is safe | **Strongly recommended**; required for fingerprinting and the web steps |
| Process and system events on web servers | FortiSIEM Windows agent: **Sysmon** (events 1, 6, 11, 22), PowerShell script-block logging (4104), System 7045, Defender operational logs. Security **4688 with command-line auditing** is a fallback that covers process steps only: no page writes (Sysmon 11), driver loads (6) or DNS (22) | FortiSIEM | Endpoint steps when FortiEDR is not deployed, and the evidence FortiSIEM joins on | **Required** unless FortiEDR covers the servers *and* its events are confirmed arriving in FortiSIEM; Sysmon recommended alongside FortiEDR |
| FortiEDR on every web server | FortiEDR collectors with a collection profile that records enough process activity; the **Threat Hunting** add-on for the scheduled step queries | FortiEDR central manager | Endpoint steps and key extraction, classification, and collector playbooks | Recommended |
| FortiEDR → FortiSIEM | FortiEDR syslog export of security events to FortiSIEM. Each scheduled step query raises a classified security event, and the export forwards it. **Confirm in your lab** that a test match from every step query arrives in FortiSIEM with the step token and a device name that maps to a CMDB device, before relying on FortiEDR steps in the sequence | FortiSIEM | FortiEDR steps inside the FortiSIEM host sequence | **Required** if FortiEDR is the endpoint source |
| FortiGate | Traffic, IPS and web-filter logs by syslog; inbound SSL inspection on web-server policies; a FortiSIEM API credential for remediation | FortiSIEM | Exploit shapes at the edge, east-west scans from a server, server-to-LLM traffic, and remediation | **Required** for the edge layer |
| Windows Security events on domain controllers | FortiSIEM Windows agent (logon failures 4625 / 4771) | FortiSIEM | Password spraying from a compromised server (network recon step) | Recommended |

### Where alerts appear and who acts

| Path | Fires in | Timing | Can act |
|---|---|---|---|
| Inline request shapes | FortiGate IPS | at request time | Log first (Monitor). After validation, only the rate signatures, on an approved policy, use the IPS sensor's own **quarantine attacker** option with an expiry; single matches stay log-only |
| Endpoint step and key-extraction queries | FortiEDR | the query schedule | Collector Group playbooks: notification; isolation after validation, never on identity or critical servers automatically |
| Host kill chain (AIA-SEQ), web, endpoint and firewall rules | FortiSIEM | rule window plus log delivery | Notification Policies by asset class; after validation, FortiSIEM remediation to FortiGate (a separately configured, expiring address quarantine) |
| Analyst view | FortiSIEM incidents | | People decide on anything beyond the automated tier |

## Product roles

| Product | Role in this toolkit | Native capabilities it is designed around |
|---|---|---|
| **[FortiEDR](fortiedr/)** | Sees what happens **on the web server**. | Scheduled **Threat Hunting** queries (one per kill-chain step); event **classification**; **Collector Groups** mapped to asset classes; **playbooks** for notification and, after validation, device isolation; **Simulation** mode for safe rollout |
| **[FortiSIEM](fortisiem/)** | **Connects the steps into one host kill chain** and routes incidents by asset class. | **Rules** with sub-patterns, aggregation and time windows; **CMDB device groups** for asset classes; **Notification Policies**; **remediation** to FortiGate after validation |
| **[FortiGate](fortigate/)** | Logs, and after validation stops, what it can **at the edge**. | **IPS custom signatures** and sensors (Monitor first, block after validation); **quarantine with expiry**; inbound **SSL inspection** so HTTPS requests can be inspected |

## Design notes

- The **host sequence lives in FortiSIEM**. Each FortiEDR Threat Hunting query evaluates single events, and FortiSIEM
  is the natural place to correlate them with web and network evidence. FortiSIEM counts only exploit-shaped probing
  as fingerprinting (it can't measure how many servers a source probed).
- **Responses are chosen to be reversible:** device isolation can be removed, FortiGate quarantine expires, and
  responses that can't be undone are not used.
- **Rollout starts in FortiEDR Simulation and FortiGate Monitor**, and promotes only after each site has validated
  results in its own environment. All thresholds still need validation in your own environment.

Product names are trademarks of their owners. This is independent community work; it is not affiliated with or
endorsed by Fortinet. Feature names and behaviour should be checked against your product version.

See [docs/KILL-CHAIN.md](../docs/KILL-CHAIN.md) for the step model and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for responses by asset class.
