# CrowdStrike Falcon

## The effective workflow

**Next-Gen SIEM / LogScale is the focal point.** Falcon endpoint telemetry and IIS logs flow into it, because a host
kill chain is only fully visible when the two are joined; firewall logs add the edge and east-west view. Falcon custom IOAs keep their own path for
stopping single steps on the server, and Falcon Fusion carries notification and containment.

1. **Onboard the telemetry.**
   - Install **Falcon Insight** on every web server and domain controller.
   - Make Falcon telemetry searchable in Next-Gen SIEM (native) or LogScale.
   - Send **IIS W3C logs** from every internet-facing server, and **firewall** logs (FortiGate, Palo Alto or other),
     through the **Falcon LogScale Collector**.
2. **Tag your assets once.** Classes A–E become host groups (sensor grouping tags), each with its own prevention
   policy and Fusion workflow. Untagged servers are treated as class B (critical, a person decides).
3. **Falcon custom IOAs watch the server.** They flag each risky step under the IIS worker. After validation, a small
   set acts inline: a Process Creation rule with the **Kill Process** action on an actual key-extraction process, and
   File Creation rules with the **Block** action on script pages written into the web root by the IIS worker. Check
   that your sensor version and platform support each action; single-step IOAs never trigger host containment.
4. **Next-Gen SIEM / LogScale connects the steps into one kill chain per host.**
   - It joins Falcon events with IIS requests (targeted probing, and requests that may have reached code inside the web server process) and firewall logs.
   - One or two steps raise a Medium detection.
   - Three distinct steps on the same host within an hour (one seen by Falcon; a targeted fingerprint of the host may
     come up to 24 hours earlier), or key extraction on its own, are intended to raise a High correlation detection.
5. **Fusion routes and acts.** Workflows keyed on severity and host group send the built-in notifications. After
   validation, they apply network containment to lower-impact servers on High only. Identity and critical servers
   are never contained automatically; a person decides (IOA kill or block of a single process or file may still apply,
   per the [response matrix](../docs/RESPONSE-MATRIX.md)).
6. **The analyst works the detection in the Falcon console** and follows the "first 15 minutes" steps in
   [docs/DEPLOY.md](../docs/DEPLOY.md).

```mermaid
flowchart LR
  subgraph WebServer["Web server"]
    FS[Falcon sensor]
    IIS[IIS W3C logs]
  end
  FW[Firewall / WAF]
  FS --> IOA[Custom IOA rule groups]
  IOA -- "inline kill / block<br/>(after validation)" --> FS
  FS -- "Falcon telemetry" --> NGS[Next-Gen SIEM / LogScale<br/>queries, AIA-SEQ]
  IIS -- "LogScale Collector" --> NGS
  FW -- "LogScale Collector (syslog)" --> NGS
  IOA --> DET[Detections]
  NGS -- "correlation detections" --> DET
  DET --> FUS[Fusion workflows<br/>by severity and host group]
  FUS --> NOTE[Built-in notifications]
  FUS -. "network containment<br/>C/D/E High, after validation" .-> FS
```

| Source | How | What it enables | Priority |
|---|---|---|---|
| Falcon Insight on web servers and domain controllers | Falcon sensor, host groups per asset class | Endpoint steps, key extraction, logon failures for spray detection, inline IOA actions, containment | **Required** |
| Falcon telemetry in Next-Gen SIEM / LogScale | Native in Next-Gen SIEM; check how your subscription makes it searchable in LogScale | Endpoint steps inside the host sequence | **Required** for the host sequence |
| IIS W3C logs from every internet-facing server | Falcon LogScale Collector | Targeted fingerprinting, web shells, exploit shapes, requests that may have reached code (request evidence, not proof of execution) | **Strongly recommended** |
| Firewall / WAF logs | Falcon LogScale Collector (syslog) | Edge view, east-west scans from a server, server-to-LLM traffic | Recommended |

## Product details

**Description:** custom IOA rule groups (detect and block variants), Falcon Fusion workflows for notification and containment by host group, and LogScale queries for step and sequence detection.

**Prerequisites:** Falcon Insight on the web servers; Fusion; LogScale / Next-Gen SIEM for the sequence rules.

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

1. **Custom IOAs:**
   - Under **Endpoint security → Custom IOA rule groups**, create a rule group per platform and add each rule with the
     fields given in the rule file.
   - Use the **Detect** (monitor) action only; never **Block** or **Kill** during testing.
   - Assign the group to a prevention policy that applies **only to a test host group**.
2. **LogScale / Next-Gen SIEM:**
   - Save each query as a saved search.
   - Add an alert with the **built-in email action** to a test mailbox.
3. **Falcon Fusion:**
   - Build workflows from the definitions with **notification actions only**.
   - **Don't add network containment or kill actions** during testing.
4. Review detections and alerts weekly and record false positives per rule.
