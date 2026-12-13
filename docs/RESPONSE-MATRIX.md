# Response matrix

A short guide to how responses are chosen. The full rules, with per-platform details, are in [SPEC.md](SPEC.md),
sections "Response matrix", "Rollout modes" and "Cross-platform rules".

> **Move into testing before going live.** Every platform starts in **Audit** (detect and notify only). Enable
> automated actions only after you have validated the detections in your own environment.

Responses depend on **what the asset is** and **how confident the detection is**.

## Asset classes

- **A:** identity and core (domain controllers, AD FS, CA, Entra Connect, security consoles).
- **B:** critical single-instance service (student information system, ERP, payment, a single-box main site).
- **C:** redundant or low-impact internet-facing (pool node, departmental, test).
- **D:** internal non-critical server.
- **E:** endpoint.
- **Untagged assets are treated as B.** A host in more than one class gets no automated action, only a notification.
  Two documented platform exceptions resolve the class by rank instead (A > B > C > D > E, so the higher-impact class
  wins): SentinelOne's ranked dynamic groups and the Defender near-real-time variant's ranked device groups. See
  [docs/SPEC.md](SPEC.md).

## Matrix

| Class | High | Medium | Low |
|---|---|---|---|
| A | block IP (no expiry, released by a person), kill process, quarantine file; **page now**; isolation only by a person | block IP, page; T0 prevention only | notify, watch |
| B | block IP, kill process tree, quarantine file, recycle app pool; isolation is one click | block IP, notify; T0 prevention only | digest |
| C | **isolate** + block IP + collect investigation package | block IP, notify; T0 prevention only | digest |
| D | isolate + block IP | block IP, notify; T0 prevention only | digest |
| E | isolate | notify; T0 prevention only | digest |

- **High** means a host sequence (`AIA-SEQ`: at least 3 distinct steps on one host, at least one seen by the EDR) or
  key access (`AIA-03`). Host actions (kill, quarantine, isolation) come only from the sequence or from **KEY PROVEN**
  (`aspnet_regiis.exe` started by the web server with a decrypt or key-export switch). A **KEY EXPRESSION** alert
  (PowerShell or reflection key read) pages at High but never acts alone; verify whether the read actually ran. See
  [KILL-CHAIN.md](KILL-CHAIN.md).
- **Medium** means one or two step signals and the other Medium rules. "T0 prevention only" means the inline stops
  the content documents (EDR page-write block, the dropped-tool kill / block, AV, ASR); never isolation.
- **Web-only evidence** never isolates or kills: it blocks the attacker address and pages.
- Class E never gets an automated IP block.

## Rollout modes

1. **Audit:** detect and notify only, for about two weeks, to measure your false-positive rate. Nothing is blocked,
   quarantined or isolated on any platform.
2. **Contain-light:** automatic IP block, process kill and file quarantine where the platform supports them;
   isolation needs a person.
3. **Full:** the matrix as designed.

Defender XDR ships Audit and Full only, in two response variants (Strict by default, or Near-real-time). The
[deployment guide](DEPLOY.md) lists what to check before each promotion.

## Safety principles

- Nothing deletes data, disables accounts or wipes hosts automatically.
- Every automated IP block targets one validated public attacker address, passes an allowlist check and expires after
  7 days (class A: released by a person).
- Identity and critical servers (classes A and B) are never isolated automatically.
- Every automated action has a documented undo and writes an audit entry.

## What each platform can do natively

| Platform | Notes |
|---|---|
| Microsoft Defender XDR | No kill action: class A High = quarantine + page. Device actions run on hourly gated rule instances by default. |
| Microsoft Sentinel | Tags, routes and assigns incidents; the firewall-block playbook is optional and ships disabled. Host actions come from Defender. |
| CrowdStrike Falcon | Custom IOA block / kill (T0) and Fusion network containment by host group. |
| Fortinet FortiSIEM, FortiEDR, FortiGate | FortiSIEM correlates the sequence; FortiEDR isolates through Collector-Group playbooks; FortiGate quarantines with expiry (never for class A). FortiSIEM's automatic block ships disabled until you verify an expiry. |
| SentinelOne | Network Quarantine only, on classes C to E. Automatic kill and file quarantine are not used (the only per-rule form, "Treat as Threat", cannot always be undone). |
| Sigma | Detection only; your SIEM decides what to automate. |
| Analyzer | Recommends only: a report and an expiring block-list file. |
