# Host kill chain

A short guide to the step model. The full definition, with every predicate and platform form, is in
[SPEC.md](SPEC.md), sections "High = sequence" and "Host kill chain + per-host windows".

> **Move into testing before going live.** These thresholds come with the v0.1.0-test release. Validate them in
> **Audit** mode in your own environment before you enable any automated action.

Detection follows **one entry-point host** on its own timeline, whichever source IPs are involved. Each risky action
on that host is classified as one **step**:

| Step | Examples (Windows / IIS / ASP.NET) |
|---|---|
| FINGERPRINT | **targeted** probing of this host, seen in its web logs: exploit-shaped requests, or probes from a source that touched at most 2 of the site's servers (by default) |
| VERIFY | marker strings echoed around command output, `whoami` / `hostname` under the web server |
| RECON | local enumeration from the web server's process tree, a whole-file read of `web.config` |
| NETRECON | the host itself scanning the internal network, enumerating AD / LDAP or spraying passwords |
| WRITE | a script page written into a web root |
| DECODE | certutil / base64 decoding into a page |
| DOWNLOAD | download cradles from the web server's process tree |
| PRIVESC | escalation tooling (potato tools, PrintSpoofer) and credential access other than keys |
| KEY | an actual ASP.NET machineKey or config-secret read |
| PERSIST | scheduled tasks, services, run keys, WMI subscriptions, new accounts |
| IMPAIR | AV / EDR / log / firewall tampering |

One action counts as one step, and repeating a step does not add steps: ten recon commands are one RECON step. When
one action could match several steps, the first in this order wins: KEY, PRIVESC, PERSIST, IMPAIR, DOWNLOAD, DECODE,
WRITE, NETRECON, RECON, VERIFY, FINGERPRINT.

## When a chain is High

- **High = `AIA-SEQ`:** at least **3 distinct steps on one host**. The post-exploit steps fall inside a **sliding
  60-minute window**, and at least one of them was **seen by the EDR**. A targeted FINGERPRINT may precede the first
  post-exploit step by up to 24 hours and counts as one step.
- **High = key access on its own (`AIA-03`), in two forms:**
  - **KEY PROVEN:** `aspnet_regiis.exe` started by the web server with a decrypt or key-export switch. This is the only
    key form that can drive an automated host action on its own. Treat it as key compromise: rotate the machineKey and
    connection strings on this server and every server that shares them.
  - **KEY EXPRESSION:** a PowerShell or reflection key read under the web server (`AIA-03e` and its platform forms).
    It pages at High and counts as the KEY step in the host sequence, but never acts alone, because a printed or quoted
    string can look the same. Verify whether the read actually ran; rotate if it did or if that can't be ruled out.
- **One or two steps are Medium step signals:** they notify or page, the web rules can block the single validated
  attacker address, and inline (T0) prevention still acts. They never isolate a host.
- **Web-log-only chains never isolate or kill.** Corroborated web evidence (at least 2 command- or secret-bearing
  requests from one source within 30 minutes) blocks the attacker address and pages.

Windows are evaluated per host and sliding; no platform uses fixed time buckets for anything that acts.

## What each platform can see

- **SIEM sequences** (Sentinel, LogScale, FortiSIEM, which also counts FortiEDR's steps) join web-log steps tied to the
  logging server with EDR steps, and see FINGERPRINT.
- **EDR-only platforms** (Defender XDR, Falcon custom IOA, SentinelOne) count the post-exploit steps they see. Steps
  that run inside the web server process without starting a new process may be invisible to them, so sending IIS logs
  to a SIEM sequence is strongly recommended.
- **Sigma** counts EDR steps in one correlation. The **analyzer** reads web and firewall logs only, and never raises
  `AIA-SEQ`.

These thresholds reduce false positives; they do not prove an intrusion.
