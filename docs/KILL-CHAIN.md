# Host kill chain (outline)

> **Outline only.** The definitions, thresholds and per-platform mappings are published with the first release.

Detection follows **one entry-point host** on its own timeline, whichever source IPs are involved. The planned stages:

| Stage | Examples (Windows / IIS / ASP.NET first) |
|---|---|
| Fingerprint | exploit-shaped probes, version enumeration, sweeps, AI/LLM-endpoint probing against the host |
| Verify | marker strings echoed around command output, `whoami` under the web server |
| Recon | local enumeration from the web server's process tree |
| Network recon | internal scans, AD/LDAP enumeration and password spraying *from* the host |
| Write / Decode / Download | web pages written into the web root, decoding into pages, download cradles |
| Privilege escalation | known escalation tooling launched from the web server's tree |
| Key theft | ASP.NET machineKey or secret extraction |
| Persistence / Impairment | services, tasks, run keys, accounts; defence tampering |

Planned rule of thumb (still under review): one or two steps page someone, block the attacker and let inline
prevention act. Host containment needs several distinct steps on the same host, including one seen by the EDR, or
key extraction.

## Key extraction (planned definition)

Key extraction means reflection into the framework's internal machineKey fields, or a key-decrypt tool launched from
the web server's child processes. ASP.NET's own normal loading of its configuration doesn't count, and approved
administrative tooling is excluded. Extraction also prompts rotating the machineKey and connection strings.

Fingerprinting may precede the other steps by up to a day. These thresholds are intended to reduce false positives;
they do not prove an intrusion, and each site must validate them in **Audit** mode before any action is enabled.
