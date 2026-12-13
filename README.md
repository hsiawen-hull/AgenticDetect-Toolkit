# AgenticDetect-Toolkit

**Detection and response for intrusions run by AI agents.**

An LLM-driven agent can exploit a web server, drop a web shell, steal keys and persist in under two minutes. This
toolkit is being built to follow each server's kill chain across the security platforms defenders already run, and to
respond according to what the server is.

> **Status: in progress. No rules or tools are published yet; the folders below describe what is planned.** Content is moved into testing before going live, and testing
> feedback is welcome ([how to help](#testing-feedback)).

## Platforms (planned)

| Vendor | Products | Folder |
|---|---|---|
| Microsoft | Defender XDR, Sentinel | [microsoft/](microsoft/) |
| CrowdStrike | Falcon custom IOA, Fusion, LogScale | [crowdstrike/](crowdstrike/) |
| Fortinet | FortiEDR, FortiSIEM, FortiGate | [fortinet/](fortinet/) |
| SentinelOne | Singularity (STAR rules) | [sentinelone/](sentinelone/) |
| Any SIEM | Sigma rules | [sigma/](sigma/) |
| No SIEM | Python analyzer for raw IIS and firewall logs | [analyzer/](analyzer/) |

The first release covers the **Microsoft web stack**: Windows Server, IIS and ASP.NET / .NET Framework.

## How it works

Rather than alerting on single events, the toolkit is designed to track each web server on its own timeline and watches for the
stages of an intrusion:

| Stage | What it looks like |
|---|---|
| Fingerprint | exploit-shaped probes, version enumeration and sweeps against the host |
| Verify and recon | marker strings, `whoami`, local enumeration under the web server |
| Network recon | internal scans, AD/LDAP enumeration and password spraying from the host |
| Stage tooling | web-shell writes, decoding, downloads |
| Escalate and hold | privilege escalation, persistence, defence tampering |
| Steal keys | ASP.NET machineKey and secret extraction |

**Response is tiered** by asset class and confidence (planned thresholds, still being validated):

- **One or two steps:** page an analyst and block the single validated attacker address; hosts are never isolated at
  this level.
- **Three distinct steps on one host (at least one seen by the EDR), or key extraction:** high priority. Lower-impact systems can be contained
  automatically; identity and critical servers always go to a person.
- **Every platform starts in Audit mode.** Actions are enabled only with the reviewed release, after each site has
  validated detections in Audit mode (the analyzer only recommends, never acts). Blocks expire, every action can be undone, and nothing deletes data.

Details: [kill chain](docs/KILL-CHAIN.md) · [response matrix](docs/RESPONSE-MATRIX.md) ·
[deployment guide](docs/DEPLOY.md)

## Built on our own threat research

- **[NemesIIS-Project](https://github.com/hsiawen-hull/NemesIIS-Project):** hunts, IOCs, YARA rules and a
  payload-free patch check for CVE-2026-142748, the IIS/ASP.NET flaw mass-exploited by AI-assisted tooling in
  December 2026.
- **[ARTEX research](https://cccsecuritycenter.org/artex_blocklist.html):** fingerprinting of exposed AI
  penetration-testing consoles, published as a daily firewall block list.
- **Incident response** on AI-assisted intrusions against IIS/ASP.NET servers. Case details are confidential; the
  detection logic is being tested in our internal lab on synthetic data that reproduces them; the public
  [test lab](testlab/) follows with the first release.

Public reporting by Cisco Talos, Acronis and Bitdefender describes the same pattern.

## Roadmap

- **First release:** Microsoft web stack, all platforms above, a synthetic [test lab](testlab/) and the deployment
  guide.
- **Next:** Linux, Apache and Nginx, PHP and WordPress, and Tomcat. These need their own key-theft steps (such as
  `wp-config.php`, `.env` and SSH keys), log parsers and Linux EDR rules.

See the [CHANGELOG](CHANGELOG.md) for what has been published.

## Testing feedback

We welcome feedback from people running early builds in a **lab or non-production environment, with response actions
off**: false positives, misses, field or syntax problems on your platform version, and responses that don't behave
as described.

- **Open an issue** with the rule ID (`AIA-xx`), the platform and version, and what you expected versus what
  happened.
- **Or email** `notifications@cccsecuritycenter.org`.
- **Never post real logs, IP addresses, hostnames, usernames or other personal data.** Use documentation ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and placeholder names.

## License

MIT. See [LICENSE](LICENSE).
