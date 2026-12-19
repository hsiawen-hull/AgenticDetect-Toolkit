# AgenticDetect-Toolkit

**Detection and response for intrusions run by AI agents.**

An LLM-driven agent can exploit a web server, drop a web shell, steal keys and persist in under two minutes. This
toolkit follows each server's kill chain across the security platforms defenders already run, and responds according
to what the server is.

**What "AIA" means.** Every rule in this toolkit has an ID starting with **AIA**, short for **AI-agent attack**: an intrusion carried out by an AI agent (an LLM-driven attack tool) rather than a person typing commands. AIA-01, AIA-03 and so on are the individual rules; AIA-SEQ is the rule that joins their steps into one attack chain.

> **Known issues (2026-12-19):** some Microsoft Sentinel rules, saved functions and replay queries in v0.1.2-test do
> not run as published. See [Known issues in the CHANGELOG](CHANGELOG.md#known-issues-in-012-test-found-2026-12-19-in-a-production-pilot-fixes-planned-for-013-test)
> for the list and workarounds. Fixes are planned for v0.1.3-test.
>
> **Status: test release v0.1.2-test (2026-12-14).** Rules, the analyzer and the synthetic test lab are
> published for testing. New in this release: easier, safer loading. Sentinel rules deploy **disabled** with one
> button and are configured through watchlists (no query edits); CrowdStrike and SentinelOne get loaders that create
> rules disabled or as drafts, dry run first ([CHANGELOG](CHANGELOG.md)). **Move into testing before going live:** run everything in a lab, a non-production
> environment, or a **production pilot in Audit mode** (watch-only, a small pilot group, every automated action off;
> see [docs/PRODUCTION-PILOT.md](docs/PRODUCTION-PILOT.md)). Turn on blocking, kill, quarantine or isolation only after
> you have validated it in your own environment. Testing feedback is welcome
> ([how to help](#testing-feedback)).


> **Linux web servers: keep them out of automated response for now.** This release is built for Windows/IIS. On Linux
> web servers (PHP-FPM, Tomcat) some rules also fire on normal activity: WordPress plugin and theme updates, template
> caches and CI tools such as Jenkins. In Contain-light and Full mode, CrowdStrike's `AIA-04d` page-write **Block** could block a
> WordPress update. Until the Linux rules ship, **don't enable any AIA automated action for a scope that contains
> Linux hosts**, and treat AIA alerts on them as watch-only. Do this by leaving the AIA actions off for those scopes,
> never by moving hosts or changing their existing policies; and check that existing automation can't act on those
> alerts. The vendor folders say how for each platform.
## Platforms

| Vendor | Products | Folder |
|---|---|---|
| Microsoft | Defender XDR, Sentinel | [microsoft/](microsoft/) · [quickstart](microsoft/QUICKSTART.md) · [Sentinel deploy kit](microsoft/sentinel/deploy/README.md) · [pre-flight checks](microsoft/sentinel/preflight/) |
| CrowdStrike | Falcon custom IOA, Fusion, LogScale | [crowdstrike/](crowdstrike/) · [quickstart](crowdstrike/QUICKSTART.md) · [import loader](crowdstrike/import/README.md) |
| Fortinet | FortiEDR, FortiSIEM, FortiGate | [fortinet/](fortinet/) · [quickstart](fortinet/QUICKSTART.md) |
| SentinelOne | Singularity (STAR rules) | [sentinelone/](sentinelone/) · [quickstart](sentinelone/QUICKSTART.md) · [import loader](sentinelone/import/README.md) |
| Any SIEM | Sigma rules | [sigma/](sigma/) |
| No SIEM | Python analyzer for raw IIS and firewall logs | [analyzer/](analyzer/) |

This release covers the **Microsoft web stack**: Windows Server, IIS and ASP.NET / .NET Framework. Other web stacks
are in progress (see the [roadmap](#roadmap)).

## How it works

Rather than alerting on single events, the toolkit tracks each web server on its own timeline and watches for the
stages of an intrusion:

| Stage | What it looks like |
|---|---|
| Fingerprint | exploit-shaped probes, version enumeration and sweeps against the host |
| Verify and recon | marker strings, `whoami`, local enumeration under the web server |
| Network recon | internal scans, AD/LDAP enumeration and password spraying from the host |
| Stage tooling | web-shell writes, decoding, downloads |
| Escalate and hold | privilege escalation, persistence, defence tampering |
| Steal keys | ASP.NET machineKey and secret extraction |

**Response is tiered** by asset class and confidence (thresholds to validate in your own environment):

- **One or two steps:** alert an analyst and, where the response matrix allows it, block the single validated attacker
  address; hosts are never isolated at this level. Whether anything is blocked depends on mode (Audit never blocks),
  asset class (class E never gets an automated block), the evidence and the platform: see
  [docs/RESPONSE-MATRIX.md](docs/RESPONSE-MATRIX.md).
- **Three distinct steps on one host (at least one seen by the EDR), or key extraction:** high priority. Lower-impact systems can be contained
  automatically; identity and critical servers are never isolated
  automatically; a person decides.
- **Every platform starts in Audit mode.** Actions are enabled only after each site has validated detections in
  Audit mode (the analyzer only recommends, never acts). Blocks expire, with two exceptions: class A
  holds stay until a person releases them, and the optional FortiSIEM address-group block (classes B-D) has no verified
  automatic expiry, so test a manual release before enabling it. Every action can be undone, and nothing
  deletes data.

**The SIEM is the focal point.** EDR and web-server logs flow into it, because the host kill chain is only fully
visible when the two are joined; firewall logs add the edge view, and the EDR keeps its own path for endpoint
containment. Each vendor folder opens with its
effective workflow: what to onboard, where it flows, where alerts land and who acts
([Microsoft](microsoft/README.md#the-effective-workflow) · [CrowdStrike](crowdstrike/README.md#the-effective-workflow) ·
[Fortinet](fortinet/README.md#the-effective-workflow) · [SentinelOne](sentinelone/README.md#the-effective-workflow)).

Details: [specification](docs/SPEC.md) · [kill chain](docs/KILL-CHAIN.md) ·
[response matrix](docs/RESPONSE-MATRIX.md) · [Catching AI-Agent Intrusions: the rules explained](docs/RULES-GUIDE.md) ([PDF](docs/RULES-GUIDE.pdf)) · [deployment guide](docs/DEPLOY.md) ·
[tuning with an AI agent](docs/TUNING-WITH-AN-AGENT.md) ·
[testing without a test environment](docs/PRODUCTION-PILOT.md)

## Built on our own threat research

- **[NemesIIS-Project](https://github.com/hsiawen-hull/NemesIIS-Project):** hunts, IOCs, YARA rules and a
  payload-free patch check for CVE-2026-142748, the IIS/ASP.NET flaw mass-exploited by AI-assisted tooling in
  December 2026.
- **[ARTEX research](https://cccsecuritycenter.org/artex_blocklist.html):** fingerprinting of exposed AI
  penetration-testing consoles, published as a daily firewall block list.
- **Incident response** on AI-assisted intrusions against IIS/ASP.NET servers. Case details are confidential; the
  detection logic is tested on synthetic data that reproduces them, in the public [test lab](testlab/).

Public reporting by Cisco Talos, Acronis and Bitdefender describes the same pattern.

## Related work and how this differs

Others are publishing detections for AI-driven attacks, and this toolkit builds on, and should be used alongside, their
work:

- **[ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)** (MIT):
  a large public set of agentic-framework detections, across KQL, Sigma, Splunk, Elastic, network and WAF formats, with
  decoys.
- **[MalwareMustDie MMD-072-2026](https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html)**:
  ARTEX detection signatures and correlation rules with confidence-tiered response.
- **[Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)**:
  research and prebuilt rules on agentic offensive frameworks and on NemesIIS post-exploitation.
- **[SigmaHQ](https://github.com/SigmaHQ/sigma)** web-shell and IIS rules, and the
  [Sigma correlation specification](https://github.com/SigmaHQ/sigma-specification).
- **Splunk risk-based alerting**, the established model for accumulating evidence per entity.
- NemesIIS-specific kits such as
  [IIS2Bleed-Nemesiis-detection-kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit) (Apache-2.0).

No rule text is copied from these projects.

**What this toolkit adds:**
- **Native content for each platform's own engine and response:** Defender XDR and Sentinel, CrowdStrike Falcon (IOA,
  Fusion, Next-Gen SIEM), Fortinet (FortiEDR, FortiSIEM, FortiGate) and SentinelOne. The full host kill chain, joining
  endpoint and web evidence, runs on Sentinel, Next-Gen SIEM and FortiSIEM. SentinelOne covers the endpoint part, and
  joining its alerts with web logs in a SIEM is planned.
- **A per-host kill chain:** distinct attack steps on one server, with at least one seen by the EDR, rather than
  single alerts.
- **Response tiered by asset class and confidence,** with an Audit-first rollout and automatic actions that can be
  undone.
- **A synthetic test lab:** rule emulations bound to the shipped rule text, safety checks on every response action,
  and mutation self-tests.

## Roadmap

- **v0.1.0-test, v0.1.1-test and v0.1.2-test (published):** Microsoft web stack, all platforms above, the synthetic
  [test lab](testlab/) and the [deployment guide](docs/DEPLOY.md), for testing. v0.1.2-test adds the Sentinel deploy
  kit and pre-flight checks, and the CrowdStrike and SentinelOne import loaders.
- **Next:** fixes from testing feedback.
- **In progress:** Linux, Apache and Nginx, PHP and WordPress, and Tomcat. These need their own key-theft steps (such
  as `wp-config.php`, `.env` and SSH keys), log parsers and Linux EDR rules.

See the [CHANGELOG](CHANGELOG.md) for what has been published.

## Testing feedback

We welcome feedback from people running the test release in a **lab, a non-production environment or a production
pilot in Audit mode, with response
actions off**: false positives, misses, field or syntax problems on your platform version, and responses that don't behave
as described.

- **Open an issue** with the rule ID (`AIA-xx`), the platform and version, and what you expected versus what
  happened.
- **Or email** `notifications@cccsecuritycenter.org`.
- **Never post real logs, IP addresses, hostnames, usernames or other personal data.** Use documentation ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and placeholder names.

## License

MIT. See [LICENSE](LICENSE).
