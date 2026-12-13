# Raw-log analyzer

**Description (planned):** a standard-library Python tool that reads exported IIS and firewall logs, applies the web-side detections, scores sources, and recommends (never performs) a response, including an expiring block-list file.

**Prerequisites (planned):** Python 3 and exported logs; for sites without a SIEM.

> **Move into testing before going live.** Nothing is published here yet. When content lands, run it in a lab or
> non-production environment first, with automated responses off. Production use waits for the reviewed release. See **How to
> integrate** below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

> Integrate the rules first in a lab or non-production environment, with
> **every automated response action turned off**, and check field names and syntax marked `[ASSUMPTION]` in the
> rule files on your platform version. Production use, and turning on blocking, killing, quarantine or isolation,
> wait for the reviewed release and come after testing shows the rules behave in your environment, following the rollout in `docs/DEPLOY.md`.
>
> **Before testing, check your existing automation.** Rules from this pack create alerts named `AIA-…`. Make sure no
> automation already in your environment will act on them: automated investigation and remediation, SOAR playbooks,
> automation rules, Fusion workflows, SIEM remediation policies, or EDR policy-driven mitigation. Exclude `AIA-`
> alerts from that automation, or test in an isolated environment. If you can't confirm this, don't test there.

1. Export IIS W3C logs (and, optionally, firewall logs) from a **test** or historical period to a local folder.
2. Run the analyzer in its default **audit** mode. It writes a report and a list of block **candidates** only; it never
   acts on anything.
3. Review the report, then tune the allowlist and asset-class CSV.
4. **Don't feed its output to a firewall** during testing.
