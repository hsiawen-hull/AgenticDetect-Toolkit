# Microsoft Sentinel

**Description (planned):** analytics rules (Device tables plus IIS W3C logs), watchlists for asset classes, allowlist and rollout mode, automation rules that tag and route incidents, and an optional firewall-block playbook that ships disabled.

**Prerequisites (planned):** Defender XDR connector; IIS W3C logs via the Azure Monitor Agent; firewall logs via CEF/Syslog where available.

> **Move into testing before going live.** Nothing is published here yet. When content lands, run it in a lab or
> non-production environment first, with automated responses off. Production use waits for the reviewed release. See **How to
> integrate** below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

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

1. Use a **test workspace** (or a non-production Sentinel instance) with the Defender XDR connector and IIS W3C logs
   (Azure Monitor Agent) connected.
2. Upload the watchlists from the CSV templates. Put **test hosts only** in the asset-class list, and keep the rollout
   mode set to **Audit**.
3. Import each analytics rule. Either convert the YAML into an ARM template and deploy it, or create the rule under
   **Analytics → Create → Scheduled / NRT query rule** with the query, schedule and entity mapping from the file.
4. Create the automation rules with **tag / assign / severity actions only**.
5. **Don't deploy the optional playbook** during testing. It ships disabled; leave it that way.
6. Review incidents daily and record false positives per rule.
