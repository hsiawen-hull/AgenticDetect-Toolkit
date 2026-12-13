# Synthetic test lab

**Description (planned):** synthetic attack chains and benign look-alikes rendered into each platform's log format, emulations of every rule, safety checks on every configured response action, and a self-test that breaks rules on purpose to prove the lab notices. All data is synthetic (documentation IP ranges, generic hostnames).

**Prerequisites (planned):** Python 3. Optional: pySigma for the Sigma rules.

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

1. Install Python 3. Optionally install pySigma in a virtual environment to run the Sigma rules.
2. Once the lab is published: generate the synthetic data, then run the test suite. It is planned to run each
   platform's rules against attack chains and benign look-alikes, and to check each configured response action
   against the safety rules. Nothing in this folder can be run yet.
3. All data is synthetic: documentation IP ranges and generic hostnames. Nothing is sent anywhere.
4. Use the lab to check your own tuning before changing anything in a real tenant.
