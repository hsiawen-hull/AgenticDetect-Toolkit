# Sigma

**Description (planned):** vendor-neutral rules and correlations for each kill-chain step and the host sequence, with an example placeholder pipeline, for SIEMs not covered by a dedicated folder.

**Prerequisites (planned):** sigma-cli / pySigma and the backend for your SIEM.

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

1. Install `sigma-cli` with the backend for your SIEM.
2. Convert the rules **with the example placeholder pipeline**. Replace its documentation-range values with your own
   test lists. For example, replacing BACKEND with your backend's name and EXAMPLE with the pipeline file name:
   `sigma convert -t BACKEND -p pipelines/EXAMPLE.yaml .`
3. Load the converted queries into a **test** SIEM instance as scheduled searches or alerts, with notification only.
4. Correlation rules need a backend that supports Sigma correlations; check yours first.
5. Review results and record false positives per rule.
