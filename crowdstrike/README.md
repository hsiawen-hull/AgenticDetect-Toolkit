# CrowdStrike Falcon

**Description (planned):** custom IOA rule groups (detect and block variants), Falcon Fusion workflows for notification and containment by host group, and LogScale queries for step and sequence detection.

**Prerequisites (planned):** Falcon Insight on the web servers; Fusion; LogScale / Next-Gen SIEM for the sequence rules.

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
