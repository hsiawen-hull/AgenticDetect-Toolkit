# FortiSIEM

**Description (planned):** rules for each kill-chain step and the host sequence (including steps fed by FortiEDR), CMDB groups for asset classes, notification policies, and FortiGate remediation with expiry.

**Prerequisites (planned):** IIS logs, Windows/Sysmon events or FortiEDR events, and FortiGate logs into FortiSIEM.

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

1. Create **CMDB device groups** for the asset classes and put **test devices only** in them.
2. Create each rule under **Resources → Rules → New**, using the event types, conditions, aggregation and time window
   in the rule file, or import the rule export when one is provided.
3. Set **Notification Policies** to **email or syslog only** to a test recipient.
4. **Don't enable remediation** (no FortiGate block scripts) during testing.
5. For FortiEDR-fed sequence rules, confirm that FortiEDR events arrive and that device names map to CMDB devices.
6. Review incidents and record false positives per rule.
