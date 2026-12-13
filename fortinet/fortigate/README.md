# FortiGate

**Description:** IPS signatures for exploit and web-shell request shapes, and guidance for expiring quarantine.

**Prerequisites:** Inbound SSL inspection for HTTPS sites (otherwise signatures can't see the traffic).

> **Move into testing before going live.** This folder is part of the first test release (v0.1.0-test). Run it in a
> lab, a non-production environment, or a **production pilot in Audit mode** (watch-only, a small pilot group,
> every automated action off: see [PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md)). Turn on blocking, kill,
> quarantine or isolation only after you have validated it in your own environment. See **How to integrate**
> below.

All content ships in **Audit** mode first. See [docs/DEPLOY.md](../../docs/DEPLOY.md) for rollout, and
[docs/RESPONSE-MATRIX.md](../../docs/RESPONSE-MATRIX.md) for what this platform can and can't do natively.

## How to integrate

> Integrate the rules first in a lab, a non-production environment, or a production pilot in Audit mode
> ([PRODUCTION-PILOT.md](../../docs/PRODUCTION-PILOT.md)), with **every automated response action turned off**, and check field names and syntax marked `[ASSUMPTION]` in the
> rule files on your platform version. Production use, and turning on blocking, killing, quarantine or isolation,
> come only after testing shows the rules behave in your environment, following the rollout in `docs/DEPLOY.md`.
>
> **Before testing, check your existing automation.** Rules from this pack create alerts named `AIA-…`. Make sure no
> automation already in your environment will act on them: automated investigation and remediation, SOAR playbooks,
> automation rules, Fusion workflows, SIEM remediation policies, or EDR policy-driven mitigation. Keep the shipped
> rule names (the correlations depend on them). A production pilot is for a tenant where none of this pack's rules run
> yet; if some already run, change them through DEPLOY's process instead. Verify the `AIA-` exclusion matches no
> unrelated alert and apply it at alert or rule level, never to a whole incident; otherwise keep the rules as searches. If you can't confirm this, don't test there.

1. Create each custom IPS signature from the rule file.
2. Add the signatures to an IPS sensor with action **Monitor** (allow and log) and **logging enabled**, then confirm a
   test request produces an IPS log entry. Don't rely on **Pass**, which may allow traffic without logging it.
3. Apply the sensor to a **test firewall policy** in front of lab web servers only. **Don't enable quarantine.**
4. For HTTPS sites, apply **inbound SSL inspection** to the test policy, or the signatures will see nothing.
5. Review the IPS logs for hits and false positives.

## Contents

- [fortigate_t0.md](fortigate_t0.md): AIA: FortiGate T0 guidance (IPS signatures, agent-tempo rate idea, block point)
