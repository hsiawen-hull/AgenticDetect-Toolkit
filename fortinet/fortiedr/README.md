# FortiEDR

**Description (planned):** scheduled Threat Hunting queries for each kill-chain step and key extraction, and one Collector Group playbook per asset class. The host sequence itself runs in FortiSIEM.

**Prerequisites (planned):** FortiEDR with the Threat Hunting add-on; a collection profile beyond the default on web servers; FortiSIEM for the sequence rule.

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

1. In **Threat Hunting**, paste each query.
2. Run it over a recent period and review the results.
3. Save it as a **scheduled query** with the classification given in the rule file.
4. **Don't tick "Community Query"**. It shares the query outside your organisation; check your product documentation
   for exactly who can see it and whether it can be withdrawn.
5. Use a **dedicated lab Collector Group, with lab collectors only**. Never move production collectors, and never
   change a production group's policies to Simulation: that weakens their existing protection. In the lab group, use a
   collection profile beyond the default so the query has data to match.
6. Give the test group's playbook **notification actions only**. **Never use "Delete file" or "Block address on
   firewall"**, and don't enable isolation or terminate during testing.
7. Send FortiEDR events to FortiSIEM if you want to test the host sequence, which runs there.
