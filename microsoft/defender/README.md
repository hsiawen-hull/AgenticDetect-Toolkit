# Microsoft Defender XDR

**Description (planned):** custom detection rules for each kill-chain step, the host sequence rule and key extraction, with response actions scoped by device group (a strict default variant and an optional near-real-time variant).

**Prerequisites (planned):** Defender for Endpoint on the web servers; device tags or groups for asset classes A–E.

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

1. In the Microsoft Defender portal, open **Hunting → Advanced hunting** and paste one rule's query.
2. Run it over the last 7–30 days and review the results before saving anything.
3. Choose **Create detection rule**:
   - set the frequency given in the rule header;
   - map the entities listed there;
   - **select no response actions** (leave isolate, collect package and quarantine unticked).
4. **Restrict the query itself to test devices.** Add a filter on `DeviceName` (or a test device tag) to the query, so
   alerts come only from lab web servers. Device-group scope on the rule controls which devices response actions can
   affect, not which devices the query matches. Also scope the rule to the test device group.
5. Route alerts with **Settings → Microsoft Defender XDR → Email notifications** to a test mailbox.
6. Record each rule's alert count per week. That evidence is what a later promotion decision is based on.
