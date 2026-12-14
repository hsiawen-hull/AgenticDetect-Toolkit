# Testing without a test environment: the production pilot

Many organisations don't have a separate lab or non-production tenant for their EDR and SIEM. This guide is the safe
path for them: prove the rules offline and on historical data first, then run them in production **watch-only**,
on a small pilot group, before anything is allowed to act. Rule IDs start with **AIA**, short for **AI-agent attack** (an intrusion run by an AI agent rather than a person).

The risk is controlled by **scope and by keeping every automated action off**, not by a separate environment.

## First rule: the pilot must not break anything

The pilot **only adds detections**. It never removes or weakens anything that already protects your systems, and it
must not put load on them:

- **Never change existing protection.** Don't move production servers to other policies, don't put production
  policies into Simulation, Detect or Monitor mode, and don't disable existing prevention, AV/ASR, IOAs, IPS
  signatures or SIEM rules to make room for these. New rules sit alongside what you have.
- **Don't move production servers between groups for the pilot.** Group membership (Defender device groups, Falcon
  host groups, FortiEDR Collector Groups, SentinelOne groups) can change prevention policies, automation levels,
  playbooks, collection profiles and notification routing all at once. Scope pilot rules by restricting the **alert targets** (the
  hosts an alert may be raised for) with a hostname list or a tag that no policy, group rule or automation uses, while
  keeping the rule's **inputs** complete: for example, the targeted-fingerprint breadth check needs the logs of every
  internet-facing server, so filtering inputs to the pilot servers would make broad scanning look targeted. If that
  can't be done within the capacity budget, keep the rule as a search and note the limitation.
  In Microsoft Sentinel (since v0.1.2-test) this is built in: put `yes` in the `Pilot` column of the `AIA_AssetClass`
  watchlist for each pilot server, and every Sentinel rule raises alerts only for those servers while still reading
  every server's data. Nothing is edited in the queries. A pilot row needs a `Host`; the Sentinel pre-flight query
  `aia_preflight_2_watchlists.kql` warns when no pilot server is set, because then every server can alert.
  Class groups for automated response come later, with their own DEPLOY tests.
- **Never act.** Every rule in the pilot is watch-only (step 3). No kill, quarantine, isolation, network containment
  or IP block, and no rule changes on firewalls.
- **Mind the load.** Agree a capacity budget for the **combined** scheduled workload with whoever runs the platform,
  and **enable rules one at a time**, checking the effect before adding the next. If the budget can't be confirmed, keep
  the rules as manual searches. Scheduled searches cost SIEM and EDR capacity: stagger schedules (FortiEDR warns against
  concurrent scheduled queries), keep lookbacks as shipped, watch query run times and the capacity checks the pack
  ships, and note any extra ingestion cost (for example streaming Defender Device tables into Sentinel). Stop a rule
  that runs slowly or times out.
- **Mind the people.** No pages to on-call from the pilot (step 3).
- **DEPLOY's rollout settings apply to new pilot controls only.** Where DEPLOY.md says to put ASR rules in Audit or an
  IPS sensor in Pass or Monitor, that means **new** AIA controls on a test policy or test asset. Never change existing
  ASR, AV, IPS or prevention settings, and use Monitor with logging (not Pass) when testing IPS signatures.
- **Have the off switch ready. For every rule you enable, write down how to disable it and who can, before you
  enable it.

## 1. Prove the logic offline: the synthetic test lab

Run the [test lab](../testlab/) on any workstation. It needs no tenant and sends nothing anywhere:

```sh
python3 -I testlab/run_tests.py --mode audit --defender-variant both
```

It is evidence that the emulated detection logic, and the response model in Audit mode, behave as designed
against synthetic attacks and harmless look-alikes; it executes no real actions. It emulates the rules rather than running your products, so it can't show that
field names, rule wiring or actions work on your version. Steps 2 and 3 check query compatibility and alert
generation and routing only; action scope, execution and rollback need the separately authorised tests in step 4.

## 2. Run the rules against your own history (read-only)

Before deploying anything, run each rule's query as an ordinary search. Searches are read-only but not free: they
use SIEM and EDR capacity. Agree a capacity budget with whoever runs the platform first,
run one query at a time, staggered, at quiet times, **start small** (evaluate only the last few hours, but always include each rule's full lookback and correlation window
before that period, for example the 24 hours the fingerprint breadth check needs; keep every input a rule correlates
across complete, such as all internet-facing
servers for the fingerprint breadth check, and narrow only the alert targets; if that exceeds the budget, treat that
rule's estimate as unavailable), check
each query's run time and cost against the budget, respect your platform's query limits, and widen step by step
towards 7–30 days only when that is clearly safe:

| Platform | Where to run it |
|---|---|
| Microsoft Defender XDR | Advanced hunting |
| Microsoft Sentinel | Logs |
| CrowdStrike | Next-Gen SIEM / LogScale search; Event Search for IOA logic |
| Fortinet | FortiSIEM Analytics search; FortiEDR Threat Hunting |
| SentinelOne | Deep Visibility / Event Search, PowerQuery |

A search changes no configuration and cannot act. It gives early, partial evidence:
- whether the fields exist and the query runs on your version (some rule types, such as Falcon custom IOAs, STAR
  correlation rules or FortiSIEM multi-pattern rules, have no exact search equivalent and need an approximate query);
- an **estimate** of how many results each rule would produce on the history you have. Many rules carry their own
  time filters (for example `ago(40m)`), so widening the search window alone doesn't replay history: run successive
  windows with every time boundary in the query anchored to an explicit historical evaluation time, **bounded above
  and below** (a bare `ago()` lower bound also reads everything after the window), shifted together (keeping each rule's own lookback and correlation
  window), or treat the longer-period estimate as unavailable (approximate queries, missing
  telemetry, retention and the deployed rule's scheduling or correlation can make real volumes differ);
- which normal applications trip which rules. Tune those first, for example with the
  [agent tuning guide](TUNING-WITH-AN-AGENT.md).

An empty result is not proof of safety: check that the log source the rule needs is actually present. A search also
can't show how the deployed rule, its alert routing or its actions will behave; the pilot does that.

## 3. Turn on a production pilot in Audit mode

Deploy the rules for real, but watch-only:

| Platform | Watch-only setting |
|---|---|
| Defender XDR | Custom detections with **no response actions** selected |
| Sentinel | Analytics rules with **no automation rule actions** beyond tagging, and no playbook |
| CrowdStrike | IOA logic as **Next-Gen SIEM / Event Search queries only** (an IOA rule group takes effect only when assigned to a prevention policy, which changes production protection; the import loader can create the group disabled and unassigned, which changes nothing, but never assign it in the pilot); Next-Gen SIEM saved searches scoped to the pilot servers; Fusion workflows **disabled** for the pilot |
| FortiEDR | Leave existing Collector Groups, policies and **playbooks unchanged** (a group carries one playbook; never replace it). Save each AIA query with **Trigger Playbook Actions off** and every query action off, and with a classification you have verified none of your playbooks acts on. Changing the classification can stop the FortiSIEM sequence from recognising the step, so verify the event transport and the sequence's mapping in FortiSIEM; if you can't, record the FortiEDR part of the sequence as untested. If none of this can be confirmed, run the queries as manual Threat Hunting searches only |
| FortiGate | **Leave FortiGate configuration out of the production pilot.** Applying a sensor to a policy replaces the one already there. Use FortiGate's existing logs only. Test the AIA signatures and SSL inspection only in a lab, or on a test VIP and policy demonstrably isolated from production traffic; otherwise leave FortiGate configuration untouched |
| FortiSIEM | Notification Policies only; no remediation |
| SentinelOne | STAR rules **alert-only**; Network Quarantine and Treat as Threat **off** |

And keep the blast radius small:
- **Pilot group:** scope the rules to a few lower-impact servers (asset classes C or D), never identity or critical
  systems at this stage. **Don't enable a rule whose scope and alert routing can't be restricted to the pilot group;**
  keep it as a read-only search (step 2) until it can be.
- **Pilot mailbox:** route alerts to a pilot mailbox or channel the pilot team reads, not the on-call pager. Check
  **every** notification path the new alerts could take, including existing notification rules, SOAR and ticketing
  integrations and email-to-pager bridges, and confirm none of them reaches on-call.
- **Pilot only where the pack isn't running yet.** Keep the shipped rule names: the sequence, score and anchor rules
  match on them (for example `AIA-01`, `AIA-SEQ-`), and renaming breaks them silently. If some of this pack's rules
  already run in the tenant, don't pilot alongside them; change them through DEPLOY's process instead.
- **Check existing automation first.** Make sure nothing in your environment acts on `AIA-` alerts: automated
  investigation and remediation, Defender automatic attack disruption, SOAR playbooks, automation rules, Fusion
  workflows, FortiSIEM remediation or EDR policy-driven mitigation. The owner must confirm none of it can act
  or page on AIA alerts. If something would, keep the rules as searches until an exclusion has been planned and
  approved as its own change by that system's owner (because no AIA rules ran before, an `AIA-` exclusion should touch
  nothing else; confirm it matches nothing outside this pack). Also check **incident grouping**: platforms
  can merge a pilot alert into an incident with real detections, and an exclusion written on incidents would then
  suppress automation for those too. Exclude at the alert or rule level, never on whole incidents. If an exclusion
  could suppress action on any existing detection, keep the pilot rules as searches.
- **Write down the undo.** For every rule you enable, note how to disable it and who can.

## 4. Optional: a throwaway test server inside production

If you want to fire the harmless test behaviours on purpose, one short-lived IIS virtual machine is enough. Use it
for **alert-only behaviour tests** as below. **Action and rollback tests** (DEPLOY) on the same host are a separate,
explicitly authorised exercise: a written test plan naming the action, its scope limited to this host by host-specific
routing, the rollback, and a check that no real system can be affected. **Every action target must be an isolated test
resource**: the test host itself for host actions, and for IP blocks a dedicated test address whose block affects no
shared or production traffic. If that can't be verified, don't run the action test.
- onboard it to your own EDR tenant, in its own device or host group;
- put it on a **controlled network segment** with no route to production systems, and use test identities only;
- send test traffic to it **from a dedicated test client address** whose block could affect nothing else (never a
  shared NAT, proxy, scanner or office address): existing detections may respond to test requests by blocking the
  **source** address, not just by acting on the host;
- send its IIS logs to your SIEM;
- give it no production data, credentials or trust relationships;
- **before running any behaviour,** review every existing control that applies to it (EDR prevention policy, existing
  SIEM rules and automation, notification routing), get authorisation from whoever owns those controls, and make sure
  every response and paging path that could act on it, **including source-IP blocks of the test client**, is
  excluded **for this test host and test client only**, with host-specific
  exclusions verified not to affect any other system. **Never disable a shared response or paging path** to run a
  test. If you can't confirm that, don't run the behaviour. Only run a behaviour whose effects you understand;
- delete it when the pilot ends.

It works as a mini-lab inside your real tenant, with your real product versions.

## 5. Promote in stages

| Stage | Scope | Actions | Before entering this stage |
|---|---|---|---|
| Pilot | A few class C/D servers | none (watch-only) | Steps 1-2 done; the "first rule" checks above confirmed; off switch written down |
| Broad audit | All servers in scope | none (watch-only) | Several weeks of pilot alerts reviewed, false positives tuned, no unexplained alerts; the capacity budget (for the combined workload), notification routing and existing-automation checks **repeated for every newly included scope**. Any scope that can't pass them stays as manual searches |
| Contain-light (where the platform has it: Defender has no Contain-light stage, and SentinelOne keeps Audit behaviour there; see DEPLOY.md) | Class C/D/E (and any class A/B rows you choose from the matrix) | the limited actions in [DEPLOY.md](DEPLOY.md) | **DEPLOY's action and rollback tests passed on test assets** for every action in this stage (right host, scope, expiry, undo); representative adversarial behaviours fired on the real platform (step 4), with untested cases kept in Audit; written sign-off |
| Full | Class C/D/E (and the class A/B matrix rows) | as in the [response matrix](RESPONSE-MATRIX.md) | The same tests, adversarial checks and sign-off for the Full actions |

**A watch-only pilot shows alert volume and false positives; it does not prove detection coverage or automated
response.** Real-platform tests of representative adversarial behaviours (step 4) give evidence only for the behaviours and
configurations tested; broader coverage remains unproven. Record any untested case as outstanding. Actions, their scoping, expiry and undo are only
validated by DEPLOY's action and rollback tests, run on test assets (for example the throwaway server in step 4).

Identity and critical servers (classes A and B) are **never isolated automatically** at any stage; a person decides.
Narrower automatic actions can still apply to them once promoted, as the [response matrix](RESPONSE-MATRIX.md) sets
out: for example process kill and file quarantine on a proven high-confidence detection, and IP blocks. Class A IP blocks
**do not expire**: they stay until a person releases them. Review those rows before promoting.
Use the promotion checklists in [DEPLOY.md](DEPLOY.md) at every step. Checklist items that page the real on-call
rota (for example DEPLOY's class A paging test) are **not** part of the watch-only pilot: run them later as a
separately authorised promotion exercise, announced to the on-call team in advance, and go back a stage after any significant change
to a rule.
