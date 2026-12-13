# AIA pack: Sentinel automation rules

**Native only: tag, assign, set severity.** No playbook is needed to notify. Incidents surface in the unified Defender
portal, and its email notification rules (`README.md` §7) route them by severity. ARM template:
`automation_rules_AIA.json`.

## How the rules recognise an AIA incident

Every AIA analytics rule writes its alert title as:

```
AIA-07 [ClassB][Medium][Audit] exploit-shaped requests at agent tempo on <host>
```

- Class comes from the `AIA_AssetClass` watchlist; untagged = B. A host (or its IP) listed in **more than one class**
  gets class `X` (review 2): a class conflict fails closed, so it is paged but nothing acts on it.
- Confidence is fixed per rule. AIA-SCORE uses High at ≥ 60 and Medium at 30–59.
- Mode comes from the `AIA_Config` watchlist.

Automation rules can't read watchlists or (reliably) custom details. They *can* match the incident **title**, so the
tokens carry the routing. A single-alert incident takes the alert's title.

## Rules in the template

| # | Name | Condition (title) | Action |
|---|---|---|---|
| 1–15 | `AIA tag+severity: Class X × Conf` | starts with `AIA-` and contains `[ClassX][Conf]` | Severity from the matrix; labels `AIA`, `AIA-<Conf>`, `AIA-Class<X>`, and one of `AIA-Page` / `AIA-Notify` / `AIA-Digest` |
| 23–25 | `AIA tag+severity: Class X (class conflict) × Conf` | starts with `AIA-` and contains `[ClassX][Conf]` | Severity High / High / Medium (High, Medium, Low confidence); labels `AIA`, `AIA-<Conf>`, `AIA-ClassConflict`, `AIA-Page`, `AIA-NoAutoAction` |
| 16–18 | `AIA tag: rollout mode <Mode>` | contains `[Audit]` / `[ContainLight]` / `[Full]` | label `AIA-Mode-<Mode>` |
| 19 | `AIA tag: agent score incident` | starts with `AIA-SCORE` | label `AIA-Score` |
| 20 | `AIA assign: class A or class-conflict High/Medium` | contains `[ClassA][High]`, `[ClassA][Medium]`, `[ClassX][High]` or `[ClassX][Medium]` | owner = `pageOwnerObjectId`. Deployed only if that parameter is set |
| 21 | `AIA assign: everything else` | starts with `AIA-`, not class A / X High/Medium | owner = `socOwnerObjectId`. Deployed only if set |
| 22 | **OPTIONAL** `run firewall-block playbook` | starts with `AIA-0`/`AIA-1`, does not start with `AIA-11 ` (inbound AIA-11 is never blocked; `AIA-11o` qualifies) or `AIA-SCORE`, not `[ClassE]`, not `[ClassX]`, not `[Low]`, not `[Audit]` | Run playbook. Deployed only with `playbookResourceId`, **disabled** unless `enablePlaybookRule=true` |

**2026-12-13 (High = sequence, `README.md` §0):** the sequence rule's titles start with `AIA-SEQ [ClassX][High]`. Rules
1–15 / 23–25 tag and route it like any High (class A / X page). Rule 22 never runs the playbook on it: the title does not
start with `AIA-0` / `AIA-1`, and AIA-SEQ carries no `AttackerIP` (`BlockOK` false) anyway. The step signals AIA-01 / 02 / 04 /
06 now arrive as `[Medium]`; rule 22 may hand them to the playbook, which blocks nothing because they name no `AttackerIP`
(unchanged since review 1). The host decision on an AIA-SEQ or AIA-03 (KEY) incident - isolation per the matrix - is
the analyst's, in the unified portal; no Sentinel automation isolates.

Severity mapping (rules 1–15):

| | High | Medium | Low |
|---|---|---|---|
| A | High, AIA-Page | High, AIA-Page | Medium, AIA-Notify |
| B | High, AIA-Notify | Medium, AIA-Notify | Low, AIA-Digest |
| C | High, AIA-Notify | Medium, AIA-Notify | Low, AIA-Digest |
| D | High, AIA-Notify | Medium, AIA-Notify | Low, AIA-Digest |
| E | High, AIA-Notify | Medium, AIA-Notify | Low, AIA-Digest |
| X (conflict) | High, AIA-Page | High, AIA-Page | Medium, AIA-Page |

**Routing is severity AND class** (review 2): the analytics rule already sets class A and class X Medium to severity
High, so a class-A (or conflict) Medium reaches the page rule even if these automation rules are not deployed. Before
promotion, send a test class-A Medium (e.g. an `AIA_AssetClass` row marking a lab host A and a single AIA-05 request to
it) and confirm the on-call page arrives.

`AIA-Page` vs `AIA-Notify` is a label for queue filters and reports. The email routing itself uses severity, because the
portal's notification rules don't filter on labels.

## Deploy

```
az deployment group create -g <workspace-rg> --template-file automation_rules_AIA.json \
  -p workspaceName=<workspace> pageOwnerObjectId=<group-object-id> socOwnerObjectId=<group-object-id>
```

- Rule ids are fixed GUIDs, so redeploying updates the rules instead of duplicating them.
- To build them by hand instead: **Microsoft Sentinel > Configuration > Automation > Create > Automation rule**.
  - Trigger: "When incident is created".
  - Conditions: "Incident title" contains the tokens above.
  - Actions: "Change severity", "Add tags", "Assign owner".
- The template escapes the literal title tokens as `[[ClassA]…`, because ARM would otherwise evaluate `[ … ]` strings.
  In the portal, type them with a single `[`.

## Notes and assumptions

- **Incidents created by Defender XDR** (from the Defender custom detections) reach Sentinel through the XDR connector.
  Their incident title is Defender's. It equals the alert title for single-alert incidents, but multi-alert incidents get
  names like "Multi-stage incident…". Those won't match the title tokens. For them, the severity the Defender rule
  instance set already drives notification. **Unverified:** whether automation rules on XDR-synced incidents can match
  alert titles. Check in your tenant.
- Severity set by automation equals what the analytics rule already set. It's repeated so incidents merged by Defender
  correlation keep the matrix severity.
- The automation rules don't change with the mode. Only rule 22 (the optional playbook) acts differently, and the playbook
  re-reads `AIA_Config` itself, so changing the watchlist is enough.
- **No automation rule isolates or contains a host** (review 1 check): the actions are tag, severity, owner and the
  optional IP-block playbook. Isolation exists only as a Defender custom-detection action on the C/D/E instances
  (`../defender/README.md` §3), so web-only Sentinel detections and class A/B hosts can never reach isolation from here.
- The optional playbook (rule 22) blocks only the single `AttackerIP` the triggering web/edge rule named, and fails closed
  otherwise (`README.md` §6): never for a class conflict (`[ClassX]`, also re-checked inside the playbook), never for a
  load balancer / reverse proxy / NAT / own-server address (`AIA_Allowlist` types `Proxy` and `OwnNet`, `AIA_AssetClass` IPs).
- Review 3: the playbook (rule 22) never sends class A to the FortiGate quarantine / banned-user API. Class A gets a
  human-release hold (an `AIA-HOLD-<ip>` address object in the `ClassAHoldGroup` address group that a deny policy already
  references) or, with `ClassAHoldGroup` empty (the default), no automated block at all. Classes B-D get the quarantine for the
  **remaining** part of BlockDays counted from the newest supporting event (`SupportTime` custom detail); expired or missing
  evidence blocks nothing. The hosts' classes are re-read from `AIA_AssetClass` when the playbook runs (conflict = no action).
- API version `2023-02-01` for `Microsoft.SecurityInsights/automationRules`, and the extension-resource `scope` form:
  written from the published ARM reference, not deployed here.
