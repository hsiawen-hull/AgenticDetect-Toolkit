# Quickstart: SentinelOne Singularity

A plain, step-by-step start for defenders running SentinelOne Singularity (STAR rules, Deep Visibility / Event Search,
PowerQuery). It assumes no test environment: it is written to be safe in production because **nothing is allowed to
act** and every step only adds. For the full detail, see [README.md](README.md), [aia_star_rules.md](aia_star_rules.md),
[docs/DEPLOY.md](../docs/DEPLOY.md) and [docs/PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md). Rule IDs start with **AIA**, short for **AI-agent attack** (an intrusion run by an AI agent rather than a person).

> **The one rule: don't break anything.** You only **add** a few STAR rules that raise alerts. Never change an existing
> agent policy, group, tag, exclusion, notification setting, syslog integration or automation, never move an endpoint
> into another group, and never turn on an automated action while you're testing. If a step would change something
> that already exists, or you can't confirm it's safe, **stop** and ask whoever owns it.

**This pilot is endpoint-only.** SentinelOne has no web-request log. Probing of your server, web-shell commands and
code that ran **inside** the web server without starting a program only show up in IIS logs. Seeing the whole attack
on a server (the "host kill chain") needs a SIEM that holds the SentinelOne alerts and the IIS logs together, and
**this release does not yet ship that SIEM-side correlation for SentinelOne alerts: it is planned**
([README.md](README.md#the-effective-workflow)). Until then, the web rules run in your SIEM (for example the
[Sigma](../sigma/) rules, or the Microsoft, CrowdStrike or Fortinet quickstarts if you use one of those SIEMs), and an
analyst ties them to SentinelOne alerts per server by hand.

What this quickstart deliberately leaves out, because each one changes production protection or can act on its own:

- **Treat as Threat and Network Quarantine.** Both stay off on every rule. Treat as Threat hands the match to the
  endpoint's threat policy, which in Protect mode can kill, quarantine, remediate or roll back, with no undo for
  remediate or rollback. The pack never uses it, in any mode.
- **Tags and dynamic groups.** The pack's asset classes are endpoint tags `AIA-Class-A` … `AIA-Class-E` plus ranked
  dynamic groups. Creating a dynamic group moves agents into it, and group membership can change their policies and
  routing. In the pilot you create **no** tags or groups and move nothing; rules are limited to the pilot servers
  inside their query instead (step 5).
- **New notification or syslog settings.** Existing site and account notification settings carry your production
  alerts and are left exactly as they are (steps 1 and 5).
- **The attack-chain rules `AIA-SEQ`** (correlation and scheduled): see "Later" at the end of step 5.
- **Automated response** (Network Quarantine, process kill, file quarantine): see step 6.

## The order at a glance

1. Check what you have. **Capacity budget first. Stop here if existing automation or notifications could act on the
   new alerts.**
2. Confirm the endpoint data you already have on a few pilot servers.
3. Groups and lists: none for the pilot (write the classes down instead).
4. Run the rules as Event Searches first.
5. Turn on four STAR rules, watch-only, one at a time.
6. Tune for a few weeks, then decide about automated response.

## Step 1: Check what you have (no changes)

- **Agree a capacity budget first.** Before running **any** search (including the checks in this guide), agree with
  the console owner a budget that covers your Event Searches, the **Simulate** runs, and the rules you enable later
  ([PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md) step 2). Run one search at a time, at a quiet time, keep the time
  ranges this guide gives, and stop any search that runs slowly or costs more than agreed.
- **Licences and access:** **Singularity Complete** (STAR custom rules) on the pilot servers, Deep Visibility
  collecting process and file events (the agent policy default; retention is 14 days on Complete), and an account that
  can run Event Search and manage STAR custom rules (the repo marks the permission name `STAR Custom Rules: manage` as
  **[ASSUMPTION]**; ask the console owner, don't change roles yourself). **Data Lake access / Scheduled Detections**
  is only needed for the scheduled rules, which are outside this quickstart: if it is off, leave it off.
- **Pilot servers:** pick two or three internet-facing **Windows IIS** servers that already run the SentinelOne agent
  and are **not** critical: **class C** for internet-facing ones (redundant or low-impact), class D only for an
  internal non-critical IIS server. If a server has no agent, pick another: installing the agent is a separate change,
  because it brings a policy with it. **Not Exchange servers:** Exchange runs on IIS and normally starts many programs
  from the web server, so it is noisy for these rules.
- **No Linux web servers.** This release is built for Windows/IIS; on Linux some rules also fire on normal WordPress
  updates, template caches and CI tools. Keep Linux hosts out of the pilot, and out of any later AIA automated action
  until the Linux rules ship (see the Linux note in [README.md](README.md)).
- **Your scanners and management servers:** note your vulnerability scanners, any contracted scanning vendor, and your
  monitoring, backup and management servers. The starter rules don't need them, but the later rules and the SIEM side
  do.
- **Reverse proxy, load balancer or firewall VIP in front?** Ask the server and network owners whether anything in
  front of each pilot server (proxy, load balancer, firewall VIP, CDN or WAF) **replaces the client address**, and
  write down every address the owner confirms as rewriting it. The SentinelOne rules in this pilot don't read client
  addresses, so it doesn't change anything here, but the web rules in your SIEM and the planned SIEM correlation group
  by client address: behind such a device they see the device, not the attacker. The owner's answer decides.
- **What already acts on alerts or pages people.** Ask the owner of each to confirm, **in writing**, that it **cannot
  act on or page for** the new alerts this pilot adds. Two of the four pilot rules are **High**. Check broad
  conditions too: anything that triggers on every alert, on a severity, on any STAR / custom-rule alert, or on every
  event arriving over syslog, not only names starting with `AIA-`. Look at:
  - the **site and account notification settings** (Settings → Notifications; they are per site or account, with no
    group level), including any custom-rule alert notification already sent to email or syslog, and any
    email-to-pager bridge;
  - the existing **syslog integration** to your SIEM (Settings → Integrations): it carries every alert, so a SIEM rule,
    SOAR playbook or ticket rule there could act or page on a pilot alert;
  - any automation flow in the console (for example a Hyperautomation workflow; the pack ships none) and any
    integration that reads **Alerts** (STAR alerts without Treat as Threat are Alerts, not Threats);
  - any ticketing, paging or SOAR integration;
  - anyone outside your team who acts on alerts in this console, such as a managed detection service.

  **If that can't be confirmed with all existing configuration left exactly as it is, don't create rules (step 5).**
  Never change existing notifications, integrations or automation to make the pilot fit. You can still run the
  queries as Event Searches (step 4).
- **Alert grouping.** Ask the console and SIEM owners whether alerts are grouped into incidents, cases or tickets
  (for example per endpoint or per storyline) anywhere downstream, and whether a pilot alert could join or change a
  case that holds real detections, or change how that case is handled. If they can't confirm it can't, keep the rules
  as searches.
- **Is this pack already here?** If any STAR rule (single-event, correlation or scheduled) named `AIA-…`, any
  `AIA-Class-…` tag, or any group named `AIA-Class-…` or `AIA-Conflict` already exists, stop: don't start a second
  one, and don't change the existing one with this quickstart. Hand it to its owner; any change to it goes through
  [DEPLOY.md](../docs/DEPLOY.md)'s process.

## Step 2: Confirm the endpoint data you already have (no changes)

1. **Agent already on the pilot servers.** Check in the console that each pilot server shows its agent as connected.
   Don't upgrade it, move it, change its policy, or change its group for the pilot.
2. **Reuse existing settings unchanged.** The pilot needs no new data source: Deep Visibility already records the
   process and file events the rules read. Don't change the agent policy's Deep Visibility settings, exclusions,
   notification settings or syslog integration. If process or file events turn out to be missing (item 3), changing
   the policy is a separate change for its owner, not part of this quickstart.
3. **Check data is arriving and how the servers are named.** Within the budget, in **Event Search** (check in your
   console where it is, and where to set the query language: pick **S1QL 2.0** if it asks), time range **last 1 hour**
   (shorter if the owner asks), run these one at a time with your own server names:

   ```s1ql
   dataSource.name = 'SentinelOne' AND event.type = 'Process Creation' AND endpoint.name in:anycase ('web-pilot01', 'web-pilot02')
   ```

   ```s1ql
   dataSource.name = 'SentinelOne' AND event.type in ('File Creation', 'File Modification', 'File Rename') AND endpoint.name in:anycase ('web-pilot01', 'web-pilot02')
   ```

   Check in the results:
   - **`endpoint.name` must match each pilot server exactly.** `in:anycase` ignores upper and lower case but compares
     the **whole** name, so `web-pilot01` doesn't match `web-pilot01.corp.example`. If a pilot server is missing, try
     its full name (or short name) and **write down the exact form that returns rows**: step 5 needs it. If it never
     appears, keep the rules as searches for that server and ask the console owner.
   - **Each name must belong to one endpoint only.** Two agents can carry the same name (a rebuilt server, a stale
     agent, a server with the same name in another part of the site), and the pilot filter would then raise alerts for
     both. Look at `agent.uuid` in the results: every row for one pilot name must show the same value. Then have the
     console owner confirm in the endpoint list that no other endpoint in the site (or in whatever scope the rules will
     have, step 5) has that name in any upper or lower case. If a name isn't unique, keep the rules as searches for that
     server.
   - **The fields the rules read are filled in:** on process events `src.process.name`, `src.process.parent.name`,
     `tgt.process.name`, `tgt.process.cmdline`; on file events `tgt.file.path`, `src.process.name` (the program that
     wrote the file) and `src.process.parent.name` (its parent: `AIA-04a` uses it for pages written by a program the
     web server started). `src.process.cmdline` only matters for Java application servers, not IIS. A mistyped or
     missing field never errors in SentinelOne: it evaluates to nothing and the rule silently never fires. If a field
     is missing or always empty on a pilot server, keep the rules that read it as searches for that server and record
     the gap.
   - **How file paths are written** in `tgt.file.path` on your console (with a drive letter such as `D:\…`, or another
     form). Step 4 needs this for your own site folders.
   - No rows means the names didn't match or no events are arriving: the check is inconclusive, not clear. Ask the
     console owner.

## Step 3: Groups and lists: none for the pilot

The pack's full rollout puts asset classes on endpoints as tags and **ranked dynamic groups** (A > B > C > D > E;
[README.md](README.md) § 2). That is **not** part of the pilot: a new dynamic group moves every endpoint its filter
matches, and group membership can change policies and notification routing. So:

- **Create no tags and no groups, and move no endpoint.** Never pin an endpoint to a group.
- **Write the classes down instead,** in your pilot record: each pilot server and its class (C, or D for an internal
  server), plus your domain controllers (A), critical single-instance servers (B), scanners and management servers.
  Untagged servers count as class B (critical, a person decides). You'll need this list when you reach
  [DEPLOY.md](../docs/DEPLOY.md).
- **The only "lists" in the pilot are placeholders inside the rule text** (step 4), such as the host allowlist
  `__aia_allow_host_1__`. Leave them as they are unless step 4 says otherwise.
- **Later, before creating any `AIA-Class-…` tag or group** (DEPLOY, not this quickstart): have the console owner
  confirm that no existing dynamic group filter, exclusion, automation or notification already reads those names, and
  review the effect of the new groups on every endpoint's policy and routing first.
- **Shared or student web servers** (users upload and run their own code): write them down with the role `hosting`.
  In the later rollout they get a hosting tag and group, and **never any automated action** (alert only), whatever
  their class. In the pilot nothing acts on any server anyway.

## Step 4: Run the rules as Event Searches first

A search changes no configuration and can't act, but it uses console capacity. Stay within the budget from step 1:
one search at a time, at a quiet time, and stop any that runs slowly.

### Where each rule starts and ends

All rules are in [aia_star_rules.md](aia_star_rules.md). Open the **raw** file: each single-event rule's body is one
very long line, and a rendered page may wrap or cut it.

- Each rule has a heading (`### AIA-03 High: …`, or `#### … AIA-02k Medium …` for the step rules), then a **settings
  table** (`Setting | Value`), then the **body** in a fenced code block, then a **copies table** (`Copy | Scope …`).
- **The body is the single line between the ` ```s1ql ` line and the closing ` ``` ` line.** Copy that whole line,
  nothing else: the tables above and below are settings, not query text.
- Correlation rules have several ` ```s1ql ` blocks (`Sub-query 1`, `Sub-query 2` …), and scheduled rules a multi-line
  ` ```powerquery ` block. None of those are starter rules (see "Later" at the end of step 5).
- **Paste the body as it is.** The backslashes are already doubled for the console (`\\\\` in the file = one `\` in a
  path). Only the API's JSON form doubles them again; this quickstart doesn't use the API.

The starter rules:

| Rule (exact Name / alert title from its settings table) | Heading in aia_star_rules.md | What it catches |
|---|---|---|
| `AIA-03 High: aspnet_regiis decrypts config under a web worker (KEY PROVEN) [step=KEY]` | `### AIA-03 High` | **KEY PROVEN:** the `aspnet_regiis.exe` program itself, started under the web server with a decrypt or export switch |
| `AIA-03e High: machineKey / config-secret expression under a web worker (KEY EXPRESSION, page only) [step=KEY]` | `### AIA-03e High` | **KEY EXPRESSION:** a PowerShell key expression under the web server (page only, never acts) |
| `AIA-02k Medium: KEY search step under a web worker [step=KEY]` | `#### Step KEY (search): AIA-02k Medium` | **KEY SEARCH:** a targeted search of a `.config` for the key or connection strings |
| `AIA-04a Medium: page written into a web root [step=WRITE]` | `#### File event: AIA-04a Medium` | The web server writing a new script page into a site |

### Placeholders first

Fill them in with the values you'll use in the rule, so the search tests the same thing. A placeholder you leave as it
is matches nothing.

- **`__aia_allow_host_1__` / `_2__`** (every starter rule): endpoints to leave out. **Leave them as they are**: the
  pilot servers must not be left out.
- **`__AIA_EXCLUDE_CMS_FOLDER_1__` / `_2__`** (`AIA-04a`): folders a CMS legitimately writes pages into. **Leave them
  as they are for the whole pilot.** An exclusion hides page writes, malicious ones included; review CMS alerts instead
  (step 6).
- **`__AIA_WEBROOT_1__` / `_2__`** (`AIA-04a`): extra site roots. `AIA-04a` only counts pages written under
  `\inetpub\`, `\wwwroot\`, `\htdocs\`, `\webapps\` or `/var/www/`. If a pilot site lives elsewhere (`D:\Sites\Portal\`),
  put its folder here, or `AIA-04a` silently misses page writes there.

**Writing a folder in `__AIA_WEBROOT_n__`.** It sits inside a regular expression in a quoted string, so:
- write **every backslash as four** (`\\\\` = one `\`), as the shipped entries next to it do (`\\\\inetpub\\\\`);
- put **two** backslashes before every other character with a special meaning in a regular expression:
  `. + * ? ( ) [ ] { } | ^ $` (a `.` becomes `\\.`);
- **keep the drive**, so the same folder on another drive doesn't match, and **end the folder with `\\\\`**, so it
  doesn't also match a neighbouring folder (`Portal2`);
- the match is **unanchored** (it matches anywhere in the path) and case-insensitive;
- if the folder name contains a quote (`'`), don't use it: keep `AIA-04a` as a search for that site and note the gap;
- each regular expression must stay under **1,000 bytes** (the rules file's limit); one or two folders are far below
  it.

Worked example, site root `D:\Sites\Portal\`: replace `__AIA_WEBROOT_1__` with

```
D:\\\\Sites\\\\Portal\\\\
```

so the end of `AIA-04a`'s web-root test reads
`…|/var/www/|D:\\\\Sites\\\\Portal\\\\|__AIA_WEBROOT_2__)'`. A folder with special characters,
`D:\Sites\Portal (Old)\`, becomes `D:\\\\Sites\\\\Portal \\(Old\\)\\\\`.

**Check it with a search before enabling the rule** (time range last day, widened within the budget until it covers
your last deployment to that site, at most the 14 days Deep Visibility keeps):

```s1ql
dataSource.name = 'SentinelOne' AND event.type in ('File Creation', 'File Modification', 'File Rename') AND endpoint.name in:anycase ('web-pilot01', 'web-pilot02') AND tgt.file.path matches '(?i)D:\\\\Sites\\\\Portal\\\\'
```

1. It should return files you know were written in that site (any writer, for example your last deployment). That
   confirms only that the **path** pattern matches how SentinelOne records paths there; it doesn't show that the whole
   `AIA-04a` rule (which also needs the web server to be the writer) will fire.
2. Run it again **without the last `\\\\`** (`'(?i)D:\\\\Sites\\\\Portal'`): that also shows neighbouring folders such
   as `D:\Sites\Portal2\` or `D:\Sites\Portal-old\`. None of those may appear in the first result.

If the first search returns nothing (for example because paths aren't recorded with the drive letter), or you can't get
both results, you can't confirm the value: leave `__AIA_WEBROOT_1__` as it is, keep `AIA-04a` as a **search** for that
site, and record page writes there as a coverage gap. **Never cause a page write on a production server to test it.**

Even with the web root added, `AIA-04a` covers a custom site root only in part: its second branch (a download or
decode tool such as `certutil`, `bitsadmin` or `curl` started by the web server, writing the page) only checks the
built-in folders. Record that as a known gap for custom roots.

### Add the pilot filter, then run them

- **Add the same pilot filter you'll use in step 5**, so the results show the pilot rule's likely volume: put the whole
  body in brackets and add the pilot servers at the end, with the names **exactly as step 2 showed them**:

  ```
  ( <the rule's body> ) AND endpoint.name in:anycase ('web-pilot01', 'web-pilot02')
  ```

  The four starter rules are single-event rules: each event is judged on its own, so this filter only limits which
  servers' alerts are raised and hides no evidence a pilot server's own alert needs.
- **Don't narrow the inputs any other way.** Don't drop clauses or `!(...)` exclusions to make a body shorter or
  faster: a shortened body is a different rule (the `!(...)` clauses keep each event to one step).
- **Time range:** start with the last few hours, then widen step by step (a day, then up to the 14 days Deep
  Visibility keeps) only within the budget.
- A body that fails tells you about a field-name or syntax difference on your console (the repo marks unverified items
  **[ASSUMPTION]**). Report it (see the end of this guide) and **don't enable that rule** until it runs.
- **An empty result is not proof of safety.** Check that the events the rule needs are present (step 2).

## Step 5: Turn on four STAR rules, watch-only, one at a time

**Only if the step 1 checks passed.** Otherwise keep everything as Event Searches.

### Notifications: change nothing

**Never change existing site or account notification settings or recipients** (they carry your production alerts),
and never change the syslog integration. Before enabling each rule, the owners must have confirmed (step 1) that
**every existing notification route, the syslog feed and everything downstream of it excludes or ignores the AIA
alerts**, so nothing pages on-call or acts. If that can't be verified, keep the rules as searches.

Then **review pilot alerts in the console** (the Alerts list, filtered to STAR / custom-rule alerts or by names starting
`AIA-`; check in your console how). The pilot adds **no** notification route of its own: notifications are set per
site or account, so a new one is a change to production settings, and a separate pilot route belongs to the later
stages in [DEPLOY.md](../docs/DEPLOY.md). Tell the analysts who watch the console that `AIA-` alerts are a watch-only
pilot.

### Create each rule

Create each rule in the console's STAR custom-rule editor (check in your console where it is), or load them with the
loader (below, "Or: load the rules with the loader").

| Rule | Body (step 4) | Severity | Cool-off |
|---|---|---|---|
| `AIA-03 High: … (KEY PROVEN) [step=KEY]` | `AIA-03` + pilot filter | High | 0 (off) |
| `AIA-03e High: … (KEY EXPRESSION, page only) [step=KEY]` | `AIA-03e` + pilot filter | High | 0 (off) |
| `AIA-02k Medium: KEY search step … [step=KEY]` | `AIA-02k` + pilot filter | Medium | 60 |
| `AIA-04a Medium: page written into a web root [step=WRITE]` | `AIA-04a`, with your web root (step 4), + pilot filter | Medium | 60 |

For every rule:

- **Name:** the full, exact Name / alert title from the step 4 table. Keep it starting with the rule ID: alert filters,
  syslog routing and later rules match on these names, and renaming breaks them silently. Write "pilot" in the rule's
  description if your console has one, never in the name.
- **Type:** single event (`events`).
- **Query language: set it explicitly to S1QL 2.0.** The rules file notes that a rule saved without it can be stored as
  S1QL 1.0, and the 2.0 operators then **match nothing, silently** (the setting itself is marked **[ASSUMPTION]**:
  some consoles may not offer it; if yours doesn't, check that the saved rule shows S1QL 2.0). Check in your console
  where the language is chosen.
- **Treat as Threat: off** (`UNDEFINED`). **Network Quarantine: off.** No other response option ticked.
- **Scope:** the site that holds the pilot servers, or an existing group they're **already** in; the endpoint-name
  filter in the body is what limits the rule to them. Never create a group or move a server for the pilot. The pilot
  filter is the only thing that stops a site-scoped rule alerting on every web server in the site, including any
  Linux or Exchange servers: re-read it before saving.
- **Expiration:** permanent. **Status: Draft.**
- **Length:** your filled-in web root and the pilot filter count towards each regular expression's 1,000-byte limit
  and the body's length; if the editor refuses the body, don't shorten the shipped text: leave the rule as a search and
  report it.

### Or: load the rules with the loader (dry run first)

Instead of creating the four rules by hand, you can load them with the loader in [import/](import/). Read
[import/README.md](import/README.md) first: it is the full guide, and it lists the field shapes still to confirm on
your first run.

**The safety model in two lines:** nothing is sent until you add `--apply` (the default is a dry run that only prints
the plan). Every rule is created as **Draft**, alert only, with **Treat as Threat off and Network Quarantine off**, in a
site or an **existing** group you name, and the loader **never** enables a rule: you Simulate and activate each one by
hand, below.

1. **Fill your web root first, if you need one** (`AIA-04a`, step 4). The loader sends the rules exactly as generated,
   placeholders included (an unused one matches nothing). To fill one, put the value in your copy of
   [aia_star_rules.md](aia_star_rules.md) and run `python3 -I sentinelone/import/gen_s1_import.py` again.
2. **Dry run and review the plan.** The default selection is exactly this quickstart's four rules (`AIA-03`,
   `AIA-03e`, `AIA-02k`, `AIA-04a`); `--pilot-host` adds the pilot filter, with the names exactly as step 2 showed them:

   ```
   python3 -I sentinelone/import/s1_loader.py --site-id <site id> --pilot-host web-pilot01 --pilot-host web-pilot02 --write-payloads ./review
   ```

   Read what it prints, and the rule bodies it wrote to `./review`.
3. **First run: one rule.** Put an API token for a user who can manage STAR rules (the least role that allows it) in
   the environment variable `S1_API_TOKEN`, without it landing in your shell history. Then load only `AIA-03`: add
   `--console https://<your console> --rules AIA-03 --apply` to the line above. In the console, open the rule and check:
   Draft, S1QL 2.0, Treat as Threat off, Network Quarantine off, the right scope, the pilot filter at the end. Then load
   the other three the same way.
4. The loader keeps a **creation record** on your machine and will only list, disable or delete rules that record says
   it created: keep the record, and run the loader from one place at a time. `--list` shows what it created.

Then continue below exactly as for hand-made rules.

Then, one rule at a time:

1. **Simulate** it (a 7-day estimate for single-event rules; count it in the budget). Compare it with your step 4
   search.
2. **Check the names, not the detections.** Attacks may never have happened on your pilot servers, so confirm each
   pilot server appears under exactly the name in the filter: re-run the step 2 searches with the same
   `endpoint.name in:anycase (…)` list, and check again that each name shows one `agent.uuid` only (step 2). If one
   doesn't, fix the list or leave the rule as a search.
3. **Write down the off switch** before you activate it: how to disable the rule (keep it; deleting is permanent) and
   who can.
4. **Agree the combined load before activating.** The console owner approves the **combined** load of all enabled
   pilot rules plus this one and your searches, using the Simulate and search results. If the budget would be
   exceeded, leave the rule as a search.
5. **Activate** it. Activation can take about an hour, and events before it are never evaluated.
6. **Watch it for a few days** (alert count, and the console owner's view of the load) before adding the next rule.
   If the load goes over the budget, disable the rule at once.

**What an alert means** (rules file, `AIA-03` and `AIA-03e` response notes; [DEPLOY.md](../docs/DEPLOY.md) section 7):

- **`AIA-03` (KEY PROVEN)** is treated as a **key compromise**: the machineKey and the connection-string credentials,
  on this server and every server sharing them, need rotating.
- **`AIA-03e` (KEY EXPRESSION, High)** and **`AIA-02k` (KEY SEARCH, Medium)** are verified first: did the read really
  run and did key material leave the web server, or was it a printed, quoted or searched string? Treat it as a
  potential exposure, and rotate as for KEY PROVEN when it is confirmed or can't be ruled out.
- Rotating keys and credentials changes running applications, so do it as an urgent incident through your normal
  incident-response and change process, coordinated with the application owners, never as an unplanned change from the
  pilot. Isolating a confirmed host by hand is always allowed, through that same process.

**The remaining rules are outside this quickstart.** The other step signals (`AIA-01`, `02v/r/d/x/p/i`, `04b`, `14c`)
are single-event rules and could be added the same way later, each with its own pilot filter (checked as above), its
own check against existing automation (step 1) and its own place in the budget. The `AIA-06` correlation rules and the
scheduled `AIA-14i/p/l` burst rules need more work first (correlation entity settings, scheduled-rule limits, both
marked **[ASSUMPTION]**).

### Later, not in this quickstart: `AIA-SEQ`, the attack chain

`AIA-SEQ` raises a High when one server (or one web-server process tree, the "storyline") shows **three** different
risky steps within 60 minutes. On SentinelOne it comes in two forms, and neither is part of this pilot:

- **Correlation rules `AIA-SEQ-c1`, `c2`, `c3`** (fast; they are the only AIA-SEQ rules that can carry Network
  Quarantine, on the C/D/E copies in Full). A correlation rule is a fixed set of up to ten sub-queries, each in its own
  ` ```s1ql ` block, and each sub-query may be at most **8,192 characters**. Some shipped sub-queries are already
  close: `c2`'s first sub-query is about 8,170 characters, so adding a pilot filter (`AND endpoint.name in:anycase
  (…)`) pushes it over the limit. A correlation rule also has no exact search equivalent: you can only search its
  sub-queries one at a time. When you get to it, with [DEPLOY.md](../docs/DEPLOY.md): count each final sub-query's
  length before saving, keep any rule you can't scope to the pilot servers within the limit (such as `c2`) as searches
  of its sub-queries, set the query language to S1QL 2.0, keep Network Quarantine and Treat as Threat off, and treat it
  like a step 5 rule (one at a time, budget, notifications).
- **Scheduled PowerQuery rules `AIA-SEQ-ep` and `AIA-SEQ-sl`, with the health check `AIA-SEQ-cap`** (complete "any
  three of the steps", but **alert only**: scheduled rules can't carry a response). They are the heaviest part of the
  pack: each runs every 5 minutes over a 75-minute lookback with a join, and the query is about **30,500 characters**.
  The repo marks as **[ASSUMPTION]** that a scheduled rule accepts that length, the join and `now()` (no length limit
  is documented for scheduled PowerQuery). They need Scheduled Detections turned on for the account (an account
  setting), are created as **PowerQuery** with the language set explicitly, and are scoped to the whole site. **If
  your console rejects them, the repo's fallback is manual**: keep the two rules disabled (never replace them with a
  simpler span check) and have a person run the `steps` sub-query as a search instead. In the `AIA-SEQ-ep` block, that
  sub-query is the lines after `steps = (` up to and including `| columns agent.uuid, endpoint.name, step, timestamp`
  (not the closing `)`). Only run it within an agreed budget: it reads every web-server step event of the time range.

What you can prepare now, read-only: the class list from step 3, the server names from step 2, and a note of which
custom web roots you confirmed.

## Step 6: Tune, then decide

- **Review every pilot alert for a few weeks.** Expect deployments and content systems that write pages, and admin
  tools that touch `web.config`. **Investigate every pilot alert before closing it:** clear it with a reason only once
  it is confirmed benign, and hand anything suspicious or confirmed to your normal incident-response process (a
  watch-only pilot can still catch a real attack). Leave every other alert to its owner. Exclude benign activity narrowly, **in the new pilot rules only**, written and tested as in step 4, and only
  after reviewing results; the CMS-folder placeholders stay unchanged until the pilot ends. **Never** add SentinelOne
  exclusions, policy changes or Treat as Threat changes for this, and never edit other rules. The
  [agent tuning guide](../docs/TUNING-WITH-AN-AGENT.md) shows how to do this safely.
- **Keep the names unique.** Each week, and whenever endpoints are added, rebuilt or renamed, repeat the step 2
  uniqueness check for the pilot names; if a name stops being unique, disable that rule until the list is fixed.
- **Widen the scope** (more servers, then the remaining rules) one step at a time, repeating the step 1 checks and the
  capacity check each time. Before adding a server to a rule's filter, run steps 2 and 4 for it (exact name, one
  endpoint only, confirmed in the endpoint list, and the search with the new filter).
- **Automated response is outside this quickstart.** On SentinelOne it means Network Quarantine on the class C, D and E
  copies of `AIA-03` and `AIA-SEQ-c1/c2/c3`, scoped through the tags and ranked dynamic groups of step 3. Before
  considering any, read the [response matrix](../docs/RESPONSE-MATRIX.md) (it sets out exactly which actions each asset
  class can get) and pass the SentinelOne tests in [DEPLOY.md](../docs/DEPLOY.md) (including Network Quarantine and
  Connect to Network, and the C+D tag test) on test endpoints. Domain controllers and critical servers (classes A and B)
  are never isolated automatically; a person decides. `AIA-03e` never quarantines, Treat as Threat is never used, and
  Linux hosts stay out of every AIA automated action.

## What this pilot can't see

Be honest in your write-up about these limits (all from the repo):

- **The pilot itself prevents or stops nothing.** Your existing SentinelOne protection keeps working unchanged; the new
  rules only raise alerts.
- **No web steps.** SentinelOne has no web-request log, so probing of your servers, web-shell commands in requests, and
  code that runs **inside** the web server without starting a program are invisible here, and the targeted probing
  step (**FINGERPRINT**) can never count. Those need IIS logs in a SIEM.
- **No SIEM-side correlation yet.** Joining SentinelOne alerts with IIS evidence per server is **planned, not shipped**.
  Until then an analyst ties them together by hand.
- **No attack-chain High.** The pilot doesn't run `AIA-SEQ`, so each pilot rule judges its own evidence alone; two
  Medium step signals on one server stay two Medium alerts.
- **Custom site roots** are covered only in part by `AIA-04a` (step 4), and not at all where you couldn't confirm the
  path.
- **Query language and size.** A rule saved as S1QL 1.0 matches nothing; correlation sub-queries have an 8,192-character
  limit; the scheduled rules' ~30,500-character query is an unverified **[ASSUMPTION]**.
- **Unverified fields and settings.** Nothing in the SentinelOne folder has been run against a console yet. Items marked
  **[ASSUMPTION]** in [README.md](README.md) § 9 and in the rules file (for example the `queryLang` setting, permission
  names, notification options) must be checked on yours, and a mistyped field silently returns nothing.
- **No Linux web servers, no Exchange servers** in this pilot.
- **A watch-only pilot shows alert volume and false positives.** It doesn't prove detection coverage or that any
  response would work.

## If something goes wrong

As you go, **write down everything the pilot creates** (each STAR rule) and who can undo it. To roll back, **disable
only those rules** (keep them: deleting a rule is permanent). Alerts already raised stay in the console: investigate
them as in step 6 and clear only pilot alerts confirmed benign, with a reason; anything suspicious goes to your normal
incident-response process. Never delete or change a rule, policy, group, tag,
exclusion, notification setting or integration that existed before the pilot and was reused.

Questions, false positives or field-name problems on your version: see
[Testing feedback](../README.md#testing-feedback).
