# Quickstart: FortiSIEM, FortiEDR and FortiGate

A plain, step-by-step start for defenders running FortiSIEM, with FortiEDR and FortiGate where you have them. It
assumes no test environment: it is written to be safe in production because **nothing is allowed to act** and every
step only adds. For the full detail, see [README.md](README.md), [fortisiem/README.md](fortisiem/README.md),
[fortiedr/README.md](fortiedr/README.md), [docs/DEPLOY.md](../docs/DEPLOY.md) and
[docs/PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md). Rule IDs start with **AIA**, short for **AI-agent attack** (an intrusion run by an AI agent rather than a person).

> **The one rule: don't break anything.** You only **add** log collection, CMDB and Resources groups, FortiSIEM
> rules and **one new** Notification Policy that sends email. Never change an existing Notification Policy, rule,
> CMDB group, agent collection setting, FortiEDR Collector Group, policy or playbook, or any FortiGate setting, and
> never turn on an automated action while you're testing. If a step would change something that already exists, or
> you can't confirm it's safe, **stop** and ask whoever owns it.

What this quickstart deliberately leaves out, because each one changes production protection or can act on its own:

- **FortiGate configuration.** No IPS signatures, sensors, SSL inspection, quarantine or log-setting changes: applying a
  sensor to a policy replaces the one already there ([PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md) step 3). The
  pilot only reads FortiGate logs that already reach FortiSIEM.
- **FortiSIEM remediation.** No **Run Remediation/Script** action, no FortiGate block, no `… [block]` rule copies.
- **FortiEDR changes.** Production collectors are never moved, and Collector Groups, policies, playbooks and
  collection profiles are left exactly as they are. Nothing goes into Simulation.
- **The attack-chain rule `AIA-SEQ`** (see the end of step 5).
- **Automated response** (blocks, quarantine, isolation, process kill): see step 7.

## The order at a glance

1. Check what you have. **Stop here if existing automation could act on the new data or incidents.**
2. Get IIS logs and Sysmon / Windows events from a few pilot servers into FortiSIEM.
3. Add the groups.
4. Run the rules as FortiSIEM Analytics searches first.
5. Turn on five FortiSIEM rules, watch-only, one at a time, with one new email-only Notification Policy.
6. Optional: FortiEDR queries, as manual Threat Hunting searches (scheduled only with the same confirmations as step 5).
7. Tune for a few weeks, then decide about automated response.

## Step 1: Check what you have (no changes)

- **Licences and data:** FortiSIEM with the FortiSIEM Windows agent (or syslog) able to collect from the pilot
  servers. FortiEDR is optional (step 6); it needs the **Threat Hunting add-on** for its queries.
- **Pilot servers:** pick two or three internet-facing **Windows IIS** servers that are **not** critical: **class C**
  for internet-facing ones (redundant or low-impact), class D only for an internal non-critical IIS server. **Not Exchange servers:** Exchange runs on IIS
  and normally starts many programs from the web server, so it is noisy for these rules.
- **No Linux web servers.** This release is built for Windows/IIS. Keep Linux hosts out of the pilot, and out of any
  later AIA automated action until the Linux rules ship (see the Linux note in [README.md](README.md)).
- **Your scanners:** note the addresses of your vulnerability scanners and any contracted scanning vendor.
- **Reverse proxy, load balancer or FortiGate VIP in front?** Ask the server and firewall owners whether anything in
  front of each pilot server (a FortiGate virtual IP or the policy that publishes it, a load balancer, a reverse proxy,
  a CDN or WAF) **replaces the client address** (for example source NAT on the publishing policy), and list every such
  address. If it does, the IIS log shows that device's address instead of the attacker's, and the rules that work per
  source can't tell clients apart. Logging `X-Forwarded-For` doesn't fix this by itself: the rules read `srcIpAddr`
  (the IIS `c-ip`), so the limit stays until the real client address reaches that field from a verified, trusted proxy
  only, tested end to end ([DEPLOY.md](../docs/DEPLOY.md) section 2). Step 3 records these addresses; a read-only
  check in step 2 can corroborate the owner's answer, but the owner's answer decides.
- **Agree a capacity budget first.** Searches are read-only but not free, and every enabled FortiSIEM rule evaluates
  incoming events continuously. **Before running any search** (including the checks in this guide), agree with the
  FortiSIEM owner a budget that covers your searches **and** the rules you enable later
  ([PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md) step 2). Run one search at a time, at a quiet time, keep the
  time ranges this guide gives, and stop any search that runs slowly. If FortiEDR is in scope, agree the same with
  its owner: Threat Hunting wildcard queries are slow, and Fortinet warns against running them concurrently.
- **What already acts on incidents or new data, or pages people.** Ask the owner of each to confirm, **in writing**,
  that it **cannot act on or page for** anything this pilot adds: the new `AIA-` incidents (two of the five pilot
  rules are severity 9, HIGH), **and the new IIS and Sysmon data** you send in step 2, which existing FortiSIEM rules
  (including the built-in rules your FortiSIEM already runs) may start firing on. Check broad conditions, not only
  names starting with `AIA-`: anything that matches on a severity, on any incident, on all rules or on a device group
  the pilot servers belong to. Look at:
  - every existing FortiSIEM **Notification Policy** (email, SMS, SNMP trap, syslog, remediation script);
  - FortiSIEM **remediation** already attached to any policy;
  - any ticketing, case-management, SOAR or paging integration that receives FortiSIEM incidents, and any
    email-to-pager bridge;
  - whether your FortiSIEM, or a system it feeds, **groups incidents into cases or tickets**: a pilot incident must not
    join or change an existing case or ticket with real detections (check in your console);
  - if FortiEDR is in scope (step 6): every playbook (including the default Collector Group's), the playbook
    notification lists, and the FortiEDR syslog export (Administration → Export Settings → Syslog), which may already
    send every security event to a SIEM or SOAR;
  - anyone outside your team who acts on incidents in this FortiSIEM.

  **If that can't be confirmed with all existing configuration left exactly as it is, don't send new data (step 2) and
  don't enable rules (step 5).** Never change existing policies, integrations or playbooks to make the pilot fit. You
  can still run the rules as Analytics searches (step 4) on data you already have.
- **Is this pack already here?** If any FortiSIEM rule, Notification Policy or report named `AIA-…`, any CMDB or
  Resources group named `AIA-…`, or any FortiEDR saved query or Collector Group named `AIA-…` already exists, stop:
  don't start a second one, and don't change the existing one with this quickstart. Hand it to its owner; any change
  to it goes through [DEPLOY.md](../docs/DEPLOY.md)'s process.

## Step 2: Get the IIS logs and Windows events into FortiSIEM

IIS logs are the only place the attacker's web requests show up: probing, web-shell commands, and code that ran
**inside** the web server without starting a program. Sysmon (or Security 4688) shows the programs the web server
starts and the pages it writes.

1. **Check what's already collected.** If the pilot servers' IIS W3C logs and Windows events already reach FortiSIEM
   (through the FortiSIEM Windows agent or syslog), **reuse that collection unchanged** and skip to item 4.
2. **Never edit an existing agent collection setting** for the pilot: other servers may use it, and a change would
   alter what they already send. New collection must apply **only to the pilot servers** (check in your console how
   the Windows agent's collection is defined and assigned to hosts), and must be **additive**: have the owner confirm,
   for each pilot server, that assigning it keeps every source the server already sends. If the console can't confirm
   that a new assignment adds rather than replaces, stop and reuse existing collection only. If the only way to collect the pilot servers'
   logs would be to edit a setting other servers use, stop: that's a separate change for the FortiSIEM owner.
3. **Agree the budget and the load.** Estimate the extra event volume (and any licence or storage effect) with the
   FortiSIEM owner, and have the **server owners** confirm the new collection won't add unacceptable server or network
   load. If the new data can feed existing rules or policies (step 1), their owners must confirm nothing downstream
   can act or page on it. If any of this can't be confirmed, stop here. Then add, for the pilot servers only:
   - **IIS W3C logs** (needed by `AIA-05e1` / `AIA-05f1`);
   - **Sysmon** events 1 and 11 (needed by `AIA-03a`, `AIA-03e` and `AIA-04a`), or **Security 4688 with command-line
     auditing** as a fallback that covers process events only (no page writes, so no `AIA-04a`).

   **Installing Sysmon, or turning on command-line auditing, is a change to the server**, not part of this quickstart:
   if neither is there already, that is a separate change for the server owner, and until then only the IIS rules
   apply. Adding more servers later is a new change of its own: repeat these checks for it (step 7).
4. **Logged IIS fields.** The web rules read `c-ip` (`srcIpAddr`), `cs-uri-stem`, `cs-uri-query`, `sc-status` and
   `cs(User-Agent)`, and the **name of the server that logged the request** ([DEPLOY.md](../docs/DEPLOY.md) section 2
   has the full field set). If IIS on the pilot servers already logs them, nothing to change. If not, **don't change it
   as part of this quickstart**: that's a separate change for the server owner (it adds disk and ingestion use).
   Without `cs-uri-query`, both web rules lose the query string: `AIA-05f1` can't see command parameters at all, and
   `AIA-05e1` can't see inline code or execution signs sent in it. Keep both as searches until the field is logged. Commands hidden in
   request headers need IIS custom-field logging plus a custom FortiSIEM parser attribute (`httpCmdHeader`); this
   quickstart doesn't add either, so header commands are a known gap.
5. **FortiGate logs** aren't needed by the pilot rules. Use what already reaches FortiSIEM; don't add or change a
   FortiGate log setting for the pilot.
6. **Check data is arriving and how the servers are named.** Within the budget, in **Analytics → Search**, time range
   **last 1 hour** (shorter if the owner asks), run each filter below on its own, with your own names, and show the
   columns named after it (check in your console how to pick columns or group by an attribute):

   ```
   eventType IN ("Win-Sysmon-1-Create-Process", "Win-Security-4688") AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)"
   ```
   Show `hostName`, `procName`, `parentProcName`, `command`.

   ```
   eventType = "Win-Sysmon-11-FileCreate" AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)"
   ```
   Show `hostName`, `procName`, `fileName`, `user`.

   ```
   eventType REGEXP "^IIS-Web-" AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)"
   ```
   Show `hostName`, `reptDevName`, `srcIpAddr`, `uriStem`, `uriQuery`, `httpStatusCode`, `httpUserAgent`.

   Check in the results:
   - **Write down each pilot server's `hostName` exactly as it appears** for each event type (step 5 needs it). On the
     IIS events it must be the **server that wrote the log line** (compare it with `reptDevName`), never a site name,
     the request's `Host` header or a load balancer. If a pilot server is missing, or shows under a name that isn't its
     own, keep the rules for that event type as searches for that server.
   - **Every field the rules read is there and filled in** on that server's lines (`command` and `parentProcName` on
     process events; `fileName` on file events; `srcIpAddr`, `uriStem`, `uriQuery` on requests that had a query
     string, `httpStatusCode` on IIS events). If one is missing or always empty, keep the rules that read it as
     searches and note the gap.
   - No rows means the names didn't match or no data is arriving: the check is inconclusive, not clear. Ask the
     collection owner.
7. **Proxy check (read-only, optional).** For each pilot server, search its IIS events over the **last 1 day**
   (within the budget) and group them by `srcIpAddr`, counting events. One address making up most of a server's
   requests is a strong hint of a proxy, load balancer or source-NAT; a low share doesn't clear one (there may be
   several such addresses, or a public one). Ignore loopback addresses (`127.x`, `::1`): that is the server calling
   itself, for example a local health check, not a proxy. The owner's answer from step 1 decides.

## Step 3: Add the groups

**First, have the FortiSIEM owner confirm** that no group with any of the names below exists yet, and that no
existing rule, report, Notification Policy, dashboard or integration reads a group by these names. Creating a group
under a name something already reads would change what that something does. Also create the CMDB groups in their **own
new folder** (the repo uses `AIA Asset Classes`), never inside a folder or group an existing policy, rule or report
already targets, and have the owner confirm that no existing policy or rule selects devices by a parent folder the new
groups sit under. If any of this can't be confirmed, stop.

| Group | Where | What to put in it | Used by |
|---|---|---|---|
| `AIA-Allowlist` | Resources → Networks (or an IP watch list; check which your version offers) | Your vulnerability scanners and contracted scanning vendor. **Not** your proxies or load balancers (below) | Every IIS and firewall rule excludes these sources (`<NOT_ALLOW>`). `AIA-05e1` and `AIA-05f1` read it |
| `AIA-Class-C`, `AIA-Class-D` | CMDB → Devices → (group tree) → New group, in the `AIA Asset Classes` folder | **Only your pilot servers**, each in exactly one of the two | The pilot Notification Policy's Affected Items (step 5) |
| `AIA-Proxies` | Resources → Networks | Every address the owners confirmed in step 1 as rewriting the client address (proxies, load balancers, CDN / WAF egress, NAT / VIP source addresses), internal or public | Only the blocking copies, which the pilot doesn't build. Fill it now so it is ready, and so nobody later "fixes" a proxy by allowlisting it |
| `AIA-Proxied-Sites` | CMDB group, same folder | Pilot servers whose logged `c-ip` is such an address | Same |

Why not put the proxies in `AIA-Allowlist`? Every web rule ignores allowlisted sources, so allowlisting a proxy would
hide **every** request to the sites behind it. On a proxied server, treat the per-source results (which address
attacked) as limited: `srcIpAddr` will often be the proxy, not the attacker.

Leave the other groups the response files describe (`AIA-Class-A`, `-B`, `-E`, `AIA-Class-Conflict`, `AIA-Class-All`,
`AIA-Class-Not-*`, `AIA-Internal-Nets`, `AIA-Non-Public`, `AIA-Released`, `AIA-Block-Hold`, `AIA-QZ-Dest` …) for later:
they serve the response stages, which come after DEPLOY's tests.

**Shared or student web servers** (users upload and run their own code) get the role `hosting`: in the later rollout
they go into the CMDB group `AIA-Hosting` (and, with FortiEDR, the Collector Group `AIA-Hosting`), which means
**alert only, never any automated action**, whatever their class. For the pilot, just write them down; nothing acts on
any server in the pilot anyway.

**Check each group** after creating it: open it and confirm every member, with no example or test entries left. Later,
to change members, edit them one by one and check again. If you ever fill a group by importing a file (check in your
console whether your version can), treat the file as the **complete** list: keep it as your master copy, because an
import may replace the group's contents, and a file with only the new rows could drop the others.

## Step 4: Run the rules as Analytics searches first

A search changes no configuration and can't act, but it uses FortiSIEM capacity. Stay within the budget from step 1:
run one search at a time, at a quiet time, and stop any that runs slowly.

### Where each rule starts and ends

All FortiSIEM rules are in [fortisiem/aia_rules_fortisiem.md](fortisiem/aia_rules_fortisiem.md). Open the **raw** file
(not the rendered page: a rendered table can split or drop text that contains `|`). There is no import file: each rule
is written in the fields of the rule editor.

- **The rule's row.** Each pilot rule is one row of a table under its heading. The first cell is the exact rule name,
  the second cell (**SubPattern filter**) holds the filter, and the next cells give the aggregate / group-by, the time
  window and (for some tables) the incident attributes.
- **The filter is the code text in backticks at the start of the SubPattern filter cell**: start after the opening
  backtick and stop at the closing one. The plain-language notes that follow it in brackets, such as `(review 11, …)`,
  are not part of the filter.
- **Words in angle brackets are building blocks** that you replace with their text:
  - `<WEBWORKER_PAGE>`, `<SCRIPTPAGE>`, `<WEBROOT>`, `<CODE>`, `<EXECW>`, `<CMDPARAM>`, `<STP_REGIIS>`,
    `<STP_KEYSW>`, `<STP_KEYEXPR>`, `<STP_KEYLIT>`, `<PROC>` and `<LINEAGE>` are lines in the fenced **Paste-in
    regexes** block: the name is the first word of the line, and its text runs from the first non-space character
    after the name to the **end of that line**. Paste it in place of `<NAME>`, keeping the quotes around it where the
    filter has them (`procName REGEXP "<STP_REGIIS>"` becomes `procName REGEXP "(?i)\\aspnet_regiis\.exe$"`). A `"`
    inside these regexes is written `\x22` so it can sit inside the quotes: leave it that way.
  - `<STEP:KEYPROVEN>` and `<STEP:KEYEXPR>` are defined in the **Steps** list just below that block (each is
    `` `<STEP:…>` = `…` ``: take the text in the second pair of backticks); expand the building blocks inside them the
    same way.
  - `<NOT_ALLOW>` is ` AND NOT srcIpAddr IN Group:AIA-Allowlist` (the **Conventions** section). In the rule editor,
    pick the group rather than typing its name.
  - `<JAVAAPP>`, `<APPWRITE>` and `<DEPLOYID>` are **your** values (below). Until you have them, they are `^$`.
- **Regex style.** The regexes are Java-style; `(?i)` makes them case-insensitive. If your version rejects `(?i)`,
  the rules file says to delete it, but the pattern then becomes case-sensitive and can miss differently capitalised
  paths and commands while looking active: in that case keep the rule as a search and report it. If your filter box
  wants escaped backslashes, double every `\` (the rules file says the same): the checks below show you which form your
  version needs.

The pilot rules:

| Rule (exact name) | Heading in aia_rules_fortisiem.md | Needs |
|---|---|---|
| `AIA-03a High: aspnet_regiis decrypts config under the web worker (KEY PROVEN) [step=KEY]` | `### AIA-03 High`, first row | Sysmon 1 or 4688 |
| `AIA-03e High: web worker child runs a machine key expression (KEY EXPRESSION, page only) [step=KEY]` | `### AIA-03 High`, second row | Sysmon 1 or 4688 |
| `AIA-04a Medium: web worker writes script page into a web root [step=WRITE]` | `### AIA-04 Medium`, first row | Sysmon 11 |
| `AIA-05e1 Medium: command-running page code answered 200/500 (IIS, NemesIIS-style)` | `### AIA-05 High`, the rules table | IIS logs, `AIA-Allowlist` |
| `AIA-05f1 Medium: command parameter to a script page (IIS, ARTEX upload shell)` | `### AIA-05 High`, the rules table | IIS logs with `cs-uri-query`, `AIA-Allowlist` |

**`AIA-03a`: build only the `<LINEAGE>` form for the pilot.** Its filter reads `( <LINEAGE> OR <LINEAGE-JOIN> )`.
`<LINEAGE>` is a plain filter: the web worker is the parent, or the grandparent where your parser supplies
`grandparentProcName` (the rules file says only FortiEDR parsers do; Sysmon and 4688 give the parent only).
`<LINEAGE-JOIN>` (worker → shell → `aspnet_regiis` on Sysmon) is a second sub-pattern joined on the Sysmon
ProcessGuid, which needs `procGuid` / `parentProcGuid` parsed on your version (marked **[ASSUMPTION]** in the rules
file). For the pilot use `<PROC> AND <STEP:KEYPROVEN> AND <LINEAGE>`, the same lineage form `AIA-03e` uses, and on
Sysmon / 4688 events treat a key read started through a shell as a **known gap** until the join form is built and
tested (step 7).

### Placeholders first

Fill them in with the values you'll use in the rule, so the search tests the same thing.

- **`<JAVAAPP>`** (inside `<LINEAGE>`): the exact image paths of verified Java application-server JVMs. Pilot servers
  are IIS servers, so leave it `^$`. **Check that `^$` really matches nothing on your version** (it is meant to): run
  each of these over the last hour, within the budget. Each must return **no** events:

  ```
  eventType IN ("Win-Sysmon-1-Create-Process", "Win-Security-4688") AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)" AND parentProcName REGEXP "^$"
  ```

  ```
  eventType IN ("Win-Sysmon-1-Create-Process", "Win-Security-4688") AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)" AND grandparentProcName REGEXP "^$"
  ```

  If either returns events, an empty or missing attribute counts as matching `^$` on your version, and `<LINEAGE>`
  would treat those processes as started by the web server: keep `AIA-03a` and `AIA-03e` as searches and report it.
  If the second search is refused because your version has no `grandparentProcName` attribute (the rules file says
  only FortiEDR parsers supply it), `<LINEAGE>`, which names it, will be refused too: keep both rules as searches and
  report it.
- **`<DEPLOYID>`** (in `AIA-04a`): deployment identities that write pages through the web server, if any; otherwise
  `^$`. Check `^$` the same way. This must return **no** events, or `AIA-04a` would silently skip those writes:

  ```
  eventType = "Win-Sysmon-11-FileCreate" AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)" AND user REGEXP "^$"
  ```

  If it returns events, keep `AIA-04a` as a search and report it.
- **Your own site folders (`<WEBROOT>`, in `AIA-04a`).** `AIA-04a` only counts pages written under a web content
  folder: `inetpub\<site>`, `wwwroot`, `htdocs`, `webapps`, `www` or `public_html`. If a pilot site lives elsewhere
  (`D:\Sites\Portal\`), add it to the list, or `AIA-04a` silently misses page writes there.
- **`<APPWRITE>`** (in `AIA-04a`): folders where an application legitimately writes pages itself (a CMS page cache, a
  report generator's output). Leave it `^$` until tuning shows you need one (step 7). It needs no `^$` check: it is
  compared with `fileName`, which must already end in a page extension (`<SCRIPTPAGE>`) for the rule to match, so an
  empty file name can't be what it excludes.

**Writing paths in these regexes.** Write **every backslash twice** (`\\` matches one `\`), and put a backslash before
every other character with a special meaning in a regular expression: `. + * ? ( ) [ ] { } | ^ $`. A filter matches
**anywhere** in the value (the shipped patterns are unanchored), so include enough of the path to be specific, and end
a folder with `\\` so it doesn't also match a neighbouring folder.

Worked example, site root `D:\Sites\Portal\`. Change `<WEBROOT>` from

```
(?i)\\(inetpub\\[^\\]+|wwwroot|htdocs|webapps|www|public_html)\\
```

to

```
(?i)(\\(inetpub\\[^\\]+|wwwroot|htdocs|webapps|www|public_html)\\|D:\\Sites\\Portal\\)
```

(the default alternatives stay as they are; your site root is added as its own alternative **with its drive**, so the
same folder on another drive doesn't match).

A folder with special characters, `D:\Sites\Portal (Old)\`, would be added as `D:\\Sites\\Portal \(Old\)\\`.

Check it with a search before enabling the rule (widen the time range within your budget until it covers your last
deployment to that site):

```
eventType = "Win-Sysmon-11-FileCreate" AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)" AND fileName REGEXP "(?i)D:\\Sites\\Portal\\"
```

It should return files you know were written in that site (any writer, for example your last deployment). That
confirms only that the **path** pattern, and your version's backslash form, match how paths are recorded there; it
doesn't show that the whole `AIA-04a` filter (which also needs the web worker to be the writer) will fire. If it returns
nothing, try the doubled-backslash form; if neither works, you can't confirm the value: leave the rule as a search.
**Never cause a page write on a production server to test it.**

**Excluding a folder a CMS legitimately writes pages into** (`D:\Sites\Portal\uploads\`): set `<APPWRITE>` to
`(?i)D:\\Sites\\Portal\\uploads\\` (drive included). Test it both ways with the search above:
1. with `fileName REGEXP "(?i)D:\\Sites\\Portal\\uploads\\"`: it must show **only** files in the intended folder;
2. again **without the last `\\`** (`(?i)D:\\Sites\\Portal\\uploads`): that also shows neighbouring folders such as
   `uploads2` or `uploads-old`, and none of those may appear in the first result.

If you can't get both results, leave the exclusion out (`^$`) and accept the alerts.

**Check each building block on its own**, against events you know exist, before trusting a whole filter. For example
`<PROC> AND hostName REGEXP "(?i)^(web-pilot01|web-pilot02)(\.|$)" AND parentProcName REGEXP "<WEBWORKER_PAGE>"` (with
the regex pasted in) should return programs the web server started, if it started any in the time range (compilers
such as `csc.exe` are common). If a block you know should match returns nothing, fix the backslash form first.

### Run them

- **Add the same pilot filter you'll use in step 5** (`( <filter> ) AND hostName IN (…)`, below), so the results
  show the pilot rule's likely volume.
- **The five pilot rules are single-event rules** (`COUNT(*) >= 1`), so the filter run as a search shows every
  event that would match. Several matching events with the same group-by values inside the rule's window make one
  incident, so the search shows candidate events, not the incident count: the real incident volume shows in the pilot
  itself. Start with the last few hours
  and widen step by step (a day, then up to the 7 days the FortiSIEM README suggests) only within the budget.
- **Don't narrow the inputs any other way.** Don't drop clauses, `NOT` exclusions or building blocks to make a filter
  shorter or faster: a shortened filter is a different rule.
- A filter that fails or won't parse tells you about a field-name or syntax difference on your version (the repo
  marks unverified items **[ASSUMPTION]**). Report it (see the end of this guide) and **don't enable that rule** until
  it runs.
- **An empty result is not proof of safety.** Check that the data the rule needs is present (step 2).

## Step 5: Turn on five FortiSIEM rules, watch-only, one at a time

**Only if the step 1 checks passed.** Otherwise keep everything as searches.

**The order matters.** Build the first rule and save it **inactive** (the table below; check in your console how a
rule is saved without activating it), then create the Notification Policy with that rule selected, and only then
activate the rule. Never save the policy with nothing selected under Rules or Affected Items: the repo warns that a
policy with no affected items fires on every device, so treat an empty selection as "everything" on your version.

**The Notification Policy.** Create **one new** policy (**ADMIN → Settings → General → Notification Policy → New**; on
6.x **ADMIN → Settings → Notification Policy**; the repo marks the path **[ASSUMPTION]**: check in your console):

- **Name:** for example `AIA-NP-Pilot`.
- **Rules:** only the pilot rules, picked by name: the first one now, each further one as you build it (step below).
- **Affected Items:** `AIA-Class-C` and `AIA-Class-D` (pilot servers only, step 3).
- **Action:** **Send Email/SMS** to a **pilot mailbox** the pilot team reads. Confirm that mailbox doesn't forward to
  on-call, paging or ticketing. **No** Run Remediation/Script, SNMP trap or syslog action.

**Never edit an existing Notification Policy** or its recipients. Have the FortiSIEM owner confirm (check in your
console) that adding this policy doesn't change how existing policies handle any incident, for example through
policy order. If a separate policy can't be scoped this way, don't create it: review pilot incidents by hand in the
incident list instead, and in this step skip every instruction about the policy (build each rule inactive, then
activate it once the other checks below pass). Either way, tell the analysts who watch the incident list that `AIA-` incidents are a watch-only pilot.

**Build each rule** under **Resources → Rules → New**, saved inactive until it is in the policy:

| Rule | Severity | Filter (from step 4) | Aggregate / group by | Window | Incident attributes |
|---|---|---|---|---|---|
| `AIA-03a High: …` | 9 (HIGH) | `<PROC> AND <STEP:KEYPROVEN> AND <LINEAGE>` | `COUNT(*) >= 1` / `hostName, command` | 120 s | `hostName`, `command`, `user`, `parentProcName`, `aiaStep` = `KEY` |
| `AIA-03e High: …` | 9 (HIGH) | `<PROC> AND <STEP:KEYEXPR> AND <LINEAGE>` | `COUNT(*) >= 1` / `hostName, command` | 120 s | as `AIA-03a` |
| `AIA-04a Medium: …` | 6 (MEDIUM) | the filter in its row | `COUNT(*) >= 1` / `hostName, fileName` | 120 s | `hostName`, `fileName`, `procName`, `command`, `aiaStep` = `WRITE` |
| `AIA-05e1 Medium: …` | 6 (MEDIUM) | the filter in its row | `COUNT(*) >= 1` / `srcIpAddr, hostName` | 300 s | `srcIpAddr`, `hostName`, `uriStem`, `httpUserAgent`, `httpStatusCode` |
| `AIA-05f1 Medium: …` | 6 (MEDIUM) | the filter in its row | `COUNT(*) >= 1` / `srcIpAddr, hostName, uriStem` | 300 s | as `AIA-05e1` |

- **Use the full, exact names** from the step 4 table. Notification policies and the later sequence rules select
  rules by name, and renaming breaks them silently. Category: Security.
- `aiaStep` is a constant incident attribute; if your version can't set one, leave it out for the pilot (the step
  name is also in the rule name). The repo marks this **[ASSUMPTION]**.
- **What an incident means** (rules file, `### AIA-03 High`). The repo treats an `AIA-03a` incident as a key
  compromise: the machine keys and every connection-string credential, on this server and every server sharing them,
  need rotating. `AIA-03e` and the web rules: verify first whether the read or command really ran, and rotate the same
  keys when it is confirmed or can't be ruled out. Rotating keys and credentials changes running applications, so do
  it as an urgent incident through your normal incident-response and change process, coordinated with the application
  owners, never as an unplanned change from the pilot.

Keep it bounded:

- **Pilot servers only.** Put the whole filter in brackets and add the pilot servers at the end:

  ```
  ( <the rule's filter, fully expanded> ) AND hostName IN ("web-pilot01.corp.example", "web-pilot02.corp.example")
  ```

  Use each server's `hostName` **exactly as step 2 showed it** for that rule's event type (process events for
  `AIA-03a` / `03e`, file events for `AIA-04a`, IIS events for `AIA-05e1` / `05f1`; they may differ). Every pilot rule
  groups by `hostName`, so this only limits which servers' incidents are raised; it doesn't hide evidence a pilot
  server's own incident needs. Attacks may never have happened on your pilot servers, so check the **names**, not the
  detections: re-run the step 2 searches with `hostName IN (…)` instead of the `REGEXP` and confirm each pilot server
  appears. If one doesn't, fix the list or leave the rule as a search.
- **Agree a combined budget.** Before enabling each rule, the FortiSIEM owner should approve the **combined** load of
  all enabled pilot rules plus your searches, and keep an eye on it (check in your console where rule and system
  performance is shown). If the budget would be exceeded, leave the rule as a search.
- **Enable one rule at a time** and watch it for a few days before adding the next. Add each rule to `AIA-NP-Pilot`
  (if you created it) before you activate it.
- **Write down the off switch** for each rule before you enable it: how to deactivate it, and who can.
- **Export each finished rule** (Resources → Rules → Export) and keep the file with your change record.
- **No remediation, no `[block]` copies, no other rule sets.** The `AIA-Block` copies and the class-by-class
  policies in [aia_response_fortisiem.md](fortisiem/aia_response_fortisiem.md) belong to the later stages in
  [DEPLOY.md](../docs/DEPLOY.md).
- **The remaining rules are outside this quickstart.** Add one only when it has its own pilot filter on the host it
  outputs (checked as above), its own check against existing automation (step 1), and its own place in the budget.
  Several need extra pieces first: multi-sub-pattern relationships, the incident-event form, or parser attributes the
  rules file marks **[ASSUMPTION]**.

### Later, not in this quickstart: `AIA-SEQ`, the attack chain

`AIA-SEQ` raises a High when one server shows **three** different attack steps within a sliding hour, at least one
seen on the endpoint (`AIA-SEQ-fp` counts an exploit-shaped probe of the server in the 24 hours before as one of them).
It is the pack's most valuable rule, and on FortiSIEM it is a stack of rules, not one:

- it reads the **incidents** of every step rule (`AIA-01`, `02*`, `03a`/`03e`, `04*`, `06`, `14*`) plus the web step
  rules `AIA-SEQ-w*` and, with FortiEDR, `AIA-SEQ-e*`, so all of those must run first, each with its own routing and
  budget;
- the step rules carry `NOT <ABOVE:X>` precedence clauses, which expand into very long filters;
- several parts are marked **[ASSUMPTION]** in the rules file: the constant `aiaStep` attribute and
  `COUNT(DISTINCT aiaStep)` on incidents, the incident-event form, a continuously evaluated sliding window, the
  "add to watch list" action and watch-list expiry, and decoded command attributes for the web steps.

**The repo documents no size or complexity limit for FortiSIEM rules**, so nobody can say in advance whether these
filters and relationships will save on your version. When you get to it: expand and run each piece in **Analytics →
Search** first; if the editor won't save a filter or relationship **as shipped**, don't shorten it (a shortened
precedence clause changes which step an event counts as): leave that piece as an Analytics report and report it. Build
it with [DEPLOY.md](../docs/DEPLOY.md), enable it **last and alone**, within the budget and with the pilot Notification
Policy only.

What you can prepare now, read-only:

- **One name per server.** `AIA-SEQ` ties a server's IIS requests, Sysmon events and FortiEDR events together by the
  CMDB device's **full name**. A short name that matches more than one CMDB device, or none, doesn't resolve, and that
  server's web steps don't count. Check that each pilot server's IIS `reptDevName`, Sysmon `hostName` and (if used)
  FortiEDR Device Name all resolve to one CMDB device, and that no two CMDB devices share a short name.
- **IIS logs of every internet-facing server** help the fingerprint part (exploit-shaped probes of any server).

## Step 6: Optional: FortiEDR queries, manual searches first

**Only if FortiEDR runs on the pilot servers, and the step 1 checks passed for FortiEDR.**

**Check the data first (read-only).** The queries need **Process Creation** and **File Create** events, so the pilot
servers' Collector Group must use a collection profile beyond the default `Inventory` (Standard, Comprehensive or a
clone), and **Collection Exclusions** must not hide `w3wp.exe` or the web roots. Look, don't change: if the profile is
`Inventory`, the queries silently return nothing, and changing a production group's profile is outside this
quickstart (it also shortens Threat Hunting retention).

**The default in production: manual searches only.** In **Threat Hunting**, paste a query in **Free-text Query** and
run it. Don't save it as a scheduled query.

From [fortiedr/aia_fortiedr_queries.md](fortiedr/aia_fortiedr_queries.md), take only **AIA-03** (KEY PROVEN),
**AIA-03s** (KEY candidates) and **AIA-04a** (page write). For each one:

1. **Copy only the query body:** the single line between the ` ```lucene ` line and the closing ` ``` ` line under
   that query's heading. The settings table above it is not part of the query.
2. **Fill in its placeholders**, so you test the query you'd schedule later:
   - `__AIA_WEBROOT_1__` / `_2__` (extra site roots, only if a pilot site lives outside the default folders): each
     sits inside `*…*`, so it matches anywhere in the path. Write the folder in **lower case** (the queries are
     written for case-insensitive matching, an **[ASSUMPTION]**), write every backslash twice, and put a backslash
     before each space and each Lucene reserved character (`+ - = && || > < ! ( ) { } [ ] ^ " ~ * ? : \ /`). End the
     folder with `\\` so it doesn't match a neighbouring folder. Keep the drive, with its colon escaped, so the same folder on another drive doesn't match: `D:\Sites\Portal\`
     becomes `d\:\\sites\\portal\\`, so `*__AIA_WEBROOT_1__*` becomes `*d\:\\sites\\portal\\*`;
     `D:\Sites\Portal (Old)\` becomes `d\:\\sites\\portal\ \(old\)\\`.
   - `__AIA_EXCLUDE_CMS_FOLDER_1__` / `_2__` (CMS folders) and `__aia_allow_host_n__` (devices to leave out): **leave
     them as they are** for the first searches (an unused placeholder matches nothing). An exclusion hides page writes,
     malicious ones included: add one only in step 7, after reviewing results shows a CMS folder's writes are benign,
     written the same way and tested both ways (item 4).
3. **Pilot servers only.** Put the whole query in brackets and add the pilot devices at the end:

   ```
   ( <the query line> ) AND Device.Name:(web\-pilot01 OR web\-pilot02)
   ```

   Device names are written in lower case with `-` escaped as `\-`. Check the names first, with a short time range
   within the budget:

   ```
   Type:"Process Creation" AND Device.Name:(web\-pilot01 OR web\-pilot02)
   ```

   Each pilot server must appear; note how the console shows its Device name (short or full) and use that form.
4. **Check a path placeholder** the same way as in step 4. For a site root: `Type:"File Create" AND
   Target.File.Path:*d\:\\sites\\portal\\* AND Device.Name:(web\-pilot01)` (the exact expanded placeholder, drive included) should return files you know were written in
   that site; if it returns nothing, leave the placeholder as it is, keep `AIA-04a` as a **manual** search (don't
   schedule it for that server), and record that page writes under that site root are a coverage gap. For a CMS folder (step 7 only), test both ways:
   `Target.File.Path:*d\:\\sites\\portal\\uploads\\*` must show only files in the intended folder; without the last
   `\\` it also shows neighbours such as `uploads2`, which must not appear in the first result. If you can't get both
   results, leave the placeholder as it is.
5. **Run it** over a short recent window, within the budget, one query at a time (wildcards are slow, and Fortinet
   warns against concurrent queries). Confirm every field name in the console's autocomplete (five are seen only in
   Fortinet staff examples: `Type`, `Target.Process.Name`, `Target.Process.CommandLine`,
   `Source.Process.Parent.Path`, `Target.File.Path`). If a query fails, skip it and report it.
6. **Never tick Community Query**: it shares the query outside your organisation.

**Scheduling a query** turns it into a recurring detection, like enabling a FortiSIEM rule in step 5, so it needs the
same care: do it only after its manual search has been reviewed, one query at a time, and only if all of this is
confirmed in writing by the FortiEDR owner. Save it with **Trigger Playbook Actions off** (the query file's settings
tables say "ticked": that is for the later stages, not the pilot), **no** query actions (Terminate Process, Delete File) and a **classification you have verified no playbook acts on**,
including the default group's. Never Malicious for the pilot: the shipped `AIA-03` setting is Malicious, which is what
playbooks isolate or remediate on. Stagger the schedules, count every scheduled query in the budget, and check that the
security events can't reach anything that acts or pages through the syslog export or notification lists (step 1). If
any of this can't be confirmed, keep manual searches.

**FortiEDR events in FortiSIEM: not part of the pilot.** The FortiSIEM step rules (`AIA-SEQ-e*`) depend on assumptions
to **confirm in a lab** first: that the export reaches FortiSIEM at all with playbook actions off (the shipped design
sends it through the playbook's **Send Syslog**), that the parser exposes the saved query's name, and that it sends
one event per matched activity at that activity's own time. Until then, record the FortiEDR part of the sequence as
untested and use the manual searches.

**Never** move collectors, change Collector Groups, policies, playbooks or collection profiles, or put anything into
Simulation for this step.

## Step 7: Tune, then decide

- **Review every pilot incident (the `AIA-` incidents from your pilot rules) for a few weeks.** Expect content
  systems and deployments that write pages, and admin tools.
  Exclude them narrowly, **in the new pilot rules only** (for example `<APPWRITE>` or `<DEPLOYID>` in `AIA-04a`,
  written and tested as in step 4; scanner addresses in `AIA-Allowlist`). Investigate each pilot incident first, and clear it (with a reason) only once it's confirmed benign; escalate anything
  that isn't; leave every other incident to its owner. Never add
  exclusions to existing rules, FortiEDR exclusions, policies or playbooks. The
  [agent tuning guide](../docs/TUNING-WITH-AN-AGENT.md) shows how to do this safely.
- **Widen the scope** (more servers, then the remaining rules, then the `<LINEAGE-JOIN>` form of `AIA-03a`) one step
  at a time, repeating the step 1 checks and the capacity check each time.
- **Automated response is outside this quickstart.** That includes FortiSIEM remediation to FortiGate, the FortiGate
  IPS sensor and its quarantine, FortiEDR isolation and Terminate Process, and class groups for response. Before
  considering any, read the [response matrix](../docs/RESPONSE-MATRIX.md) (it sets out exactly which actions each
  asset class can get) and pass the tests in [DEPLOY.md](../docs/DEPLOY.md) on test assets. Domain controllers and
  critical servers (classes A and B) are never isolated automatically; a person decides. Linux hosts stay out of every
  AIA automated action.

## What this pilot can't see

Be honest in your write-up about these limits (all from the repo):

- **The pilot itself prevents or stops nothing.** Your existing protection keeps working unchanged; the new rules only
  report, minutes after the fact. IIS data arrives 3 to 10 minutes late.
- **No attack-chain High.** The pilot doesn't run `AIA-SEQ`, so each pilot rule judges its own evidence alone.
- **Key reads through a shell** (`w3wp → cmd → aspnet_regiis`) seen only through Sysmon or 4688 are missed by the
  pilot form of `AIA-03a` (those events carry the parent, not the grandparent).
- **Without IIS logs**, `AIA-05e1` / `05f1` (and the other web rules) return nothing, and that doesn't mean you're
  safe. Without `cs-uri-query`, command parameters are invisible.
- **Commands in request headers** need IIS custom-field logging and the `httpCmdHeader` parser attribute.
- **No URL or base64 decoding** in FortiSIEM filters: commands spelled only with percent-encoded letters, and
  base64-encoded commands, are not seen by the web rules.
- **With 4688 instead of Sysmon**, there are no page-write events, so no `AIA-04a`.
- **Proxies, load balancers and FortiGate VIPs with source NAT** hide the attacker's address: on those servers
  `srcIpAddr` is the device in front, and per-source results can't tell clients apart.
- **FortiSIEM counts only exploit-shaped probing as fingerprinting** (form (a)): plain build enumeration or path sweeps
  from a narrow source don't count, unlike on Sentinel or LogScale.
- **FortiEDR:** its queries are Lucene wildcard approximations (no regex; the random-hex marker form isn't
  expressible), they see nothing under the `Inventory` profile, and FortiEDR events reaching FortiSIEM is unconfirmed
  until your lab test.
- **No Linux web servers, no Exchange servers** in this pilot.
- **A watch-only pilot shows alert volume and false positives.** It doesn't prove detection coverage or that any
  response would work.

## If something goes wrong

As you go, **write down everything the pilot creates** (rules, the Notification Policy, CMDB and Resources groups,
any collection added for the pilot servers, any FortiEDR saved query) and who can undo it. To roll back, remove **only
those**: deactivate a rule (Resources → Rules), delete the pilot Notification Policy, and set a FortiEDR saved query to
disabled (Threat Hunting → saved queries → **Set State: disabled**). Clear pilot incidents with a reason (only those). Before deleting
a group or any collection the pilot added, have its owner confirm that nothing else has started using it since; if
something has, leave it in place and hand it over. Never delete or change a rule, policy, group, agent collection
setting, playbook or log source that existed before the pilot and was reused.

Questions, false positives or field-name problems on your version: see
[Testing feedback](../README.md#testing-feedback).
