# Quickstart: CrowdStrike Falcon and Next-Gen SIEM / LogScale

A plain, step-by-step start for defenders running CrowdStrike Falcon with Next-Gen SIEM or LogScale. It assumes no
test environment: it is written to be safe in production because **nothing is allowed to act** and every step only
adds. For the full detail, see [README.md](README.md), [aia_logscale.md](aia_logscale.md),
[docs/DEPLOY.md](../docs/DEPLOY.md) and [docs/PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md). Rule IDs start with **AIA**, short for **AI-agent attack** (an intrusion run by an AI agent rather than a person).

> **The one rule: don't break anything.** You only **add** log collection, lookup files, saved searches and alerts that
> send email. Never change an existing prevention policy, host group, custom IOA rule group, Fusion workflow,
> notification setting or collector configuration, and never turn on an automated action while you're testing. If a
> step would change something that already exists, or you can't confirm it's safe, **stop** and ask whoever owns it.

What this quickstart deliberately leaves out, because each one changes production protection or can act on its own:

- **Custom IOA rule groups, assigned.** A rule group only takes effect once it is assigned to a prevention policy,
  and that changes production protection. Their logic runs here as Next-Gen SIEM / LogScale searches instead (the
  key-theft and page-write searches in step 4 share the IOA patterns). The import loader (step 5b) can create the group
  **disabled and unassigned**, which changes nothing; assigning it stays outside this quickstart.
- **Fusion workflows.** None are built or enabled in the pilot; existing ones are left exactly as they are.
- **Host groups and prevention policies.** Never create, move hosts between, or edit them for the pilot.
- **Next-Gen SIEM correlation rules.** They create detections, which existing Fusion workflows, notifications and
  incident handling can act on. The pilot uses alerts that only send email (step 5).
- **Automated response** (Kill, Block, network containment, IP blocks): see the end of step 6.

## The order at a glance

1. Check what you have. **Stop here if existing automation could act on the new data or alerts.**
2. Get the IIS logs and Falcon telemetry searchable in one place, starting with a few pilot servers.
3. Add the lookup files (only needed for the rules after this quickstart; fine to do now).
4. Run the queries as searches first.
5. Turn on four alerts, watch-only, one at a time (optional 5b: load them with the loader instead of by hand).
6. Tune for a few weeks, then decide about automated response.

## Step 1: Check what you have (no changes)

- **Licences and data:** Falcon Insight on the pilot servers, and Next-Gen SIEM or LogScale where Falcon telemetry is
  searchable. Falcon telemetry is native in Next-Gen SIEM; if you use LogScale, check how your subscription makes it
  searchable there.
- **Pilot servers:** pick two or three internet-facing **Windows IIS** servers that already run the Falcon sensor and
  are **not** critical: **class C** for internet-facing ones (redundant or low-impact), class D only for an internal
  non-critical IIS server. If a server
  has no sensor, pick another: installing the sensor is a separate change, because it brings a prevention policy with
  it.
- **No Linux web servers.** This release is built for Windows/IIS. Keep Linux web servers out of the pilot, and out of
  any later AIA automated action until the Linux rules ship (see the Linux note in [README.md](README.md)).
- **Your scanners:** note the addresses of your vulnerability scanners and any contracted scanning vendor, and your
  monitoring, backup and management servers.
- **What already acts on detections, alerts or new data, or pages people.** Ask the owner of each to confirm, in
  writing, that it **cannot act on or page for** anything this pilot adds: the new alerts, and the **new IIS log data**
  you send in step 2. Check broad conditions too: anything that triggers on every detection, on a severity, on
  any Next-Gen SIEM detection, or on everything in a repository, not only names starting with `AIA-`. Look at:
  - Falcon Fusion workflows (all of them, including ones that trigger on every new detection or on Next-Gen SIEM
    detections);
  - existing Next-Gen SIEM correlation rules, LogScale alerts and scheduled searches that read the repository or data
    the IIS logs will land in: new data can make them fire, and their detections can reach Fusion;
  - Falcon notification settings, and any email-to-pager bridge;
  - any ticketing, paging or SOAR integration;
  - anyone outside your team who acts on detections in this tenant.

  **If that can't be confirmed with all existing configuration left exactly as it is, don't send new data (step 2)
  and don't create alerts (step 5).** Never change existing automation or notifications to make the pilot fit. You can still run the queries as searches (step 4) on data you already have.
- **Capacity budget.** Searches are read-only but not free: they use platform capacity, and so will the alerts
  later. **Before your first search** (step 2 has the first ones), agree a capacity budget with the platform owner
  that covers both your searches and, later, the scheduled alerts
  ([PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md) step 2). Run one search at a time, at a quiet time, keep the
  time ranges this guide gives, and stop any search that runs slowly or costs more than agreed.
- **Is this pack already here?** If any saved search, alert, correlation rule, IOA rule group, Fusion workflow or host
  group named `AIA-…`, or any lookup file named `aia_…`, already exists, stop: change that deployment through
  [DEPLOY.md](../docs/DEPLOY.md) instead of starting a second one.

## Step 2: Get the IIS logs and Falcon telemetry into one place

IIS logs are the only place the attacker's web requests show up: probing of your server, web-shell commands, and code
that ran **inside** the web server without starting a program. Falcon sees no HTTP data at all.

1. **Check what's already collected.** If the pilot servers' IIS logs already reach Next-Gen SIEM / LogScale through
   the **Falcon LogScale Collector**, reuse that collection **unchanged** and skip to item 4.
2. **Never edit an existing collector configuration** for the pilot: other servers may use it, and a change would
   alter what they already send. New collection means a **new** collector configuration that applies **only to the
   pilot servers** (and, if they have none, a new collector on them). If the only way to collect the pilot servers'
   IIS logs would be to edit an existing configuration, stop: that's a separate change for the platform owner.
3. **Agree the budget and the load.** Estimate the extra ingestion with whoever owns the platform, and have the
   **server owners** confirm the new collection won't add unacceptable server or network load. Have the **platform
   owner** confirm it is isolated to the pilot servers and won't alter what is already being collected (check in your
   console how collector configurations are assigned to hosts). If the new data can feed existing rules (step 1), the
   owners of those rules must confirm nothing downstream can act or page on it. If any of this can't be confirmed,
   stop here. Then send the pilot servers' IIS W3C logs through the Falcon LogScale Collector. Adding more servers
   later is a new change of its own: repeat these checks for it (step 6).
4. **Logged fields.** The queries read the request path, the query string, the status code, the user agent, the
   client address and the **name of the server that logged the request**. Check whether IIS on the pilot servers
   already logs `cs-uri-query` and `cs(User-Agent)` (DEPLOY lists the full field set). If it does, nothing to change.
   If not, **don't change it as part of this quickstart**: that's a separate change for the server owner (it adds disk
   and ingestion use). Without the query string, `AIA-05` can't see web-shell commands: keep it as a search.
5. **Falcon telemetry.** If Falcon events aren't searchable where the IIS logs land, making them searchable is outside
   this quickstart (it is a subscription and cost question). The Falcon queries (`AIA-03`, `AIA-03e`, `AIA-04`) still
   work on their own; `AIA-SEQ` needs both in one place.
6. **Firewall logs** aren't needed for the starter alerts. Reuse what you already have; don't add a new firewall source
   for the pilot.
7. **Check data is arriving.** Within the capacity budget from step 1, run these one at a time in Next-Gen SIEM /
   LogScale search (check in your console where that is), time range **last 1 hour** (shorter if the owner asks), with
   your own pilot server names:

   ```
   #event_simpleName=ProcessRollup2 event_platform=Win
   | ComputerName=/^(web-pilot01|web-pilot02)$/i
   | groupBy([ComputerName])
   ```

   ```
   #repo=iis
   | groupBy([host.name])
   ```

   ```
   #repo=iis
   | host.name=/^web-pilot01(\.|$)/i
   | table([@timestamp, host.name, source.ip, url.path, url.query, http.response.status_code, user_agent.original], limit=20)
   ```

   Replace `#repo=iis` with whatever selects your IIS data (step 4, "Placeholders"). The first search should list each
   pilot server **exactly as Falcon names it** (write those names down: step 5 needs them). The second lists every
   server name in the IIS data: each pilot server must be there (write down that form too). Run the third **once per
   pilot server**, with its name: it should show that server's own requests with the fields filled in. Check in it:
   - **`host.name` must be the pilot server's own name**, on every line. That is how web evidence is tied to a server.
     If a pilot server is missing, or its lines show something else (a site name, a load balancer), keep `AIA-05` and
     `AIA-SEQ` as searches for that server.
   - **Every field `AIA-05` reads must be there and filled in** on that server's lines: `host.name`, `source.ip`,
     `url.path`, `url.query` (on requests that had a query string) and `http.response.status_code`. If one is missing
     or always empty, keep `AIA-05` as a search for that server and note the gap. (`user_agent.original` is only shown
     in the alert, not tested.)
   - **Field names.** The queries assume names like `source.ip` and `url.path` as normalised by Next-Gen SIEM parsers.
     If your parser shows raw W3C names instead (`c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`,
     `cs(User-Agent)`, `s-computername`), the web queries won't match as written: keep them as searches and report it.
   - If the site sits behind a load balancer or reverse proxy, every request may appear to come from the proxy's
     address. `AIA-05` groups requests by client address, so read its results with care.

## Step 3: Add the lookup files

A lookup file is a small CSV table the queries read with `match()` or `readFile()`. You add one by **uploading the CSV
under Files** in LogScale / Next-Gen SIEM (check in your console for the exact place). The templates are in this
folder.

**Which rules need them:** the four starter alerts in step 5 (`AIA-03`, `AIA-03e`, `AIA-04`, `AIA-05`) read **no**
lookup file. `AIA-SEQ` (end of step 5) and the other rules outside this quickstart do. You can skip this step for now
and come back to it.

**First, have the platform owner confirm** that no existing query, alert, dashboard or workflow already reads a file
with any of the names below, and that no file with these names exists. Uploading a file under a name something
already reads would change what that something does, and uploading over an existing file replaces it. If it can't be
confirmed, stop.

**Why edit the files first?** Their rows are fictional examples (`example-dc01`, documentation addresses), and the
queries treat every row as real. They tell the queries how critical each server is, which servers are your scanners
and management servers, and how to tie a server's IIS logs to its Falcon events.

| File (exact name) | Columns | What to put in it | Needed by |
|---|---|---|---|
| `aia_asset_class.csv` | `host,class,ip,role` | Delete the example rows. Add your pilot servers, domain controllers, scanners and management servers (below) | `AIA-SEQ`; the class column of other rules; later, response routing |
| `aia_host_identity.csv` | `short,full` | **Not shipped: you create it** (below) | `AIA-SEQ` |
| `aia_netrecon_exclusions.csv` | `host,reason` | Delete the example rows. Add scanners, monitoring, backup and management servers (name or address) | `AIA-14`, and `AIA-SEQ` through it |
| `aia_block_exclusions.csv` | `cidr,reason` | Delete the example rows. Your proxies, load balancers, own public ranges, scanners, partners | Only the blocking logic (`ATTACKERIP`), which the pilot doesn't use. Fill it before anything can block |
| `aia_released.csv` | `ip,watermark_ms,released_by,why` | Upload **as shipped**: keep the `0.0.0.0` marker row (without it every block check fails closed) | Only the blocking logic |
| `aia_agentic_infra.csv` | `ip,source,added` | Header only. Build it from the published ARTEX and NemesIIS feeds with [analyzer/build_feed_lists.py](../analyzer/build_feed_lists.py), passing `--exclude` with a file of your own public networks | `AIA-11`, outside this quickstart |

Falcon's own `aid_master_main.csv` (used for the full host name) is not one of yours: don't upload or edit it.

**Asset classes:** **A** identity and core (domain controllers, AD FS); **B** critical single-instance services
(student information system, ERP, payments); **C** redundant or low-impact internet-facing; **D** internal
non-critical; **E** endpoints. A server that isn't listed is treated as **B**. A host listed under two different
classes is a conflict and only ever notifies.

**Names: write them the way each query compares them.** The queries don't all use the same form of a server's name:

- Rules that match on Falcon's `ComputerName` (`AIA-01`, `AIA-02`, `AIA-06`) need the name
  **exactly as `ComputerName` shows it** (the step 2 search), for example `WEB-PILOT01`.
- `AIA-SEQ` and `AIA-14` compare the **full name in lower case** (`web-pilot01.corp.example`), and `AIA-14` maps a
  firewall or logon address to that name through the `ip` column.
- Some later rules (`AIA-11o`, and the own-server check before any block) look a server's **address** up in the `host`
  column.

So list each server **three times**, with the **same class** each time (the repo allows the `host` column to hold an
address as a second row per server): its `ComputerName`, its lower-case full name, and its address. Put the address
in the `ip` column of the full-name row only, so an address maps to one name.

Example rows for `aia_asset_class.csv` (fictional; use your own):

```csv
host,class,ip,role
WEB-PILOT01,C,,
web-pilot01.corp.example,C,10.0.20.25,
10.0.20.25,C,,
DC01,A,,dc
dc01.corp.example,A,10.0.0.10,dc
10.0.0.10,A,,dc
VULNSCAN01,D,,scanner
vulnscan01.corp.example,D,10.0.5.20,scanner
10.0.5.20,D,,scanner
```

`role` is empty for ordinary servers, `dc` for domain controllers, `scanner` or `management` for scanners and
management servers (they are then never treated as a network-recon source), and `hosting` for shared or student web
servers where users upload and run their own code: **alert only, never any automated action**, whatever the class.
Use only these four words (several separated by `;`); any other word is ignored.

Example rows for `aia_host_identity.csv` (both columns in lower case). It lets `AIA-SEQ` turn a short server name in
an IIS log into the full name. **Only add a short name that belongs to exactly one server in your whole estate**: if
two servers share a short name (`web01.a.example`, `web01.b.example`), leave it out; their web evidence then simply
doesn't count towards the sequence.

```csv
short,full
web-pilot01,web-pilot01.corp.example
```

Example rows for `aia_netrecon_exclusions.csv`:

```csv
host,reason
monitor01.corp.example,monitoring poller
10.0.5.20,district vulnerability scanner
```

Known issue in this release: `AIA-14`'s address check asks the file for a column `reason_ip`, but the file's column is
`reason`, so an **address** row may not be honoured as written (name rows are). Don't rely on address rows alone:
list each excluded server by its full name too, give scanners and management servers their `role` in
`aia_asset_class.csv`, and report it (see the end of this guide). `AIA-14` is outside this quickstart.

**To upload one:** under **Files**, upload the CSV with exactly the name in the table (a different name means the
query silently finds nothing, or fails). Keep a header row with exactly the column names above.

**Check each one** with a search, for example (time range last hour, your own name):

```
#event_simpleName=ProcessRollup2 event_platform=Win ComputerName=/^web-pilot01$/i
| match(file="aia_asset_class.csv", field=ComputerName, column=host, include=[class], strict=false)
| groupBy([ComputerName, class])
```

The pilot server should come back with its class (`C`). An empty `class` means the `host` value doesn't match
`ComputerName` exactly: fix the row. If your version supports it, `readFile("aia_asset_class.csv")` shows the whole
file (the repo marks `readFile()` as unverified). The weekly class-conflict check in
[aia_logscale.md](aia_logscale.md) ("Class-conflict check") must return no rows.

**To change rows later:** first have the platform owner confirm again that nothing new (a query, alert or workflow added
since the first upload) reads the file in a way the change would affect; otherwise stop. Then keep your CSV as the master
copy, edit it, and upload the **complete** file again under the same name: the upload replaces the file, so a file with only the new rows would drop every other entry. Check the rows
afterwards (as above). Lookup changes take effect on each query's next run.

## Step 4: Run the queries as searches first

A search changes no configuration and can't act, but it isn't free: it uses platform capacity.

- **Stay within the capacity budget** agreed in step 1. Run one query at a time, at a quiet time, and note how long
  it takes. Stop a query that runs slowly.
- **Only search with rules whose data you have** (step 2).

### Where each query starts and ends

All queries are in [aia_logscale.md](aia_logscale.md). Each rule has a heading (`## AIA-03 High: …`), then the query in
a fenced code block (the lines between the two ` ``` ` lines), then a paragraph starting **Alert:** with the alert
settings.

- **Some code blocks hold several queries.** Each one starts with a labelled comment line (`// 03p: …`, `// 03a: …`,
  `// 04a: …`) and ends with its `| table(…)` line, which is followed by a blank line. **Comment lines inside a query
  are part of it** (`04a` has several, including before its `join`): copy every line from the label to the
  `| table(…)` line. Copy only the one you need. Queries labelled `H-…` are **hunting only**: fine to run by hand,
  never an alert.
- **Comment lines** (starting `//`) are ignored when the query runs. Lines starting `// +` name extra building blocks
  (class resolution, the attacker-address and blocking checks) that the later blocking stage adds. Leave them as
  comments in the pilot: without them an alert can never mark an address as safe to block, which is what you want
  while nothing blocks.
- **Words in angle brackets are placeholders** (`<IIS>`, `<HDR_CMD>`, `<STEPCASE>`, `<FW>`, `<DEPLOY_IDENTITY>`,
  `<UNSIGNED>`, `<INTERNAL_NETS>`). A query with one left in won't run. The starter queries below only need `<IIS>`
  and `<HDR_CMD>`.

The starter queries:

| Rule | Where in aia_logscale.md | Copy |
|---|---|---|
| `AIA-03` (KEY PROVEN) | `## AIA-03 High` | from the `// 03p:` line to the first `\| table(…)` line after it (the line before `// H-03n`) |
| `AIA-03e` (KEY EXPRESSION) | `### AIA-03e High` | from the `// 03a:` line to the first `\| table(…)` line after it (03b needs Script-Based Execution Monitoring: leave it out) |
| `AIA-04` (page write) | `## AIA-04 Medium` | from the `// 04a:` line to the first `\| table(…)` line after it, including the comment lines and the `join` in between (04b needs your deployment accounts in `<DEPLOY_IDENTITY>`: leave it out for now) |
| `AIA-05` (web-shell commands) | `### AIA-03w`, the block after "**WEBSHELL rows**" | the whole block, from `<IIS>` to the closing ` ``` ` (it ends with comment lines), then add `\| n_cmd >= 1` at the end |

`AIA-SEQ` isn't a single block you can paste: see the end of step 5.

### Placeholders first

Fill them in with the values you'll use in the alert, so the search tests the same thing.

- **`<IIS>`**: replace it with the filter that selects your IIS data, for example `#Vendor=microsoft
  #event.module=iis` or `#repo=iis` (check in your console which applies). Use the same filter as in step 2.
- **`<HDR_CMD>`**: the field holding a logged command header (`X-C`, `X-Cmd`). IIS logs request headers only if
  custom-field logging was set up for them, which this quickstart doesn't change. If you don't have such a field,
  **delete the three header lines** in the WEBSHELL rows block: the line starting `| regex("^(?<b64h>` (it contains
  `<HDR_CMD>`), the `case` line starting `<HDR_CMD>=`, and the `case` line starting `b64h_dec=` (it reads the decoded
  header, which no longer exists). Commands hidden in request headers are then a known gap; commands in the URL still
  count.
- **Your own site folders in `AIA-04`.** `04a` only counts pages written under a folder named `inetpub`, `wwwroot`,
  `htdocs`, `webapps` or `www`. If a pilot site lives elsewhere (`D:\Sites\Portal\`), add it to the list, or `AIA-04`
  silently misses page writes there.

**Writing paths in these queries.** The filters between slashes (`/…/i`) are regular expressions. In them:
- write **every backslash twice** (`\\` matches one `\`), and put a backslash before every other character that has a
  special meaning in a regular expression: `. + * ? ( ) [ ] { } | ^ $`. A folder `D:\Sites\Portal (Old)\` becomes
  `\\Sites\\Portal \(Old\)\\`;
- don't start with a drive letter: Falcon may record paths in device form (`\Device\HarddiskVolume3\…`), so start from
  the first `\\` after the drive;
- a filter matches **anywhere** in the field, so include enough of the path to be specific;
- inside a quoted string, such as `regex("…")`, a backslash is escaped again (four for one). This quickstart only
  edits slash filters.

Worked example, site root `D:\Sites\Portal\`. In `04a` change

```
| TargetFileName=/\\(inetpub|wwwroot|htdocs|webapps|www)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$/i
```

to

```
| TargetFileName=/\\(inetpub|wwwroot|htdocs|webapps|www|Sites\\Portal)\\.*\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$/i
```

Check it with a search before enabling the rule (widen the time range within your budget until it covers your last
deployment to that site):

```
#event_simpleName=/^(NewScriptWritten|WebScriptFileWritten)$/ event_platform=Win
| ComputerName=/^(web-pilot01|web-pilot02)$/i
| TargetFileName=/\\Sites\\Portal\\/i
| table([@timestamp, ComputerName, TargetFileName], limit=10)
```

It should return page writes you know happened in that site (any writer, for example your last deployment). That
confirms only that the **path** pattern matches how Falcon records paths there; it doesn't show that the whole `04a`
query (which also needs the web worker to be the writer) will fire, since only a real worker write would. If it
returns nothing, you can't confirm the value: leave the rule as a search. Never cause a page write on a production
server to test it.

**Excluding a folder a CMS legitimately writes pages into** (`D:\Sites\Portal\uploads\`): add a line under the
`App_Data` exclusion in `04a`:

```
| TargetFileName!=/\\Sites\\Portal\\uploads\\/i
```

Test it both ways. Search with `TargetFileName=/\\Sites\\Portal\\uploads\\/i` (same search as above): it must show
only files in the intended folder. Then search again **without the last `\\`** (`/\\Sites\\Portal\\uploads/i`): that
also shows neighbouring folders such as `uploads2` or `uploads-old`, and none of those may appear in the first result.
If you can't get both results, leave the exclusion out and accept the alerts.

### Run them

- **Use the alert's own window first.** Set the time range to the window in the rule's **Alert:** line (5 minutes for
  `AIA-03` and `AIA-03e`, 35 minutes for `AIA-05`), so you see what one alert run sees. Then, to estimate volume, widen
  step by step (a few hours, then a day) within the budget. `AIA-03`, `AIA-03e` and `AIA-04` return one row per event,
  so a longer range simply shows more rows. `AIA-05` groups requests over the whole range, so over a long range its
  counts are only a rough guide.
- **Don't narrow the inputs.** Don't add filters at the top of a query or inside its `join(…)`: the joins look up the
  parent process and need all of it. Filter only the output, at the end (step 5).
- **Add the same final pilot filter you'll use in step 5**, so the results show the pilot alert's likely volume.
- A query that fails tells you about a field-name or syntax difference in your version (the repo marks unverified
  syntax `[ASSUMPTION]`). Report it (see the end of this guide) and **don't enable that rule** until it runs.
- **An empty result is not proof of safety.** Check that the data the query needs is present (step 2).

## Step 5: Turn on four alerts, watch-only, one at a time

**Only if the step 1 checks passed.** Otherwise keep everything as searches.

**First, the email action.** Create one built-in **Email** action whose only recipient is a **pilot mailbox** that
the pilot team reads (the pack calls it `AIA-Email-SOC`; check in your console where actions are created). Confirm
that mailbox doesn't forward to on-call, paging or ticketing. Don't create the paging action (`AIA-Email-Page`) for the
pilot, and don't change any existing action or notification.

Then save each query as a saved search, and add an alert on it that uses only that email action:

| Alert name | Query (step 4) | Alert settings from aia_logscale.md | Pilot filter on |
|---|---|---|---|
| `AIA-03 High: KEY PROVEN` | `03p` | Standard, interval 1 min, window 5 min, throttle 30 min per host | `ComputerName` |
| `AIA-03e High: KEY EXPRESSION` | `03a` | Standard, interval 1 min, window 5 min, throttle 30 min per host | `ComputerName` |
| `AIA-04 Medium: page write` | `04a` only (the web worker itself writes the page) | Standard, interval 1 min, window 5 min, throttle 30 min per host (see below) | `ComputerName` |
| `AIA-05 High: web shell` and `AIA-05 Medium: web shell` | WEBSHELL rows + `\| n_cmd >= 1`, then `\| high_cmd = 1` (High) or `\| high_cmd = 0` (Medium) | Standard, interval 5 min, window 35 min, throttle 60 min per `source.ip` | `host.name` |

- **Keep the names starting with the rule ID** (`AIA-03 High: …`). Other rules match on these names, and renaming
  breaks them silently.
- `AIA-04`: the file says Filter alert, but `04a` contains a join, and the file says a join needs a Standard alert
  (`AIA-01`). Use a Standard alert with the same interval and window as the other Falcon queries with a join
  (`AIA-01`, `AIA-03`: 1 min and 5 min). If your console can't run it that way, leave it as a search and report it.
- `AIA-05` is saved twice, as the file says; count both in the budget.
- **`AIA-05` volume check.** The query sorts at most 200 000 qualifying requests (from all servers) before comparing
  neighbours; beyond that, results can be cut off, including the pilot servers'. Before enabling it, run the WEBSHELL
  rows block only down to its `| is_cmd=1 or is_secret=1` line, add `| count()`, and run it over the alert window
  (35 minutes) at a busy time. If the count is anywhere near 200 000, leave `AIA-05` as a search and report it.

Keep it bounded:

- **Pilot servers only.** Add a final filter that keeps only results for your pilot servers. Put it **after every
  join and grouping**: just before the last `| table(…)` line, or at the very end if there is none. The rest of the
  query still sees all the evidence it needs.

  | Alert | Add as the final filter (before any closing `table`) |
  |---|---|
  | `AIA-03`, `AIA-03e`, `AIA-04` | `\| ComputerName=/^(web-pilot01\|web-pilot02)$/i` |
  | `AIA-05` | `\| host.name=/^(web-pilot01\|web-pilot02)$/i` |

  Use the names **exactly as they appeared** in the step 2 searches: `ComputerName` from the Falcon search, `host.name`
  from the IIS one (they may differ, for example a short name in one and a full name in the other). In a full name,
  put a backslash before each dot (`web-pilot01\.corp\.example`). Attacks may never have happened on your pilot
  servers, so check the **names**, not the detections: re-run the step 2 searches and confirm each pilot server appears
  under exactly that name. If one doesn't, fix the filter or leave the alert as a search.
- **Agree a combined budget.** The pilot filter only limits which results come out; every alert still reads all the
  data it needs on every run. Before enabling each alert, the platform owner should approve the **combined** recurring
  load of all enabled alerts plus your searches, and keep an eye on it. If the budget would be exceeded, leave the rule
  as a search.
- **Enable one alert at a time** and watch its run time for a few days before adding the next.
- **Write down the off switch** for each alert before you enable it: how to disable it, and who can.
- **No Fusion workflows, no correlation rules, no IOA rule groups.** If your console only offers Next-Gen SIEM
  correlation rules (no plain alerts with an email action), keep the rules as manual searches. Correlation rules create
  detections, which existing Fusion workflows and notifications can act on and which can be grouped into an existing
  incident with real detections; they belong to the later stages in [DEPLOY.md](../docs/DEPLOY.md), after the owners
  of that downstream handling have confirmed it.
- **The remaining rules are outside this quickstart.** Add one only when it has its own pilot filter on the host
  column it outputs (checked as above), its own check against existing automation (step 1), and its own place in the
  budget. Some, such as `AIA-01`, need building blocks pasted in (`<STEPCASE>`); others need firewall logs.

### Later, not in this quickstart: `AIA-SEQ`, the attack chain

`AIA-SEQ` raises a High for one server when, within a sliding hour, it sees **three** different attack steps there,
or **two** plus targeted probing of that server (a *fingerprint*) in the 24 hours before the first of them; at least
one step must be seen by Falcon. It is the most valuable rule, and the **heaviest**: it runs every 5 minutes over a
95-minute window and joins 26 hours of fingerprint data.

It is **outside this quickstart** because the repo doesn't ship it as one query you can paste and check. Its main
query (in [aia_logscale.md](aia_logscale.md), section `## AIA-SEQ High`) has to be assembled from building blocks
named in its comment lines, and it calls other saved searches (`AIA-FP rows`, `AIA-FP breadth`, `AIA-14 rows`, and
through them `AIA-07`, `07b`, `08w`, `09` and `10`) that need assembling too; some of those pieces (for example
`AIA-14 rows`, and which lines of the WEBSHELL rows block a per-request step needs) aren't spelled out, and the whole
chain is untested in a tenant. A wrong assembly can run without errors and silently drop steps. Build it later, with
[DEPLOY.md](../docs/DEPLOY.md), and report what you had to work out (see the end of this guide).

What you can prepare now, read-only:

- **Lookup files:** `aia_asset_class.csv` with each server's lower-case full name, and `aia_host_identity.csv`
  (step 3).
- **IIS logs of every internet-facing server.** The fingerprint part decides whether probing was *targeted* by counting
  how many of your servers a source probed. While only some servers' IIS logs are collected, every scanner looks
  targeted; DEPLOY says to set the tunable `FP_MAX_SERVERS` to 0 (exploit-shaped probes only) until all are in.
- **The name tie.** Each server's IIS name and its Falcon name must resolve to the same lower-case full name. Run both
  (time range last hour, within the budget) and compare:

  ```
  #repo=iis
  | groupBy([host.name])
  | seq_short := lower(host.name)
  | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=false)
  ```

  ```
  #event_simpleName=ProcessRollup2 event_platform=Win ComputerName=/^(web-pilot01|web-pilot02)$/i
  | match(file="aid_master_main.csv", field=aid, include=[MachineDomain], strict=false)
  | seq_host := lower(format("%s.%s", field=[ComputerName, MachineDomain]))
  | groupBy([seq_host])
  ```

  A `host.name` that already contains a dot is used as it is, in lower case (no `full` needed); a short `host.name`
  resolves to its `full` value from the first search. That resolved name must equal the server's `seq_host` from the
  second search. If a short name has no `full`, the names differ, or the Falcon side has no domain, that server's web
  steps won't join: fix the lookup rows before building `AIA-SEQ`.

When you do build it: run every piece as a search first, enable it **last and alone**, within the budget, with the
pilot email action only, and with the pilot filter `| seq_host=/^(web-pilot01\.corp\.example|web-pilot02\.corp\.example)$/`
just before its final `| table(…)` line (`seq_host` is always the lower-case full name; a Falcon host without a known
domain shows as `edr:<name>` and is left out).

## Step 5b: Optional: load the rules with the loader (dry run first)

Instead of typing each saved search, alert and IOA rule into the console, you can load them from the files in
[import/](import/). Read [import/README.md](import/README.md) first: it is the full guide, and it lists the field
shapes still to confirm on your first run.

**The safety model in two lines:** nothing is sent until you add `--apply` (the default is a dry run that only prints
the plan). Everything is created **disabled**, Detect or alert only, and is **never** attached to a prevention policy
or enabled by the loader; turning anything on stays a manual step, one rule at a time, as in step 5.

- **The four starter alerts (LogScale package).** Make your own copy with your values filled in (your IIS filter, the
  header choice from step 4, your pilot server names and the pilot mailbox):

  ```
  python3 -I crowdstrike/import/gen_falcon_import.py --placeholders my_values.json --out ./my-aia-import
  ```

  It refuses to write a copy with a placeholder left in. Import the copy's `logscale_package/` as a package (or create
  each saved search and alert by hand from its file). The alerts arrive **disabled**, each ends with the pilot filter,
  and their only action is the pilot email action. Then check and enable them one at a time, exactly as in step 5.
  **Your own site folders:** the generated `AIA-04` saved search and alert keep only the built-in web-root folders
  (`inetpub`, `wwwroot`, `htdocs`, `webapps`, `www`); the values file does not carry the custom folder from step 4. If a
  pilot site lives elsewhere, edit the `04a` folder list in both the copy's `AIA-04` saved search and alert before
  importing, run the saved search once to confirm a known page write under that folder shows up, or leave `AIA-04`
  disabled for that site.
  **Importing again later:** what a package re-import does to existing alerts, saved searches and actions with the same
  names is not verified. Before importing again, list what already exists (`AIA-` names), note any local changes and
  which alerts are enabled, and check what the import would change; when in doubt, update the existing alert by hand.
- **The custom IOA rules (optional, not needed for the pilot).** The loader `falcon_loader.py` creates one rule group,
  `AIA-IOA-Windows-Detect`, **disabled**, every rule set to **Detect**, assigned to **no** prevention policy (an
  unassigned group has no effect; if the console ever returns the new group enabled, the loader removes it again or
  stops with "NEEDS A PERSON"). Run the dry
  run first, then a read-only `--preflight`, and only then `--apply`. Credentials come from environment variables only
  (an API client made for this, deleted afterwards). The loader keeps a **creation record** on your machine and will
  only list or delete what that record says it created: keep the record, and run the loader from one place at a time.
  Assigning the group to a prevention policy is outside this quickstart (step 6).

Write down what you loaded in your list of what the pilot created ("If something goes wrong").

## Step 6: Tune, then decide

- **Review every alert for a few weeks.** Expect content systems and deployments that write pages, and admin tools
  that touch `web.config`. Exclude them narrowly, **in the new pilot queries only** (for example a folder exclusion in
  `04a`, written and tested as in step 4; when you build `AIA-SEQ` later, add the same exclusion to its page-write test). Never
  add exclusions to existing prevention policies, existing IOA rule groups, other Falcon exclusions, or other rules.
  The [agent tuning guide](../docs/TUNING-WITH-AN-AGENT.md) shows how to do this safely.
- **Widen the scope** (more servers, then the remaining rules) one step at a time, repeating the step 1 checks and the
  capacity check each time.
- **Automated response is outside this quickstart.** That includes custom IOA Kill and Block, Fusion network
  containment, host groups per class, and IP blocks at the firewall. Before considering any, read the
  [response matrix](../docs/RESPONSE-MATRIX.md) (it sets out exactly which actions each asset class can get) and pass
  the tests in [DEPLOY.md](../docs/DEPLOY.md) on a test server. Domain controllers and critical servers (classes A and
  B) are never isolated automatically; a person decides.

## What this pilot can't see

Be honest in your write-up about these limits (all from the repo):

- **The pilot itself prevents or stops nothing.** Your existing Falcon protection keeps working unchanged, but the
  new searches and alerts only report, minutes after the fact; with no AIA IOA rule group deployed, none of this
  pack's inline blocking runs.
- **Falcon has no HTTP data.** Without IIS logs, `AIA-05`, `07`, `09`, `10` and `13` return nothing, and that doesn't
  mean you're safe. IIS data arrives 3 to 10 minutes late.
- **Code that runs inside the web server** (no child process) is invisible to Falcon except the final page write.
  The IIS logs still show the requests that carried it: `AIA-05` can see command-bearing inline code (and goes High
  when another command- or secret-bearing request from the same client to the same server lies within 30 minutes of
  it). But tying those web steps to Falcon's
  evidence on the same server is `AIA-SEQ`'s job, and **the pilot doesn't run `AIA-SEQ`**: it raises no attack-chain
  High, and each starter alert judges its own evidence alone.
- **Commands in request headers** are only visible with IIS custom-field logging (or a firewall IPS signature).
- **`AIA-03e` part 03b** (script content) is **left out of this pilot** whatever your settings (it also needs
  Script-Based Execution Monitoring), so PowerShell key reads that don't show on the command line are missed by the
  starter alert.
- **Many query functions and field names are unverified** in a live tenant (`[ASSUMPTION]` in the files, for example
  `urlDecode()`, `base64Decode()`, `slidingTimeWindow()`, `neighbor()`). Without `urlDecode()`, percent-encoded letters
  evade the web token lists.
- **Large volumes:** several queries sort at most 200 000 events before comparing neighbours; on a busy site, results
  can be cut off (step 5 has the check for `AIA-05`).
- **Decoded pages (`04b`) are left out.** The starter `AIA-04` alert only sees a page the web worker writes itself; a
  shell or tool started by the worker that decodes a page into the site (`certutil -decode`, `FromBase64String`) is
  missed by the pilot alerts.
- **Linux web servers** aren't covered by this release.
- **A watch-only pilot shows alert volume and false positives.** It doesn't prove detection coverage or that any
  response would work.

## If something goes wrong

As you go, **write down everything the pilot creates** (lookup files, saved searches, alerts, the email action, any
collector or collector-configuration addition) and who can undo it. To roll back, disable or delete **only those**:
disabling an alert stops it, and detections already in the console are unaffected. Before deleting a lookup file,
the email action or any collection the pilot added, have its owner confirm that nothing else has started using it
since; if something has, leave it in place and hand it over. Never delete or change a lookup file, saved search,
alert, action, workflow or collector configuration that existed before the pilot and was reused.

Questions, false positives or field-name problems on your version: see
[Testing feedback](../README.md#testing-feedback).
