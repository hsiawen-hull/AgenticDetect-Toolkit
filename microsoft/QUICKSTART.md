# Quickstart: Microsoft Defender XDR and Sentinel

A plain, step-by-step start for defenders running Microsoft Defender XDR and Microsoft Sentinel. It assumes no test
environment: it is written to be safe in production because **nothing is allowed to act** and every step only adds.
For the full detail, see [README.md](README.md), [docs/DEPLOY.md](../docs/DEPLOY.md) and
[docs/PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md).

> **The one rule: don't break anything.** You only **add** logs, watchlists and rules. Never change an existing
> protection policy, device group, automation rule or notification route, and never turn on an automated action while
> you're testing. If a step would change something that already exists, or you can't confirm it's safe, **stop** and
> ask whoever owns it.

## The order at a glance

1. Check what you have. **Stop here if existing automation could act on these alerts.**
2. Get the IIS logs into Sentinel, starting with a few pilot servers.
3. Add the watchlists.
4. Run the rules as searches first.
5. Turn on four Sentinel rules, watch-only, one at a time (the attack-chain rule runs as a search for now).
6. Optional: Defender detections, watch-only.
7. Tune for a few weeks, then decide about automated response.

## Step 1: Check what you have (no changes)

- **Agree a capacity budget first.** Before running **any** query in the workspace (including the checks in this
  guide), agree with the workspace owner how much searching is acceptable, and keep every check to the pilot servers
  and a short time range.
- **Licences:** Defender for Endpoint P2 (or Defender for Servers P2) on the IIS servers, and a Sentinel workspace.
  Sentinel onboarded to the unified Microsoft Defender portal makes notifications simpler.
- **Pilot servers:** pick two or three internet-facing IIS servers that are **not** critical: **class C** (redundant or low-impact
  internet-facing; step 3). Class D means internal non-critical servers, so use it only for an internal IIS server. To list the IIS servers Defender sees (optional; the server owners' own list is fine), run this read-only search in
  Defender **Advanced hunting**, with a short window and only once the capacity budget above is agreed (it may also list developer PCs running IIS: those are never pilot hosts,
  and the pilot filter in step 5 keeps them out):

  ```kusto
  DeviceProcessEvents
  | where Timestamp > ago(1d)
  | where FileName =~ "w3wp.exe"
  | extend AppPool = extract(@'-ap "([^"]+)"', 1, ProcessCommandLine)
  | summarize LastSeen = max(Timestamp), AppPools = make_set(AppPool, 30) by DeviceName, DeviceId
  | join kind=leftouter (DeviceInfo | where Timestamp > ago(1d)
      | summarize arg_max(Timestamp, PublicIP, OSPlatform, MachineGroup) by DeviceId) on DeviceId
  | project DeviceName, PublicIP, OSPlatform, MachineGroup, AppPools, LastSeen
  | order by DeviceName asc
  ```

  **Not Exchange servers:** Exchange runs on IIS and normally starts many programs from the web server, so
  it is noisy for these rules.
- **Reverse proxy or load balancer in front?** Ask the server or network owner whether anything in front of the IIS
  servers (proxy, load balancer, firewall VIP, CDN) rewrites the client address, and list every such address. If your IIS servers are published through a proxy, load balancer or
  firewall VIP that replaces the client address, the web rules see that device's address instead of the attacker's,
  and the rules that work per source (`AIA-05`, `AIA-07`, `AIA-09` and the web steps of `AIA-SEQ`) can't tell clients
  apart. List **every** address the owner confirms as rewriting (internal or public) in `AIA_Allowlist` with `Type`
  `Proxy` (step 3), whatever the query below shows, and treat those per-source rules as limited for that server. The
  query (read-only, once the IIS logs arrive in step 2) only helps discover or corroborate a proxy: one address making
  up most of a server's requests is a strong hint. Logging the original client address elsewhere (for example in `X-Forwarded-For`) doesn't fix
  this by itself: the rules read `c-ip` (`cIP`), so the limit stays until the real client address reaches that field
  or the queries are adapted and tested to use a trusted original-client field:

  ```kusto
  W3CIISLog
  | where TimeGenerated > ago(1d)
  | where tolower(Computer) in ("web-pilot01.corp.example", "web-pilot02.corp.example")   // exactly as Computer shows them
  | extend Src = replace_string(cIP, "::ffff:", "")
  | where Src != "::1" and not(Src startswith "127.")   // leave out the server's own local calls (health checks)
  | summarize Requests = count() by Computer, cIP = Src
  | summarize Total = sum(Requests), arg_max(Requests, cIP) by Computer
  | extend TopSharePercent = round(100.0 * Requests / Total, 1)
  ```

  Loopback (`127.x`, `::1`) is left out: that's the server calling itself, for example a local health check, not a
  proxy. No rows means the names didn't match or no logs arrived: the check is inconclusive, not clear. A high share is a
  strong hint of a proxy, but a low share doesn't clear one (there may be several proxy addresses, or a public one),
  so the owner's answer decides.
- **Your scanners:** note the IP addresses of your vulnerability scanners and any contracted scanning vendor.
- **What already acts on alerts or pages people.** Ask the owner of each to confirm, in writing, that it **cannot act
  on or page for** new alerts and incidents from this pack. Check broad conditions too: rules that match on severity,
  on any new incident, or on all alerts, not only names starting with `AIA-`. Look at:
  - automated investigation and response levels for your server device groups;
  - Defender automatic attack disruption;
  - Sentinel automation rules and playbooks;
  - Defender XDR email notification rules;
  - any ticketing or paging integration.

  **If that can't be confirmed without changing existing configuration, don't create any rules: neither Sentinel
  analytics rules (step 5) nor Defender custom detections (step 6).** You can still add the
  watchlists (step 3), once the workspace owner confirms nothing existing already reads the `AIA_` aliases, and run
  the rules as searches (step 4).
- **Is this pack already here?** If any `AIA-` rules or `AIA_` watchlists already exist in the workspace, stop: change
  that deployment through [DEPLOY.md](../docs/DEPLOY.md) instead of starting a second one.

## Step 2: Get the IIS logs into Sentinel

IIS logs are the only place the attacker's web requests show up: probing of your server, web-shell commands, and
requests that may have reached code inside the web server without starting a program.

1. **Check what's already collected.** If IIS logs or Defender data already reach the workspace, reuse that
   collection and don't create a duplicate.
2. **Agree the budget.** Estimate the extra ingestion and storage with whoever owns the workspace, and have the
   **server owners** confirm that a new data collection rule won't alter existing collection on those servers or add
   unacceptable server or network load. New log data can also feed **existing** analytics rules that already read
   `W3CIISLog` (or the other tables you add), and their alerts can trigger existing automation, tickets or paging: have
   the workspace and incident owners confirm that existing detections and their downstream actions can't act or page
   on the new data. If any of this can't be confirmed, stop here.
3. **Start with the pilot servers only.** If existing collection already delivers the pilot servers' IIS logs to
   `W3CIISLog`, skip this item. Otherwise add the **Windows IIS logs via AMA** data connector with a data collection
   rule that targets just the pilot servers. The logs land in the `W3CIISLog` table. Widen it to other servers later,
   once you've seen the volume.
4. **Logged fields.** Check whether IIS on the pilot servers already logs `cs-host`, `cs(User-Agent)`, `cs-uri-query`,
   `sc-substatus` and `time-taken`. If it does, nothing to change. If not, **don't change it as part of this
   quickstart**: adding the fields is a separate change for the server owner to approve through the normal change
   process (it adds disk and ingestion use). Until then, a missing field is a blind spot: without `cs-uri-query`,
   `AIA-05` and the web steps of `AIA-SEQ` can't see web-shell commands at all, so keep those rules as searches.
5. **Endpoint data.** If the **Microsoft Defender XDR** connector is already connected, **reuse it unchanged**. If it
   isn't, **connecting it is outside this quickstart**: it starts syncing all existing Defender incidents into
   Sentinel, which can set off existing automation, tickets or pages. That's a separate change for the connector and
   incident owners to plan. Until then, use the Defender detections in step 6 for the endpoint side. Several rules also read the
   Defender tables `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceEvents`, `DeviceNetworkEvents`, `DeviceInfo` and
   `DeviceFileCertificateInfo`, so the main pilot rules need them streamed too. `AIA-SEQ` can also use `SecurityEvent`
   (logon failures) and `CommonSecurityLog` (firewall), and reads `SecurityAlert`: **all three tables must exist in the
   workspace**, or its query fails,
   so if any of them is missing, skip `AIA-SEQ` entirely (its search fails too) until they exist. **If the
   `Device*` tables aren't streamed, skip the Sentinel rules that read them** (`AIA-03a`, `AIA-03e` and `AIA-04a` in
   step 5, and the `AIA-SEQ` search) and use the Defender detections in step 6 instead. Of the four starter rules, only
   `AIA-05` then stays in step 5; apply the same rule when choosing which searches to run in step 4. That costs ingestion; if it isn't in the budget, the endpoint rules can
   run in Defender instead (step 6).
6. **Check the tables exist and data is arriving.** First, without running any query, open the workspace's
   **Tables** list (Log Analytics workspace → Tables) and confirm each table the chosen rules read is there:
   `W3CIISLog`, `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceEvents`, `DeviceNetworkEvents`, `DeviceInfo`,
   `DeviceFileCertificateInfo`, `SecurityAlert`, and for `AIA-SEQ` also `SecurityEvent` and `CommonSecurityLog`. Then
   check fresh data **for the pilot servers only**, within the agreed budget:

   ```kusto
   W3CIISLog
   | where TimeGenerated > ago(1h)
   | where tolower(Computer) in ("web-pilot01.corp.example", "web-pilot02.corp.example")
   | summarize Rows = count(), Latest = max(TimeGenerated) by Computer
   ```

   ```kusto
   DeviceProcessEvents
   | where TimeGenerated > ago(1h)
   | where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")
   | summarize Rows = count(), Latest = max(TimeGenerated) by DeviceName
   ```

   No rows means the names didn't match or the data isn't arriving: check with the server or connector owner. Quiet
   tables (certificate info, logon failures, firewall) don't need recent rows; they only need to exist.

   **If the `Device*` tables aren't streamed** (an `AIA-05`-only Sentinel pilot), check only `W3CIISLog` here, and
   verify server names in `W3CIISLog` only. Run the endpoint checks (the `DeviceProcessEvents` and `DeviceInfo`
   queries in this guide) in Defender Advanced hunting instead, and only if you use the optional Defender detections
   in step 6.

## Step 3: Add the watchlists

**First, have the workspace owner confirm** that no existing rule, saved query, workbook, playbook or other automation
already reads any of the `AIA_` aliases below. Creating a list under a name something already reads would change what
that something does. If it can't be confirmed, stop.

A watchlist is a small table Sentinel's rules can read. You create each one by **uploading a CSV file**. The
templates are in [sentinel/](sentinel/).

**Why edit the files first?** Their rows are fictional examples, and the rules treat every row as real. The rules use
these lists to know how critical each server is, which addresses are your own scanners, and what mode the pack is in.

| File | What to put in it | Why it matters |
|---|---|---|
| `watchlist_AIA_Config.csv` | Nothing to change: it ships with `Mode = Audit` | `Mode` labels the rollout stage in every alert and is checked by the optional playbook. It is **not** an off switch: safety comes from leaving every response action off and from the step 1 checks |
| `watchlist_AIA_AssetClass.csv` | Delete the example rows. Add your pilot servers, domain controllers, scanners and management servers (columns below) | The class decides the response later. Unlisted servers are treated as critical (class B), and scanners and management servers listed with their role don't set off the network-recon rules |
| `watchlist_AIA_Allowlist.csv` | Delete the example rows. Add your scanners (columns below) | Otherwise every scan you run sets off the probing rules |
| `watchlist_AIA_TI.csv` | Optional: delete the example row, or skip this file | Your own threat-intel addresses. Rule `AIA-11` reads it and two more lists (`ARTEX_AI`, `NemesIIS_IOC`, see [sentinel/README.md](sentinel/README.md)); leave `AIA-11` off unless all three exist and its search runs |
| `watchlist_AIA_Released.csv` | Skip for now | Only needed for the optional firewall-block playbook |

**Asset classes:**
- **A:** identity and core (domain controllers, AD FS).
- **B:** critical single-instance services (student information system, ERP, payments, a single-box main site).
- **C:** redundant or low-impact internet-facing servers.
- **D:** internal non-critical servers.
- **E:** endpoints.

Example rows for `watchlist_AIA_AssetClass.csv` (columns `Host,IP,Class,Owner,Role,Notes`). Use each server's **full
name** (`web-pilot01.corp.example`): the attack-chain rule uses it to tie IIS logs and endpoint events to the same
server. Most other rules, including the starter rules, look classes and allowlist entries up by **short name** (the
part before the first dot), so make sure no two servers in your estate share a short name. If some do, leave the
rules that cover them as searches until that's resolved.

```csv
Host,IP,Class,Owner,Role,Notes
web-pilot01.corp.example,203.0.113.25,C,Web team,,Pilot server
dc01.corp.example,10.0.0.10,A,Identity team,dc,Domain controller
vulnscan01.corp.example,10.0.5.20,D,Security team,scanner,Vulnerability scanner
```

Example rows for `watchlist_AIA_Allowlist.csv` (columns `Value,Type,Owner,Reason,Expires`). **`Type` must be `IP`
or `CIDR`** for scanner addresses, or the row is ignored:

```csv
Value,Type,Owner,Reason,Expires
198.51.100.7,IP,Security team,Our vulnerability scanner,
192.0.2.0/28,CIDR,Security team,Contracted scanning vendor,2027-06-30
```

(These use documentation addresses; put your own in.)

**To upload one:** Microsoft Sentinel → **Configuration → Watchlist → + New**, then:

1. **Name** and **Alias**: exactly `AIA_Config`, `AIA_AssetClass`, `AIA_Allowlist` or `AIA_TI`. The rules find the
   list by its alias, so a typo means the rule silently finds nothing.
2. **Source:** local file, CSV with a header, **0** lines before the header row.
3. **SearchKey:**

   | Watchlist | SearchKey |
   |---|---|
   | `AIA_Config` | `Key` |
   | `AIA_AssetClass` | `Class` |
   | `AIA_Allowlist` | `Value` |
   | `AIA_TI` | `ip` |

4. **Review + create.**
5. **Wait until it's ready.** A watchlist that was just created, deleted or uploaded again can return **no rows** for
   a few minutes. While it does, it has no columns either, so any rule that reads it fails with an error such as
   "Failed to resolve scalar expression named 'Class'", instead of falling back to a default. So:
   - Every list the rules read needs **at least one data row**. A list you don't use yet (for example `AIA_TI`) is
     better not created at all than created empty; skip the rules that need it.
   - Before enabling any rule, check that each list returns the number of rows you uploaded:

     ```kusto
     _GetWatchlist('AIA_AssetClass') | count
     ```

   - These are the pilot's **own** lists and rules, created in this guide, so changing them doesn't touch anything
     that existed before. To delete or re-upload one of these lists later, **disable the pilot rules that read it
     first**, then check the row count again **and** that the rows match the new file (the
     checks below show the actual values), and re-enable them only once both are right. If the list is being removed
     for good, leave those rules disabled. When editing rows with **Update watchlist**, never delete the last row.

**Check each one** in the workspace's Logs (see step 4), running each query on its own:

```kusto
_GetWatchlist('AIA_Config')
```

```kusto
_GetWatchlist('AIA_AssetClass') | project Host, IP, Class, Owner, Role
```

```kusto
_GetWatchlist('AIA_Allowlist') | project Value, Type
```

Check every row: each server under the right class and role, and every scanner listed with `Type` `IP` or `CIDR`.
If you uploaded `AIA_TI`, check it the same way.

- No rows right after creating it: wait a few minutes and run it again.
- Still no rows: check the list in **Configuration → Watchlist**. If it's there with rows, the alias in your query or
  the upload doesn't match exactly. If it's there but empty, the upload had no data rows.

To change rows later, open the watchlist and choose **Update watchlist** to edit, add or delete individual rows.
Keep your CSV as the master copy and change it in step: if you ever re-upload, the file must contain **every**
current row, not just the new ones, or classes and scanner entries disappear. Check the rows afterwards (as above).

## Step 4: Run the rules as searches first

**Search only the five rules this guide covers** (the four starter rules in step 5 plus `AIA-SEQ`); other rules need
their own documented and tested pilot scope first (see step 5). **Add the same final pilot filter you'll use in step 5** (inputs stay unfiltered), so the results show the pilot
rule's likely volume. For `AIA-SEQ`, which runs only as a search for now, review the results of each search run by
hand (see step 5). **Fill in the placeholders first** (see "Placeholders first" in step 5), with the same values you'll use in the
enabled rule, so the search tests the same thing. Only search with rules whose prerequisites you have: their tables (step 2) and their watchlists (step 3; for
example `AIA-11` also needs `AIA_TI`, `ARTEX_AI` and `NemesIIS_IOC`). Each Sentinel rule file in
[sentinel/rules/](sentinel/rules/) is YAML with a `query: |-` line. The KQL is the **indented block below that line**:
copy every indented line, without `query: |-` itself, and stop at the next line that isn't indented (the next
setting, such as `entityMappings:`). Run it in the workspace's **Logs**: in the Azure portal, open your **Log
Analytics workspace → Logs** (this works whether or not Sentinel is onboarded to the unified Defender portal, where the
Sentinel menu has no Logs page). In a unified-portal tenant, Defender **Advanced hunting** can also run these
queries (`TimeGenerated` on `Device*` tables has been seen to work there), but check first: run
`DeviceInfo | where TimeGenerated > ago(1h) | take 1`, and if it errors, use the Azure portal route. In Advanced hunting
a **blank line ends the query**, so remove blank lines from a copied query or it can silently run only in part.

- **Before the first search,** get the workspace owner's agreement on a capacity budget
  ([PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md) step 2). Run one query at a time, at a quiet time, and note how
  long it takes.
- **Search the way the rule will run:** set the time range to the rule's own lookback from the file (`queryPeriod`:
  1 day for `AIA-05`, 26 hours for `AIA-SEQ`). A scheduled rule only sees data inside its lookback, even where its
  query asks for more, so a longer search would show results the rule can never produce. Don't widen the inputs or filter them to the pilot servers: the rule needs all of them to judge
  correctly. Run `AIA-SEQ` last, and only if the owner agrees its cost.
- A query that fails tells you about a field-name or syntax difference on your tenant. Report it (see the end of this
  guide) and **don't enable that rule** until it runs.
- The results show how noisy the rule would be.

## Step 5: Turn on four Sentinel rules, watch-only, one at a time

> **Known limit in v0.1.0-test: Sentinel's 10,000-character query limit.** Sentinel analytics rules accept at most
> 10,000 characters of query. `AIA-SEQ` (the attack-chain rule) and `AIA-14` are longer than that **even without their
> comments**, so they **can't be created as analytics rules yet**: run them only as searches (step 4) until a fix
> release splits them. `AIA-05`, `AIA-03b` and `AIA-07` fit only once you **delete the lines that start with `//`**
> (comment lines) from the copied query; deleting comment lines doesn't change what the rule does. Your filled-in
> placeholders and the pilot filter also count, so check the **final** query's length before saving it (the rule
> wizard refuses anything over the limit); if it's still too long, leave that rule as a search.

Start with the four that matter most and are quietest:

| Rule | Rule kind | What it catches |
|---|---|---|
| `AIA-03a_MachineKeyExtraction_Process` | NRT | Proven theft of the ASP.NET machine key |
| `AIA-03e_MachineKeyExpression_Process` | NRT | Possible key theft through PowerShell (alert only) |
| `AIA-04a_WebWorkerWritesScriptPage` | NRT | The web server writing a new page into the site |
| `AIA-05_HeaderOrParamWebShell` | Scheduled (every 10 min, 1-day lookback) | Web-shell commands passed in the URL (commands hidden in request headers need a log source that records headers, such as a WAF) |

The attack-chain rule `AIA-SEQ_HostSequence` (three different attack steps on one server within an hour) is the
pack's most important rule, but see the known limit above: **v0.1.0-test has no supported way to run it
continuously in Sentinel.** As a search, its query only reports chains whose evidence arrived in roughly the last 15
minutes (it was written to run every 15 minutes), so an occasional search is a spot check, not coverage. Treat the
attack chain as a **known gap** in this pilot until the fix release. (Defender's endpoint-only `AIA-SEQ` is outside
this quickstart.)

How:
- **NRT rules:** Analytics → Create → **NRT query rule**.
- **Scheduled rules:** Analytics → Create → **Scheduled query rule**, using the frequency and lookback from the file.
- **Placeholders first.** To see which folders your pilot servers' web server writes pages into (candidates for
  `__AIA_WEBROOT_n__`), run this read-only
  search in Defender Advanced hunting:

  ```kusto
  DeviceFileEvents
  | where Timestamp > ago(7d)
  | where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")
  | where InitiatingProcessFileName =~ "w3wp.exe"
  | where FileName matches regex @"(?i)\.(aspx|ashx|asmx|asax|ascx|cshtml|vbhtml|php|jsp)$"
  | where FolderPath !has @"\Temporary ASP.NET Files\"
  | summarize Writes = count(), Files = dcount(FileName), Example = take_any(FileName), LastWrite = max(Timestamp)
      by DeviceName, FolderPath
  | order by Writes desc
  | take 200
  ```

  A folder with regular page writes is either a CMS doing its job (note it; CMS exclusions wait for the fix release)
  or something to investigate. Don't exclude a folder just because it appears here.
  Rule queries contain placeholders such as `__AIA_WEBROOT_1__` (extra site-root folders) or
  `__AIA_EXCLUDE_CMS_FOLDER_1__` (folders a CMS legitimately writes pages into); `AIA-04a` and `AIA-SEQ` use them; the rule file's header explains each one. Fill them in with your
  own values: if your pilot servers' site roots aren't the default `inetpub` paths, `AIA-04a` silently misses page
  writes there.

  **Leave `__AIA_EXCLUDE_CMS_FOLDER_n__` as it is for now** (unused, it matches nothing): the rule matches it by whole
  words rather than by an exact folder, so an exclusion could also silence alerts in other folders. A fix release will
  change that; until then, accept the CMS's alerts and review them. For a web root, write every backslash twice, and the regular expression also needs every
  **regex special character** in the path escaped with a backslash (`.` `(` `)` `[` `]` `+` `$` `^` and so on), on top
  of the doubled backslashes, and it must be tested against the intended folder and a neighbouring one. Even with
  the web root added, one part of `AIA-04a` may still miss some page writes in a custom site root until the fix
  release: treat `AIA-04a`'s coverage of custom roots as partial. A site root `D:\Sites\Portal\` becomes
  `D:\\Sites\\Portal\\` in place of `__AIA_WEBROOT_1__`. Check it with a search before enabling the rule:

  ```kusto
  DeviceFileEvents
  | where TimeGenerated > ago(1d)
  | where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")   // pilot servers
  | where FolderPath matches regex @"(?i)D:\\Sites\\Portal\\"
  | take 10
  ```

  It should return files you know are in that site. If you can't confirm the right values, leave the rule as a
  search. An unused placeholder can stay as it is: it matches nothing.
- **Either kind:** reproduce **every** setting in the file, not just the query: severity, entity mapping, custom
  details (for example `AIA-SEQ`'s `HostKey`), alert details such as the dynamic alert title and event grouping
  (alert per result). **One exception for the pilot: incident settings.** Set incident creation so each pilot alert
  makes its **own** incident (alert grouping off). That reduces, but doesn't rule out, a pilot alert joining an existing
  incident: Defender XDR also correlates alerts into incidents on its own. So before enabling each rule, the incident
  owner must confirm that incident correlation and any automation or notification on incidents can't act or page
  because of a pilot alert; otherwise leave the rule as a search. For the pilot, **create the rules by hand** in the wizard. An
  ARM import can update an existing rule if a resource ID matches, so only use it after checking that every resource
  ID in the template is new. Check the settings in the wizard before enabling each rule.

Keep it bounded:
- **Pilot servers only.** While piloting, add a final line to the query that keeps only alerts for your pilot
  servers. Put it **at the very end**, after every join and calculation, so the rule still sees all the evidence it
  needs. Use the filter for that rule:

  | Rule | Add at the very end |
  |---|---|
  | `AIA-03a`, `AIA-03e`, `AIA-04a` | `\| where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")` |
  | `AIA-05` | `\| where HostKey in ("web-pilot01", "web-pilot02")` (this rule outputs the short name; first check that each pilot short name is unique across your estate, or leave the rule as a search) |
  | `AIA-SEQ` | `\| where tolower(HostKey) in ("web-pilot01.corp.example", "web-pilot02.corp.example")` (a host the rule couldn't resolve shows as `edr:<name>`; it can't be joined with its web evidence, and this filter leaves it out on purpose) |

  Use your own server names. Attacks may never have happened on your pilot servers, so check the **names**, not the
  detections: confirm each pilot server appears under exactly that name in the table the rule reads, for example

  ```kusto
  DeviceInfo | where TimeGenerated > ago(1h)
  | where tolower(tostring(split(DeviceName, ".")[0])) in ("web-pilot01", "web-pilot02")   // pilot short names
  | distinct DeviceName
  ```

  ```kusto
  W3CIISLog | where TimeGenerated > ago(1h)
  | where tolower(tostring(split(Computer, ".")[0])) in ("web-pilot01", "web-pilot02")   // pilot short names
  | distinct Computer
  ```

  (`AIA-05` compares the short name, the part before the first dot). If a pilot server doesn't appear, or appears
  under an unexpected name, fix the filter or leave the rule as a search.
- **Check `AIA-SEQ` can tie each pilot server's IIS logs to its endpoint data** before trusting its search results. It does this by
  full name; an IIS log that only carries a short name resolves only when exactly one known full name has that short
  name. This read-only check shows how each server's IIS logs will resolve:

  ```kusto
  let Known = union
      (_GetWatchlist('AIA_AssetClass') | project Name = tolower(tostring(Host))),
      (DeviceInfo | where TimeGenerated > ago(26h) | project Name = tolower(DeviceName))
    | where Name contains "." | distinct Name | extend Short = tostring(split(Name, ".")[0])
    | summarize Candidates = make_set(Name) by Short;
  W3CIISLog
  | where TimeGenerated > ago(1d)
  | where tolower(tostring(split(Computer, ".")[0])) in ("web-pilot01", "web-pilot02")   // pilot servers' short names
  | distinct Computer
  | extend Name = tolower(Computer), Short = tolower(tostring(split(Computer, ".")[0]))
  | join kind=leftouter Known on Short
  | extend ResolvesTo = iff(Name contains ".", Name,
                            iff(array_length(Candidates) == 1, tostring(Candidates[0]), "UNRESOLVED"))
  | project Computer, ResolvesTo, Candidates
  ```

  The `DeviceInfo` part reads all devices (to find any other full name sharing a pilot server's short name), so count
  it in the budget. It uses 26 hours of `DeviceInfo` because that's all a scheduled rule with a 26-hour lookback can see, even though
  the rule's query asks for more. Every pilot server must show `ResolvesTo` = its full name (the same name as `DeviceName` in Defender). If one shows
  `UNRESOLVED` or a different name, fix its full name in `AIA_AssetClass` or leave `AIA-SEQ` disabled.
- **Agree a combined budget.** The pilot filter only limits which alerts come out; every rule still reads all the data
  it needs on every run. Before enabling each rule, the workspace owner should approve the **combined** recurring
  load of all enabled rules and keep an eye on it. If the budget would be exceeded, leave the rule as a search.
- **Enable one rule at a time** and watch its run time before adding the next. (`AIA-SEQ`, the heaviest, stays a
  search for now; see the known limit above.)
- **No automation rules and no playbook** yet. **Don't change existing notification rules.** Review the pilot's alerts
  in the portal: the **alerts** queue by alert name (starting `AIA-`), and each alert's incident, since an alert can be
  correlated into an incident with a different title, or use a notification route that step 1
  confirmed reaches only the pilot team.
- **The remaining rules are outside this quickstart.** Add one only when it has its own documented, tested pilot
  filter (on the host column that rule outputs, checked as above), its own automation, notification and incident
  review (step 1), and its own place in the capacity budget. Some rules look at network traffic rather than one
  server, and a host filter may not bound them; those stay as searches until a pilot scope is worked out for them.

## Step 6: Optional: Defender detections, watch-only

**Only if the step 1 checks passed** for Defender alerts and incidents. If they didn't, skip this step: a Defender
detection's alerts can set off the same automation and paging as any other.

If the `Device*` tables already stream into Sentinel, the Sentinel rules above already watch the endpoint, and you
can **skip this step** for the pilot.

Otherwise, in the Defender portal: **Hunting → Advanced hunting**. From
[defender/aia_custom_detections.kql](defender/aia_custom_detections.kql), take only **AIA-03, AIA-03e and AIA-04a**.
For each one:

1. **Read its header** (the comment block above `// QUERY:`). It gives the frequency, severity, entities, alert title
   and placeholders. All three of these detections are **Continuous (NRT)**; use whatever frequency the header states,
   and count its recurring load in the budget.
2. **Fill in its placeholders**, so you test the query you'll enable:
   - web-root folders (for example `AIA-04a`), written as described in step 5. **Leave the CMS / approved-writer
     exclusion placeholders unchanged**, as in step 5;
   - `__aia_allow_host_n__`: Defender can't read Sentinel watchlists, so the `Host` entries of your `AIA_Allowlist`
     are typed in here, as **lower-case short names** (`cms01`, not `CMS01.corp.example`). Leave an unused one as it
     is (it matches nothing). Without them, hosts you allowlisted in Sentinel still alert in Defender. If your pilot servers' site roots aren't the default
   `inetpub` paths, add them, or the rule silently misses page writes there.
3. **Copy only the query body**: the lines after `// QUERY:` up to the blank line before the next `// ---- RULE`
   marker. Don't paste the header.
4. **Add the final pilot filter** on `DeviceName` (full names, as in step 5) and run it. If it fails, skip that
   detection and report it.
5. **Create detection rule** with the header's settings and **no response actions ticked** (no isolate, no collect
   package, no quarantine). Create **one alert-only rule per detection**; leave out the class instances and the
   `-ACT-` action copies the file describes, which come later with DEPLOY's tests.

Don't move devices into new device groups: that can change their protection and automation settings.

## Step 7: Tune, then decide

- **Review every alert for a few weeks.** Expect apps that start other programs (PDF and report generators,
  diagnostic pages) and content systems that write pages. Exclude them narrowly, **in the new
  pilot rules only**, and not through the CMS-folder exclusion placeholders until the fix release changes how they
  match. Never add exclusions to existing Defender policies, AV/ASR exclusions, device groups or other
  rules. The [agent tuning guide](../docs/TUNING-WITH-AN-AGENT.md) shows how to do this safely.
- **Widen the scope** (more servers, then the remaining rules) one step at a time, repeating the step 1 checks and
  the capacity check each time.
- **Automated response is outside this quickstart.** Before considering any, read the
  [response matrix](../docs/RESPONSE-MATRIX.md) (it sets out exactly which actions each asset class can get) and pass
  the tests in [DEPLOY.md](../docs/DEPLOY.md) on a test server. Domain controllers and critical servers are never
  isolated automatically; a person decides.

## If something goes wrong

As you go, **write down everything the pilot creates** (rules, watchlists, data collection rules, connectors) and who
can undo it. To roll back, disable or delete **only those**. Never delete or change a data collection rule, connector
or watchlist that existed before the pilot and was reused.

Questions, false positives or field-name problems on your version: see
[Testing feedback](../README.md#testing-feedback).
