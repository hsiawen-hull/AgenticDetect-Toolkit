# Quickstart: Microsoft Defender XDR and Sentinel

A plain, step-by-step start for defenders running Microsoft Defender XDR and Microsoft Sentinel. It assumes no test
environment: it is written to be safe in production because **nothing is allowed to act** and every step only adds.
For the full detail, see [README.md](README.md), [docs/DEPLOY.md](../docs/DEPLOY.md) and
[docs/PRODUCTION-PILOT.md](../docs/PRODUCTION-PILOT.md).
For what each rule means when it fires, see [docs/RULES-GUIDE.md](../docs/RULES-GUIDE.md). Rule IDs start with **AIA**, short for **AI-agent attack** (an intrusion run by an AI agent rather than a person).

> **The one rule: don't break anything.** You only **add** logs, watchlists and rules. Never change an existing
> protection policy, device group, automation rule or notification route, and never turn on an automated action while
> you're testing. If a step would change something that already exists, or you can't confirm it's safe, **stop** and
> ask whoever owns it.

## The order at a glance

1. Check what you have. **Stop here if existing automation could act on these alerts.**
2. Get the IIS logs into Sentinel, starting with a few pilot servers.
3. Add the watchlists.
4. Add the saved functions, then run the rules as searches first.
5. Import five Sentinel rules (they arrive disabled) and turn them on watch-only, one at a time, the attack-chain rule
   last.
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
- **Is this pack already here?** If any `AIA-` rules, `AIA_` watchlists or saved functions whose names start with
  `AIA_` (workspace **Logs → Functions**) already exist in the workspace, stop: change that deployment through
  [DEPLOY.md](../docs/DEPLOY.md) instead of starting a second one.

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
   step 5, and `AIA-SEQ`) and use the Defender detections in step 6 instead. Of the five starter rules, only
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
| `watchlist_AIA_TI.csv` | Optional: delete the example row, or skip this file | Your own threat-intel addresses. Rule `AIA-11` reads it and two more lists (`ARTEX_AI`, `NemesIIS_IOC`, see "Optional: the feed lists" below); leave `AIA-11` off unless all three exist and its search runs |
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
   a few minutes. The rules no longer fail when that happens (since v0.1.1-test they read the columns of the `AIA_` lists
   through `column_ifexists()`), but they quietly fall back to defaults: every server counts as class B, the allowlist
   suppresses nothing (so your scanners raise alerts) and the mode reads as `Audit`. So:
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

**Optional: the feed lists (`ARTEX_AI`, `NemesIIS_IOC`).** Only rule `AIA-11` reads them, and `AIA-11` is outside this
quickstart (step 5), so you can skip this. **If watchlists with these aliases already exist** in the workspace (existing
ARTEX or NemesIIS hunts use the same aliases), reuse them as they are: don't create, replace or re-upload them, since
that changes what those hunts see. If they don't exist and you want them, build them on an analyst workstation (not on
a server) with [analyzer/build_feed_lists.py](../analyzer/build_feed_lists.py). It downloads the public ARTEX and
NemesIIS feeds and writes `ARTEX_AI.csv` and `NemesIIS_IOC.csv` into a new dated folder under `--out`. Give it a file
of **your own public networks** with `--exclude` (one address or range per line), so a bad feed can never put your own
addresses on a list:

```
python3 -I analyzer/build_feed_lists.py --out ./feed-lists --exclude my_public_networks.txt
```

It never writes an empty list. Upload **only the file for an alias that didn't already exist** (as above, with Name and
Alias exactly `ARTEX_AI` or `NemesIIS_IOC` and SearchKey `ip`), and rebuild and re-upload only those lists, the ones
you created, regularly (for example weekly). Leave a list that existed before untouched. `AIA-11` reads these two lists through `column_ifexists()` too, so an
empty or just-uploaded list doesn't break it, but it can't match anything until the list returns its rows: check each
does before relying on `AIA-11`. The Sentinel lists hold single addresses only (the script leaves network ranges out
and says how many). A match is a lead to investigate, not
proof.

## Step 4: Add the saved functions, then run the rules as searches first

### 4a. Add the saved functions (only if you'll use `AIA-SEQ`)

`AIA-SEQ` (the attack-chain rule) calls seven **saved workspace functions** (named `AIA_IdentityMap`, `AIA_NetRecon`
and `AIA_SEQ_...`; source in [sentinel/functions/](sentinel/functions/)). They keep the rule under Sentinel's query
size limit. **Deploy them before you search with or import `AIA-SEQ`**: without them its search fails and its import is
refused. A function does nothing on its own: it only runs when a search or rule calls it. If you skip `AIA-SEQ` (for
example because step 2 says so), skip this part.

1. **Check first:** step 1 confirmed that no saved function named `AIA_...` exists. The template saves each function
   under a resource name equal to its function name (`AIA_IdentityMap`, `AIA_NetRecon`, `AIA_SEQ_ProcSteps`,
   `AIA_SEQ_FileSteps`, `AIA_SEQ_WebStepsAll`, `AIA_SEQ_FpSteps`, `AIA_SEQ_ImpairHost`), and deploying it **replaces**
   any saved search or function already stored under that resource name, even one shown under a different display
   name. So also look each of the seven names up directly (read-only; one request per name, so nothing can be missed
   on a later page of a list):

   ```
   for n in AIA_IdentityMap AIA_NetRecon AIA_SEQ_ProcSteps AIA_SEQ_FileSteps AIA_SEQ_WebStepsAll AIA_SEQ_FpSteps AIA_SEQ_ImpairHost; do
     echo "== $n"
     az rest --method get --url "https://management.azure.com/subscriptions/<subscription id>/resourceGroups/<resource group>/providers/Microsoft.OperationalInsights/workspaces/<workspace name>/savedSearches/$n?api-version=2020-08-01" --query "properties.displayName" -o tsv
   done
   ```

   Every name must answer with a **Not Found** error. If any name returns a result (it exists) or a different error
   (for example no permission), stop.
2. **Fill the web-root placeholders first, if you need them** (see "Placeholders" in step 5): three of the functions
   carry `__AIA_WEBROOT_n__`, and `AIA_SEQ_FileSteps` carries `__AIA_EXCLUDE_CMS_FOLDER_n__`. If your pilot servers'
   sites live under the default `inetpub` folders and you have no CMS exclusion yet, deploy them as shipped.
3. **Deploy** [sentinel/import/functions/AIA_all_functions.json](sentinel/import/functions/AIA_all_functions.json),
   which holds all seven in the right order. If you filled placeholders (below), deploy **your generated**
   `<out>/functions/AIA_all_functions.json` instead: the shipped file still has the placeholders. In the Azure portal: **Deploy a custom template → Build your own template
   in the editor → Load file**, choose the **resource group of the Sentinel workspace**, and set `workspace` to the
   workspace name. Or with the Azure CLI:

   ```
   az deployment group create --subscription <subscription id> -g <resource group> --template-file AIA_all_functions.json --parameters workspace=<workspace name>
   ```

   Use the same subscription, resource group and workspace as in the check above (in the portal, check the
   subscription shown on the deployment page too).

   Keep the default deployment mode (**Incremental**, which only adds or updates the resources in the template).
   **Never choose Complete mode**: it deletes every other resource in the resource group that isn't in the template.
4. **Check** in the workspace's **Logs → Functions** that the seven `AIA_` functions are listed, and, if you filled
   placeholders, open the functions that carry them and check your values are in.

To fill placeholders in the functions, change them in a copy of [sentinel/functions/](sentinel/functions/) and
generate your own template with the import generator (step 5, "Your own import files"); redeploying a function with
the same name updates it in place. Write down the functions in your list of what the pilot created ("If something goes
wrong").

### 4b. Run the rules as searches

**Search only the five rules this guide covers** (the five starter rules in step 5); other rules need their own
documented and tested pilot scope first (see step 5). **Add the same final pilot filter you'll use in step 5** (inputs
stay unfiltered), so the results show the pilot rule's likely volume. **Fill in the placeholders first** (see
"Placeholders" in step 5), with the same values you'll use in the enabled rule (for `AIA-SEQ`, in its functions), so
the search tests the same thing. Only search with rules whose prerequisites you have: their tables (step 2) and their watchlists (step 3; for
example `AIA-11` also needs `AIA_TI`, `ARTEX_AI` and `NemesIIS_IOC`). Each Sentinel rule file in
[sentinel/rules/](sentinel/rules/) is YAML with a `query: |-` line. The KQL is the **indented block below that line**:
copy every indented line, without `query: |-` itself, and stop at the next line that isn't indented (the next
setting, such as `entityMappings:`). Run it in the workspace's **Logs**: in the Azure portal, open your **Log
Analytics workspace → Logs** (this works whether or not Sentinel is onboarded to the unified Defender portal, where the
Sentinel menu has no Logs page). In a unified-portal tenant, Defender **Advanced hunting** can also run these
queries (`TimeGenerated` on `Device*` tables has been seen to work there), but check first: run
`DeviceInfo | where TimeGenerated > ago(1h) | take 1`, and if it errors, use the Azure portal route. In Advanced hunting
a **blank line ends the query**, so remove blank lines from a copied query or it can silently run only in part. Run
the `AIA-SEQ` search in the **Log Analytics workspace → Logs**, where its saved functions live.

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

## Step 5: Import five Sentinel rules and turn them on watch-only, one at a time

### 5a. The five starter rules

Start with the five that matter most. Turn `AIA-SEQ` on **last**: it is the heaviest.

| Rule | Rule kind | What it catches |
|---|---|---|
| `AIA-03a_MachineKeyExtraction_Process` | NRT | Proven theft of the ASP.NET machine key |
| `AIA-03e_MachineKeyExpression_Process` | NRT | Possible key theft through PowerShell (alert only) |
| `AIA-04a_WebWorkerWritesScriptPage` | NRT | The web server writing a new page into the site |
| `AIA-05_HeaderOrParamWebShell` | Scheduled (every 10 min, 1-day lookback) | Web-shell commands passed in the URL (commands hidden in request headers need a log source that records headers, such as a WAF) |
| `AIA-SEQ_HostSequence` | Scheduled (every 15 min, 26-hour lookback) | The attack chain: three different attack steps on one server within an hour, at least one seen by Defender. The pack's most important rule. **Needs the saved functions from step 4a** and all the tables listed in step 2 |

(Defender's endpoint-only `AIA-SEQ` is outside this quickstart.)

**Query size.** Sentinel accepts at most 10,000 characters of analytics-rule query. Every shipped rule fits as it is:
there is nothing to delete or shorten. Your filled-in placeholders and the pilot filter add characters, so if you add
them, check the final length: the import generator (5d) refuses and reports a rule that goes over, and the rule wizard
refuses to save it. If a rule is still too long, leave it as a search.

### 5b. Placeholders

To see which folders your pilot servers' web server writes pages into (candidates for `__AIA_WEBROOT_n__` and
`__AIA_EXCLUDE_CMS_FOLDER_n__`), run this read-only search in Defender Advanced hunting:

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

A folder with regular page writes is either a CMS doing its job (a candidate for a CMS exclusion, below) or something
to investigate. Don't exclude a folder just because it appears here.

Rule queries contain placeholders such as `__AIA_WEBROOT_1__` (extra site-root folders) or
`__AIA_EXCLUDE_CMS_FOLDER_1__` (folders a CMS legitimately writes pages into). Of the five rules, `AIA-04a` has them in
its query, and `AIA-SEQ` has them in its saved functions (`__AIA_WEBROOT_n__` in `AIA_SEQ_ProcSteps`,
`AIA_SEQ_FileSteps` and `AIA_SEQ_WebStepsAll`; the CMS folder in `AIA_SEQ_FileSteps`). The rule and function files'
headers explain each one. An unused placeholder can stay as it is: it matches nothing.

- **Web roots (`__AIA_WEBROOT_n__`).** If your pilot servers' site roots aren't the default `inetpub` paths, add them,
  or `AIA-04a` and `AIA-SEQ` silently miss page writes there. Put the same value in the rule and in the three functions.
  The value is a regular expression: write every backslash twice, and also escape every **regex special character** in
  the path with a backslash (`.` `(` `)` `[` `]` `+` `$` `^` and so on). A site root `D:\Sites\Portal\` becomes
  `D:\\Sites\\Portal\\` in place of `__AIA_WEBROOT_1__`. Test it against the intended folder and a neighbouring one
  with a search before enabling the rule:

  ```kusto
  DeviceFileEvents
  | where TimeGenerated > ago(1d)
  | where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")   // pilot servers
  | where FolderPath matches regex @"(?i)D:\\Sites\\Portal\\"
  | take 10
  ```

  It should return files you know are in that site, and nothing from a neighbouring folder.
- **CMS folders (`__AIA_EXCLUDE_CMS_FOLDER_n__`).** Optional: you can also leave them as they are and review the CMS's
  alerts. The value is the CMS folder's **full path**, written normally (single backslashes, not a regular
  expression), for example `C:\inetpub\wwwroot\portal\uploads`. Only files **under that folder** are excluded: a
  neighbouring folder such as `uploads2`, or a folder with the same name in another site, still alerts. **Never set it
  to an empty value** (that would exclude far too much). Put the same value in `AIA-04a` and in `AIA_SEQ_FileSteps`.
  Before using it, test it with this read-only search (your folder in the first line): the intended folder must show
  `Excluded` = true, and a neighbouring folder (for example `uploads2`) must show false:

  ```kusto
  let Cms = @"C:\inetpub\wwwroot\portal\uploads";   // the value you'll put in the placeholder
  DeviceFileEvents
  | where TimeGenerated > ago(7d)
  | where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")   // pilot servers
  | where InitiatingProcessFileName =~ "w3wp.exe"
  | extend Excluded = strcat(replace_string(FolderPath, "/", @"\"), @"\") startswith strcat(trim_end(@"[\\/]+", replace_string(Cms, "/", @"\")), @"\")
  | summarize Writes = count() by FolderPath, Excluded
  | order by FolderPath asc
  ```

These checks use `TimeGenerated` for the workspace's Logs; in Defender Advanced hunting, use `Timestamp` instead. If
you can't confirm the right values, leave the rule as a search.

### 5c. Pilot filter and name checks

- **Pilot servers only.** While piloting, add a final line to the query that keeps only alerts for your pilot
  servers. Put it **at the very end**, after every join and calculation, so the rule still sees all the evidence it
  needs. Use the filter for that rule (5d shows how to add it):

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
- **Check `AIA-SEQ` can tie each pilot server's IIS logs to its endpoint data** before enabling it. It does this by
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
  it in the budget. It uses 26 hours of `DeviceInfo` because `AIA-SEQ` looks names up over exactly its 26-hour
  lookback. Every pilot server must show `ResolvesTo` = its full name (the same name as `DeviceName` in Defender). If
  one shows `UNRESOLVED` or a different name, fix its full name in `AIA_AssetClass` or leave `AIA-SEQ` disabled.

### 5d. Create the rules: import (recommended)

Ready-made import files for every rule are in [sentinel/import/rules/](sentinel/import/rules/) (details in
[sentinel/import/README.md](sentinel/import/README.md)). Importing copies every setting from the rule file for you:
query, schedule, severity, entity mapping, custom details, alert details and event grouping. The shipped files arrive
**disabled**, with no pilot filter and with the **production** incident grouping (several alerts grouped into one
incident), so for the pilot you change two things before enabling: add the pilot filter, and turn incident grouping
off (5f). There are two ways:

- **Your own import files (recommended).** The generator
  [sentinel/import/gen_sentinel_import.py](sentinel/import/gen_sentinel_import.py) (standard-library Python) writes
  pilot copies: `--pilot` turns incident grouping off, and `--filter` adds your pilot filter as the final query line.
  The filter is added to **every** rule it writes, and the five rules need three different filters (5c), so run it
  once per filter, each into its own folder, and import from each folder **only** the rules that filter is for. From
  the `microsoft/sentinel/import/` folder:

  ```
  python3 -I gen_sentinel_import.py --pilot --out ./pilot-device --filter '| where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")'
  python3 -I gen_sentinel_import.py --pilot --out ./pilot-aia05 --filter '| where HostKey in ("web-pilot01", "web-pilot02")'
  python3 -I gen_sentinel_import.py --pilot --out ./pilot-seq --filter '| where tolower(HostKey) in ("web-pilot01.corp.example", "web-pilot02.corp.example")'
  ```

  Then import `AIA-03a`, `AIA-03e` and `AIA-04a` from `pilot-device/rules/`, `AIA-05` from `pilot-aia05/rules/` and
  `AIA-SEQ` from `pilot-seq/rules/`. **Always give `--out`**: without it the generator overwrites the shipped files.
  **Don't use `--enabled`**: rules must arrive disabled. To fill placeholders this way, edit a copy of
  [sentinel/rules/](sentinel/rules/) and [sentinel/functions/](sentinel/functions/) and point the generator at it with
  `--rules <your copy>` and `--functions <your copy>`; deploy the functions it writes (`<out>/functions/`) as in step
  4a. The generator reports any rule it skipped for being over the size limit.
- **The shipped files, edited after import.** Import the five files from
  [sentinel/import/rules/](sentinel/import/rules/) as they are, then, **before enabling**, edit each rule (Analytics →
  the rule → **Edit**): add the pilot filter as the last line of the query, fill in any placeholders, and turn alert
  grouping off under **Incident settings**.

**Before importing, check the rule IDs are free.** An import updates (and disables) any existing rule with the same
ID, whatever its name, so the step 1 check by name isn't enough. Look each ID in the files you'll import up directly
(read-only; one request per ID):

```
for id in $(grep -ho 'SecurityInsights/[0-9a-fA-F-]*' <the .json files you'll import> | cut -d/ -f2); do
  echo "== $id"
  az rest --method get --url "https://management.azure.com/subscriptions/<subscription id>/resourceGroups/<resource group>/providers/Microsoft.OperationalInsights/workspaces/<workspace name>/providers/Microsoft.SecurityInsights/alertRules/$id?api-version=2023-02-01-preview" --query "properties.displayName" -o tsv
done
```

Every ID must answer with a **Not Found** error. If any ID returns a rule name (that ID is in use), don't import that
file (generating the files with `--fresh-ids` gives new IDs instead). If any ID returns a different error, or the
loop prints no IDs, stop.

**To import:** Microsoft Sentinel → **Analytics → Import**, and pick the `.json` file(s). Import `AIA-SEQ` only after
the functions from step 4a exist (otherwise the import is refused). Then open each imported rule (**Edit**) and check
it before enabling: the query ends with the right pilot filter, your placeholder values are in, the schedule and
severity match the rule file, and alert grouping is off.

**The rule IDs in the import files are fixed.** That has three consequences:

1. **Importing a newer version updates the same rule and overwrites your local edits** (pilot filter, placeholder
   values, thresholds, incident grouping), and the shipped files also set the rule back to disabled. So never import
   the shipped files over a pilot rule and leave it like that: generate the newer version's pilot files with the same
   options and values and import those, or re-apply every edit before you enable the rule again. (`--fresh-ids` makes
   new IDs instead, so each import adds a separate copy of the rule; disable the old copy before enabling the new one.)
2. **If a rule came from an earlier import, importing it again updates it in place.** A rule you created by hand in
   the wizard has a random ID, so importing the same rule **adds a second rule** next to it: disable or delete the
   hand-made one first (only ever one you created for this pilot).
3. **Every import leaves the rule disabled, including updates.** Re-importing onto a rule that was live switches that
   detection **off**. After every import, open the rule and check it shows **Enabled** again where it should be.

### 5e. Fallback: the rule wizard

If you can't import, create each rule by hand: **Analytics → Create → NRT query rule** (`kind: NRT`) or **Scheduled
query rule**, using the frequency and lookback from the file. Do the 5f checks first, and **create it disabled**: on
the wizard's first page set **Status** to **Disabled**, set alert grouping off under **Incident settings**, and check
in the Analytics list that the rule shows as disabled before you go on. Copy the query from the YAML (as in step 4b), add the
pilot filter at the end, and reproduce **every** setting in the file, not just the query: severity, entity mapping,
custom details (for example `AIA-SEQ`'s `HostKey`), alert details such as the dynamic alert title and the severity
column, and event grouping (alert per result). `AIA-SEQ` still needs the saved functions from step 4a. If you later
switch to importing, see consequence 2 above.

### 5f. Turn them on, one at a time

- **Incident settings for the pilot.** Each pilot alert must make its **own** incident (alert grouping off: `--pilot`,
  or the rule's **Incident settings**). That reduces, but doesn't rule out, a pilot alert joining an existing
  incident: Defender XDR also correlates alerts into incidents on its own. So before enabling each rule, the incident
  owner must confirm that incident correlation and any automation or notification on incidents can't act or page
  because of a pilot alert; otherwise leave the rule as a search.
- **Agree a combined budget.** The pilot filter only limits which alerts come out; every rule still reads all the data
  it needs on every run. Before enabling each rule, the workspace owner should approve the **combined** recurring
  load of all enabled rules and keep an eye on it. If the budget would be exceeded, leave the rule as a search.
- **Enable one rule at a time** (Analytics → the rule → **Enable**) and watch its run time before adding the next.
  Enable `AIA-SEQ`, the heaviest, last.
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
   - web-root folders (for example `AIA-04a`), written as described in step 5b. A CMS folder
     (`__AIA_EXCLUDE_CMS_FOLDER_n__`) is optional, written and tested as in step 5b. **Leave the approved-writer
     exclusion placeholders (deployment tools and folders) unchanged**;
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
  pilot rules only** (and their saved functions). A content system's page folder can go in the CMS-folder placeholder
  (step 5b): its full folder path, the same value in `AIA-04a` and `AIA_SEQ_FileSteps`, tested against the intended
  folder and a neighbouring one before you use it. Never add exclusions to existing Defender policies, AV/ASR exclusions, device groups or other
  rules. The [agent tuning guide](../docs/TUNING-WITH-AN-AGENT.md) shows how to do this safely.
- **Widen the scope** (more servers, then the remaining rules) one step at a time, repeating the step 1 checks and
  the capacity check each time.
- **Automated response is outside this quickstart.** Before considering any, read the
  [response matrix](../docs/RESPONSE-MATRIX.md) (it sets out exactly which actions each asset class can get) and pass
  the tests in [DEPLOY.md](../docs/DEPLOY.md) on a test server. Domain controllers and critical servers are never
  isolated automatically; a person decides.

## If something goes wrong

As you go, **write down everything the pilot creates** (rules, saved functions, watchlists, data collection rules,
connectors) and who
can undo it. To roll back, disable or delete **only those**; disable `AIA-SEQ` before deleting its saved functions.
Never delete or change a data collection rule, connector
or watchlist that existed before the pilot and was reused.

Questions, false positives or field-name problems on your version: see
[Testing feedback](../README.md#testing-feedback).
