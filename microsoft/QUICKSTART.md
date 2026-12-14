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

**New in v0.1.2-test: import first, configure through watchlists.** You no longer edit any Sentinel query. The rules
arrive **disabled** from a ready-made deployment, and everything your site sets lives in two watchlists that the rules
read every time they run:

- **Which servers the pilot covers:** the `Pilot` column of `AIA_AssetClass`.
- **Your site's folders and ranges** (extra web roots, CMS folders, deployment tools, internal ranges): rows in
  `AIA_Config`.

So a later version can be deployed over the top without wiping your settings. (If you followed the v0.1.1 quickstart:
the placeholders in the Sentinel queries and the hand-added pilot filter line are gone. Defender still works the old
way; see step 8.)

## The order at a glance

1. Check what you have. **Stop here if existing automation could act on these alerts.**
2. Get the IIS logs into Sentinel, starting with a few pilot servers.
3. Run the pre-flight checks (read-only).
4. Deploy stage 1: the saved functions and five starter rules, all **disabled**.
5. Fill the watchlists: your servers, your pilot servers, your site's folders.
6. Wait for the rows, then run the pre-flight again.
7. Turn the five rules on one at a time, watch-only (Audit), the attack-chain rule last.
8. Optional: Defender detections, watch-only.
9. Tune for a few weeks. Stage 2 (the other rules) later. Then decide about automated response.

## Step 1: Check what you have (no changes)

- **Agree a capacity budget first.** Before running **any** query in the workspace (including the checks in this
  guide), agree with the workspace owner how much searching is acceptable, and keep every check to the pilot servers
  and a short time range.
- **Licences:** Defender for Endpoint P2 (or Defender for Servers P2) on the IIS servers, and a Sentinel workspace.
  Sentinel onboarded to the unified Microsoft Defender portal makes notifications simpler.
- **Permissions for step 4:** Microsoft Sentinel Contributor on the workspace, plus the right to create deployments
  in its resource group (for example Contributor on that resource group). If you don't have them, the person who does
  runs step 4 with you.
- **Pilot servers:** pick two or three internet-facing IIS servers that are **not** critical: **class C** (redundant or low-impact
  internet-facing; step 5). Class D means internal non-critical servers, so use it only for an internal IIS server. To list the IIS servers Defender sees (optional; the server owners' own list is fine), run this read-only search in
  Defender **Advanced hunting**, with a short window and only once the capacity budget above is agreed (it may also list developer PCs running IIS: those are never pilot hosts,
  and the `Pilot` column in step 5 keeps them out):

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
- **Shared or student web servers?** If any server lets users upload and run their own code (student web space,
  course PHP sites, sites people update by FTP), note it: it gets the Role `hosting` in step 5 (alert only, never any
  automated action).
- **Reverse proxy or load balancer in front?** Ask the server or network owner whether anything in front of the IIS
  servers (proxy, load balancer, firewall VIP, CDN) rewrites the client address, and list every such address. If your IIS servers are published through a proxy, load balancer or
  firewall VIP that replaces the client address, the web rules see that device's address instead of the attacker's,
  and the rules that work per source (`AIA-05`, `AIA-07`, `AIA-09` and the web steps of `AIA-SEQ`) can't tell clients
  apart. List **every** address the owner confirms as rewriting (internal or public) in `AIA_Allowlist` with `Type`
  `Proxy` (step 5), whatever the query below shows, and treat those per-source rules as limited for that server. The
  query (read-only, once the IIS logs arrive in step 2) only helps discover or corroborate a proxy: one address making
  up most of a server's requests is a strong hint. Logging the original client address elsewhere (for example in `X-Forwarded-For`) doesn't fix
  this by itself: the rules read `c-ip` (`cIP`), so the limit stays until the real client address reaches that field:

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

  **If that can't be confirmed without changing existing configuration, don't create any rules: skip step 4 and
  step 8.** You can still run the pre-flight (step 3), and add the watchlists (step 5) by uploading them, once the
  workspace owner confirms nothing existing already reads the `AIA_` aliases.
- **Is this pack already here?** If any `AIA-` rules (Microsoft Sentinel → **Analytics**, search `AIA-`), `AIA_`
  watchlists (**Configuration → Watchlist**) or saved functions whose names start with `AIA_` (workspace
  **Logs → Functions**) already exist in the workspace, stop: this is a re-deployment, not a first one. Read
  "Re-deploying" in step 9 and change that deployment through [DEPLOY.md](../docs/DEPLOY.md) instead of starting a
  second one.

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
   `sc-substatus` and `time-taken` (pre-flight 1 in step 3 checks the first three for you). If it does, nothing to
   change. If not, **don't change it as part of this quickstart**: adding the fields is a separate change for the
   server owner to approve through the normal change process (it adds disk and ingestion use). Until then, a missing
   field is a blind spot: without `cs-uri-query`, `AIA-05` and the web steps of `AIA-SEQ` can't see web-shell commands
   at all, so leave `AIA-05` off.
5. **Endpoint data.** If the **Microsoft Defender XDR** connector is already connected, **reuse it unchanged**. If it
   isn't, **connecting it is outside this quickstart**: it starts syncing all existing Defender incidents into
   Sentinel, which can set off existing automation, tickets or pages. That's a separate change for the connector and
   incident owners to plan. Until then, use the Defender detections in step 8 for the endpoint side. Several rules read the
   Defender tables `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceEvents`, `DeviceNetworkEvents`, `DeviceInfo` and
   `DeviceFileCertificateInfo`, so the main pilot rules need them streamed too. `AIA-SEQ` can also use `SecurityEvent`
   (logon failures) and `CommonSecurityLog` (firewall), and reads `SecurityAlert`: **all three tables must exist in the
   workspace**, or its query fails, so if any of them is missing, leave `AIA-SEQ` off until they exist. **If the
   `Device*` tables aren't streamed, leave the Sentinel rules that read them off** (`AIA-03a`, `AIA-03e`, `AIA-04a` and
   `AIA-SEQ`) and use the Defender detections in step 8 instead. Of the five starter rules, only `AIA-05` then stays
   in step 7.

Pre-flight 1 (next step) checks which of these tables have data, for every rule.

## Step 3: Run the pre-flight checks (read-only)

The pre-flight is four read-only queries in
[sentinel/preflight/](sentinel/preflight/). Each one returns a short table: one row per check, with a **Status**
(**OK**, **WARN** or **FAIL**), a **Detail** and a plain-language **Fix**. They change nothing.

| Query | What it checks |
|---|---|
| [aia_preflight_1_data.kql](sentinel/preflight/aia_preflight_1_data.kql) | Which tables have data, and for each rule whether every table it reads does. The IIS fields. Whether each IIS server's name matches a Defender device |
| [aia_preflight_2_watchlists.kql](sentinel/preflight/aia_preflight_2_watchlists.kql) | Each watchlist exists and has rows, example rows left, your pilot servers, classes, roles, `Mode`, and every `AIA_Config` value the rules would ignore |
| [aia_preflight_3_health.kql](sentinel/preflight/aia_preflight_3_health.kql) | Whether health monitoring is on, and whether each enabled AIA rule runs without failures |
| [aia_preflight_4_coverage.kql](sentinel/preflight/aia_preflight_4_coverage.kql) | Coverage gaps: web servers that also run FTP, SFTP or WebDAV (see step 6), `InternalNet` values, `Role` values the pack doesn't know |

**What they read:** these are not limited to your pilot servers. Pre-flight 1 counts the last 24 hours of every table the
rules use and checks 30 days of the `Usage` table; pre-flight 2 reads the watchlists; pre-flight 3 reads up to 7 days of
health records and 14 days of AIA alerts; pre-flight 4 looks back up to 30 days across the process, network, file and
IIS tables to find web servers, then checks their last 24 hours. On a large workspace that is a real
query load, so the owner must agree to it (or you skip that check and note it).

**To run one:**

1. Agree the query budget with the workspace owner first (step 1), naming the scope above.
2. Open the `.kql` file and copy **all** of it.
3. In the Azure portal open your **Log Analytics workspace → Logs** (or, if Sentinel is onboarded to the unified
   Defender portal, Defender **Hunting → Advanced hunting**). Switch the editor to KQL mode if it asks.
4. Paste it, set the time picker to **Set in query** (the time range is inside the query), and press **Run**. Run one
   query at a time.

**They need Microsoft Sentinel.** In a Defender-only tenant (no Sentinel) they don't run at all; use only
[aia_find_webroots_defender.kql](sentinel/preflight/aia_find_webroots_defender.kql) (step 8).

**What to expect now:** missing watchlists are normal at this point (you create them in steps 4 and 5), and
pre-flight 3 will say no AIA rule has run yet. **Fix every FAIL that concerns one of the five starter rules** before you
go on, or plan to leave that rule off. Read every WARN.

## Step 4: Deploy stage 1 (everything arrives disabled)

Stage 1 creates the seven saved functions `AIA-SEQ` needs and the five starter rules, **all disabled**:

| Rule | Rule kind | What it catches |
|---|---|---|
| `AIA-03a_MachineKeyExtraction_Process` | NRT | The web server running `aspnet_regiis.exe` with a decrypt or export switch: treat it as a likely machine-key and connection-string compromise |
| `AIA-03e_MachineKeyExpression_Process` | NRT | Possible key theft through PowerShell (alert only) |
| `AIA-04a_WebWorkerWritesScriptPage` | NRT | The web server writing a new page into the site |
| `AIA-05_HeaderOrParamWebShell` | Scheduled (every 10 min, 1-day lookback) | Web-shell commands passed in the URL. Commands hidden in request headers are a blind spot: this rule reads IIS logs, which don't record headers, and adding a WAF log source alone doesn't change that - it needs its own query, built and tested separately |
| `AIA-SEQ_HostSequence` | Scheduled (every 15 min, 26-hour lookback) | The attack chain: three different attack steps on one server, at least one seen by Defender. The post-exploit steps fall within 60 minutes; one of the three may instead be a targeted probe of that server from up to 24 hours earlier. The pack's most important rule |

A saved function does nothing on its own: it only runs when a rule or search calls it. A disabled rule does nothing.

**4a. Check nothing would be replaced (read-only).** The deployment uses fixed names and IDs, and it **updates**
anything already stored under them. Step 1 checked by name. With the Azure CLI you can also check each saved-function
name and each rule ID directly (one request per name or ID, so nothing can be missed on a later page of a list). Put in
your own subscription ID, resource group and workspace name:

```
for n in AIA_IdentityMap AIA_NetRecon AIA_SEQ_ProcSteps AIA_SEQ_FileSteps AIA_SEQ_WebStepsAll AIA_SEQ_FpSteps AIA_SEQ_ImpairHost; do
  echo "== $n"
  az rest --method get --url "https://management.azure.com/subscriptions/<subscription id>/resourceGroups/<resource group>/providers/Microsoft.OperationalInsights/workspaces/<workspace name>/savedSearches/$n?api-version=2020-08-01" --query "properties.displayName" -o tsv
done
```

```
for id in $(grep -oE 'SecurityInsights/[0-9a-f]{8}-[0-9a-f-]{27}' microsoft/sentinel/deploy/stage1-starter/aia_stage1_starter.json | cut -d/ -f2 | sort -u); do
  echo "== $id"
  az rest --method get --url "https://management.azure.com/subscriptions/<subscription id>/resourceGroups/<resource group>/providers/Microsoft.OperationalInsights/workspaces/<workspace name>/providers/Microsoft.SecurityInsights/alertRules/$id?api-version=2023-02-01-preview" --query "properties.displayName" -o tsv
done
```

(Run the second loop from the top folder of a copy of this repository; it reads the five rule IDs from the template.)
Every name and ID must answer with a **Not Found** error. If any returns a result (it exists) or a different error (for
example no permission), or the second loop prints no IDs, stop.

**4b. Deploy.** Open [sentinel/deploy/README.md](sentinel/deploy/README.md) and press **Deploy to Azure** in the
`stage1-starter` row. The button is pinned to this release, so it deploys exactly what you reviewed. The Azure portal
opens a **Custom deployment** form:

1. **Subscription** and **Resource group:** the ones that hold your Sentinel workspace.
2. **Workspace:** the workspace name, exactly.
3. **`createPlaceholderWatchlists_OverwritesExisting`** (the form may show it with spaces, as "Create Placeholder
   Watchlists_Overwrites Existing"):
   - **No AIA watchlist exists yet** (step 1 found no `AIA_` alias) **and the workspace owner has confirmed that no
     existing query, workbook, rule or automation reads these alias names** (see step 5's checks; do them now if you
     haven't): set it to **true**. It creates `AIA_Config`
     (with `Mode` = `Audit`), `AIA_AssetClass` and `AIA_Allowlist` with one placeholder row each, ready to fill in
     step 5.
   - **Any AIA watchlist already exists:** leave it **false** (the default). **True replaces existing lists:
     everything filled in is lost.** You upload the missing lists yourself in step 5.
4. **`deployRules`** and **`deployFunctions_ReplacesExisting`:** leave both **true** for this first deployment.
5. **Review + create**, check the summary, then **Create**. Wait until it says the deployment is complete.

The same row of the deploy README gives the Azure CLI command with every option spelled out at its safe default. Add
`--subscription <subscription id>` to it, and change only the one option above if it applies. The deployment adds or
updates only what is in the template; **never add `--mode Complete`**, which deletes every other resource in the
resource group.

No access to the public repository from the portal? In the Azure portal use **Deploy a custom template → Build your
own template in the editor → Load file**, choose
[sentinel/deploy/stage1-starter/aia_stage1_starter.json](sentinel/deploy/stage1-starter/aia_stage1_starter.json) from
your copy, and fill the same form.

**4c. Check it (no changes).**

- Microsoft Sentinel → **Analytics**, search `AIA-`: five rules, each **Disabled**.
- Workspace **Logs → Functions**: seven functions starting `AIA_`.
- If you set the watchlist option to true: **Configuration → Watchlist** shows `AIA_Config`, `AIA_AssetClass` and
  `AIA_Allowlist`.

**Start your list of what the pilot created** now (rules, functions, watchlists, the deployment), with who can undo
each one ("If something goes wrong", at the end).

(Without the deployment, the rules can also be imported one by one: [sentinel/import/README.md](sentinel/import/README.md).
The import files are the same rules, disabled, with the same fixed IDs; deploy the functions first.)

## Step 5: Fill the watchlists

A watchlist is a small table the rules read every time they run. The rules treat **every row as real**, so placeholder
and example rows must go.

### The three lists

| Watchlist | What to put in it | Why it matters |
|---|---|---|
| `AIA_Config` | Keep `Mode` = `Audit`. Add your site's values (below) | `Mode` labels the rollout stage in every alert and is checked by the optional playbook. It is **not** an off switch: safety comes from leaving every response action off and from the step 1 checks. The other rows tell the rules about your folders and ranges |
| `AIA_AssetClass` | Your pilot servers, domain controllers, scanners, management servers and any shared hosting servers (columns below). Delete the placeholder or example rows | The class decides the response later. Unlisted servers are treated as critical (class B). The `Pilot` column decides which servers can raise alerts during the pilot |
| `AIA_Allowlist` | Your scanners, and every proxy or load-balancer address from step 1 (columns below). Delete the placeholder or example rows | Otherwise every scan you run sets off the probing rules |

`AIA_TI` (your own threat-intelligence addresses) is optional and only used by `AIA-11`, which is outside this
quickstart; better not created at all than created empty. `AIA_Released` is only for the optional firewall-block
playbook: skip it.

**Asset classes:**
- **A:** identity and core (domain controllers, AD FS).
- **B:** critical single-instance services (student information system, ERP, payments, a single-box main site).
- **C:** redundant or low-impact internet-facing servers.
- **D:** internal non-critical servers.
- **E:** endpoints.

### `AIA_AssetClass`: classes, roles and the pilot

Columns: `Host,IP,Class,Owner,Role,Pilot,Notes`. Example rows (fictional; use your own):

```csv
Host,IP,Class,Owner,Role,Pilot,Notes
web-pilot01.corp.example,203.0.113.25,C,Web team,,yes,Pilot server
web-pilot02.corp.example,203.0.113.26,C,Web team,,yes,Pilot server
dc01.corp.example,10.0.0.10,A,Identity team,dc,,Domain controller
vulnscan01.corp.example,10.0.5.20,D,Security team,scanner,,Vulnerability scanner
stuweb01.corp.example,198.51.100.70,B,Student web,hosting,,Student web hosting
```

- **Host:** each server's **full name** (`web-pilot01.corp.example`). The attack-chain rule uses it to tie IIS logs
  and endpoint events to the same server. Most other rules look classes up by **short name** (the part before the
  first dot), so make sure no two servers in your estate share a short name. If some do, leave the rules that cover
  them off until that's resolved.
- **Class:** one letter, A to E. Each server in **exactly one** class: a server listed under two classes becomes a
  "class conflict" (alert only, never any automated action) until you fix it.
- **Role** (optional): only these four words, separated by `;` if a server has more than one, in any letter case:

  | Role | Put it on | What it changes |
  |---|---|---|
  | `dc` | domain controllers | never counted as a network-scanning source |
  | `scanner` | your vulnerability scanners | never counted as a network-scanning source |
  | `management` | backup, monitoring and management servers | never counted as a network-scanning source |
  | `hosting` | shared or student web servers where users upload and run their own code | **alert only: never any automated action**, in any mode and whatever the class. Alerts and severity are unchanged; a person decides what to do |

  Any other word is ignored, and the pre-flight flags it (`student hosting` is **not** `hosting`: write `hosting`).
  Give a hosting server its normal class too (usually B).
- **Pilot:** write `yes` on each pilot server's row and leave it blank everywhere else. While at least one `yes` row has
  a Host, **every Sentinel rule raises alerts only for those servers**; if no `yes` row has a Host, there is no filter
  and every rule alerts for every server. The rules still read every server's data **that reaches the
  workspace**, so a scan that touches many servers is recognised as a broad scan only if those servers' IIS logs are
  collected. If you collect IIS logs from the pilot servers only, a broad scan can look targeted to `AIA-SEQ` (which
  counts a probe aimed at one server as an attack step). **Before you enable `AIA-SEQ`, collect IIS logs from all your
  internet-facing web servers** (within the agreed budget and the existing-automation checks), or keep `AIA-SEQ` as a
  search and note this limit. A pilot row **must have a Host** (put the IP on the
  same row too): a `yes` row with only an IP is ignored, and if every pilot row is IP-only the pilot is off and
  **every** server can alert. To widen the pilot later, add `yes` to more rows; no re-deploy is needed.

### `AIA_Allowlist`: scanners and proxies

Columns: `Value,Type,Owner,Reason,Expires`. Example rows (documentation addresses; put your own in):

```csv
Value,Type,Owner,Reason,Expires
198.51.100.7,IP,Security team,Our vulnerability scanner,
192.0.2.0/28,CIDR,Security team,Contracted scanning vendor,2027-06-30
198.51.100.5,Proxy,Web team,Load balancer in front of the web servers,
```

**`Type` must be `IP` or `CIDR`** for scanner addresses, or the row is ignored. `Proxy` rows don't hide alerts: they
only mark the address so the per-source results are read with care and the address is never blocked later.

### `AIA_Config`: your site's folders and ranges

One row per value, `Key,Value,Notes`. A key may repeat. An empty value means "none": it never includes or excludes
everything. Write folders as **plain full paths**: no regular expressions, no doubled backslashes.

| Key | Value | Example | Read by |
|---|---|---|---|
| `Mode` | `Audit` (keep it) | `Audit` | every rule |
| `WebRoot` | a site root **outside** the built-in ones (`inetpub`, `wwwroot`, `htdocs`, `webapps`, `/var/www`) | `D:\Sites` | `AIA-04a`, `AIA-04b`, `AIA-SEQ` |
| `CmsExclude` | a folder a content system legitimately writes pages into (optional) | `C:\inetpub\wwwroot\portal\uploads` | `AIA-04a`, `AIA-SEQ` |
| `DeployTool` | an approved deployment program that writes pages | `msdeploy.exe` | `AIA-04b`, `AIA-SEQ` |
| `DeployFolder` | that program's release staging folder | `D:\Release` | `AIA-04b`, `AIA-SEQ` |
| `InternalNet` | an internal range beyond 10/8, 172.16/12 and 192.168/16 | `100.64.0.0/10` | `AIA-14`, `AIA-SEQ` |

- **Web roots.** If your sites live outside the built-in folders, `AIA-04a` and `AIA-SEQ` silently miss page writes
  there until you add a `WebRoot` row. To find candidates, run
  [aia_find_webroots.kql](sentinel/preflight/aia_find_webroots.kql) the same way as the pre-flight. It prints ready
  `WebRoot` rows per server for you to **review** (a folder the web server writes into can also be an attacker's drop
  folder). Rows marked "built-in" need no `WebRoot` row. A server marked **NO EVIDENCE FOUND** needs its roots read on
  the server itself, by its owner: in PowerShell on an IIS server, `Get-Website | Select Name, PhysicalPath`.
- **A folder must be below a drive or a share** (`D:\Sites`, `\\server\share\web`). A drive root (`C:\`), a share
  root, wildcards (`*`, `?`), `..` and relative names are **ignored**, never read as "everything". Pre-flight 2 lists
  every value the rules ignore.
- **CMS folders.** Only paths **under** that folder are excluded: a neighbouring folder such as `uploads2`, or a folder
  with the same name in another site, still alerts. **Never** take `CmsExclude` rows from the web-root finder's list.
  Optional: you can also leave this empty and review the content system's alerts.
- **`DeployTool` and `DeployFolder` work as a pair.** A command is excluded only when the program (or its parent) is a
  listed `DeployTool` **and** a listed `DeployFolder` is on its command line. Either one alone excludes nothing.

### Creating or editing the lists

**First, have the workspace owner confirm** that no existing rule, saved query, workbook, playbook or other automation
already reads any of the `AIA_` aliases. Creating a list under a name something already reads would change what that
something does. If it can't be confirmed, stop.

- **If step 4 created the lists** (placeholder rows): Microsoft Sentinel → **Configuration → Watchlist** → select the
  list → **Update watchlist** → edit, add and delete rows. Add your own rows first, then delete the placeholder row
  (never delete the last row of a list).
- **Otherwise, upload each list as a CSV file.** The templates are in [sentinel/](sentinel/)
  (`watchlist_AIA_Config.csv`, `watchlist_AIA_AssetClass.csv`, `watchlist_AIA_Allowlist.csv`). Their rows are
  fictional examples: replace them with your own before uploading. Then Microsoft Sentinel → **Configuration →
  Watchlist → + New**:
  1. **Name** and **Alias**: exactly `AIA_Config`, `AIA_AssetClass` or `AIA_Allowlist`. The rules find the list by its
     alias, so a typo means the rules silently find nothing.
  2. **Source:** local file, CSV with a header, **0** lines before the header row.
  3. **SearchKey:** `Key` for `AIA_Config`, `Class` for `AIA_AssetClass`, `Value` for `AIA_Allowlist`.
  4. **Review + create.**

Keep your CSV files as the master copy and change them in step with the portal: if you ever re-upload a list, the file
must contain **every** current row, not just the new ones, or classes and scanner entries disappear. To delete or
re-upload a list later, **disable the AIA rules first**, and enable them again only after the checks in step 6 pass.

### Optional: the feed lists (`ARTEX_AI`, `NemesIIS_IOC`)

Only rule `AIA-11` reads them, and `AIA-11` is outside this quickstart, so you can skip this. **If watchlists with these
aliases already exist** in the workspace (existing ARTEX or NemesIIS hunts use the same aliases), reuse them as they
are: don't create, replace or re-upload them, and don't deploy their templates from the deploy folder, since that
changes what those hunts see. If they don't exist and you want them, build them on an analyst workstation (not on a
server) with [analyzer/build_feed_lists.py](../analyzer/build_feed_lists.py). It downloads the public ARTEX and
NemesIIS feeds and writes `ARTEX_AI.csv` and `NemesIIS_IOC.csv` into a new dated folder under `--out`. Give it a file
of **your own public networks** with `--exclude` (one address or range per line), so a bad feed can never put your own
addresses on a list:

```
python3 -I analyzer/build_feed_lists.py --out ./feed-lists --exclude my_public_networks.txt
```

It never writes an empty list. Upload **only the file for an alias that didn't already exist** (as above, with Name and
Alias exactly `ARTEX_AI` or `NemesIIS_IOC` and SearchKey `ip`), and rebuild and re-upload only those lists regularly
(for example weekly). The Sentinel lists hold single addresses only (the script leaves network ranges out and says how
many). A match is a lead to investigate, not proof.

## Step 6: Wait for the rows, then run the pre-flight again

1. **Wait a few minutes.** A watchlist that was just created or uploaded can return **no rows** for a while. The rules
   don't fail then, but they quietly fall back to defaults: every server counts as class B, the allowlist suppresses
   nothing, and **no pilot rows means every server can alert**. Check each list returns the rows you put in, for
   example:

   ```kusto
   _GetWatchlist('AIA_AssetClass') | take 5
   ```

   Still no rows after 10 to 15 minutes: open the list in **Configuration → Watchlist**. If it's there with rows, the
   alias doesn't match exactly. If it's there but empty, the upload had no data rows.
2. **Run all four pre-flight queries again** (step 3). Now there should be **no FAIL**, and you should understand
   every WARN. Look in particular at:
   - **Pre-flight 2, pilot rows.** It must list your pilot servers. "No pilot hosts: every rule will alert for EVERY
     host" means the `Pilot` column isn't set (or only IP-only rows): fix it before enabling any rule. Also: example
     or placeholder rows still left, a folder value the rules ignore, a `DeployFolder` without a `DeployTool`.
   - **Pre-flight 1, server names.** Each pilot server's IIS name must match its Defender device. `AIA-SEQ` ties the
     two together by name. `AIA_AssetClass` can only help when the IIS side logs a **short** name that maps to exactly
     one full device name; it cannot reconcile two different full names, and a second row for the same short name makes
     it ambiguous. After any change, run pre-flight 1 again: it must show the server as matched. Leave `AIA-SEQ` off for
     any pilot server that still doesn't match.
   - **Pre-flight 4, coverage gaps.** A WARN for a web server that also runs FTP, SFTP or WebDAV means: a page
     uploaded that way is written by that service, not by the web server, so `AIA-04a` can't see it being written. Later
     activity from that page **may** be caught if it matches a rule and the data that rule needs is collected (for
     example `AIA-03e` or `AIA-SEQ`); nothing guarantees it. That's a known blind spot to
     note, not something to fix in the pilot.

**Optional: check a rule's logic in your own tenant (replay queries).** For every Sentinel rule,
[sentinel/replay/queries/](sentinel/replay/queries/) has a `<rule>_replay.kql` file (for example
`AIA-04a_WebWorkerWritesScriptPage_replay.kql`). It runs the rule's exact logic over a few built-in made-up events
(some that should fire and some harmless look-alikes), with your real watchlists, and changes nothing. Paste the whole
file as **one** query in **Logs** (time picker "Set in query") and compare the result with the **EXPECTED RESULT** in
its header. The made-up servers are not pilot servers, so **once any `Pilot` = `yes` row exists, the expected result is
no rows at all**: to see the should-fire rows, run the replays before you set `Pilot`.

## Step 7: Turn the rules on, one at a time, watch-only

**Only if the step 1 checks passed.** Otherwise leave every rule disabled.

- **Check the incident settings.** The deployed rules group repeat alerts **of the same rule** on the same server into
  one incident. Defender XDR also correlates alerts into incidents on its own, so a pilot alert could still join an
  existing incident. Before enabling each rule, the incident owner must confirm that incident correlation and any
  automation or notification on incidents can't act or page because of a pilot alert; otherwise leave the rule off.
  If you want one incident per alert, open the rule (**Edit**) → **Incident settings** → turn **alert grouping** off
  (a later re-deploy puts the shipped setting back).
- **Agree a combined budget.** The `Pilot` column only limits which alerts come out; every rule still reads all the
  data it needs on every run. Before enabling each rule, the workspace owner should approve the **combined** recurring
  load of all enabled rules and keep an eye on it. If the budget would be exceeded, leave the rule off.
- **Write down the off switch** for each rule before you enable it: Analytics → the rule → **Disable**, and who can.
- **Enable one rule at a time:** Microsoft Sentinel → **Analytics** → select the rule → **Enable**, with `Mode` =
  `Audit` in `AIA_Config`. Start with `AIA-05`, `AIA-03a`, `AIA-03e`, `AIA-04a`; enable `AIA-SEQ` **last** (the
  heaviest). Leave off any rule step 2 or the pre-flight told you to leave off.
- **After each one, run pre-flight 3.** The rule must show as running, with successful runs and no failure. If it
  says "unknown: no health data", ask the workspace owner to turn on Sentinel's health monitoring (Microsoft Sentinel
  → **Configuration → Settings → Settings** tab → **Auditing and health monitoring**; the first row of pre-flight 3
  says so). Then watch the rule's alerts for a few days
  before enabling the next.
- **No automation rules and no playbook** yet. **Don't change existing notification rules.** Review the pilot's alerts
  in the portal: the **alerts** queue by alert name (each starts with its exact rule ID, for example `AIA-04a`), and
  each alert's incident, since an alert can be correlated into an incident with a different title, or use a
  notification route that step 1 confirmed reaches only the pilot team. Each rule's description in the portal says in
  a few plain sentences what it catches, how severe it is and what to do first; [docs/RULES-GUIDE.md](../docs/RULES-GUIDE.md)
  has the longer version.

## Step 8: Optional: Defender detections, watch-only

**Only if the step 1 checks passed** for Defender alerts and incidents. If they didn't, skip this step: a Defender
detection's alerts can set off the same automation and paging as any other.

If the `Device*` tables already stream into Sentinel, the Sentinel rules above already watch the endpoint, and you
can **skip this step** for the pilot.

**Defender works differently from Sentinel.** Defender XDR custom detections **can't be imported** from a file and
**can't read Sentinel watchlists**. So in Defender you still type your site's values into placeholders in the query,
and you limit the pilot with a final `DeviceName` line; the `Pilot` column and `AIA_Config` have no effect there. Use
the same values in both, and keep them in step by hand. The full steps are in [defender/README.md](defender/README.md),
"Creating the detections without an import".

In the Defender portal: **Hunting → Advanced hunting**. From
[defender/aia_custom_detections.kql](defender/aia_custom_detections.kql), take only **AIA-03, AIA-03e and AIA-04a**.
For each one:

1. **Read its header** (the comment block above `// QUERY:`). It gives the frequency, severity, entities, alert title
   and placeholders. All three of these detections are **Continuous (NRT)**; use whatever frequency the header states,
   and count its recurring load in the budget.
2. **Fill in its placeholders**, so you test the query you'll enable:
   - **Web roots (`__AIA_WEBROOT_n__`)**, the same folders as your `AIA_Config` `WebRoot` rows.
     [aia_find_webroots_defender.kql](sentinel/preflight/aia_find_webroots_defender.kql) suggests them from Defender
     data alone. **In Defender the value is a regular expression:** write every backslash twice, and escape every
     regex special character in the path with a backslash (`.` `(` `)` `[` `]` `+` `$` `^` and so on). A site root
     `D:\Sites\Portal\` becomes `D:\\Sites\\Portal\\`. Test it with a search against the intended folder and a
     neighbouring one before you use it.
   - **CMS folders (`__AIA_EXCLUDE_CMS_FOLDER_n__`)**, optional: the same full path as your `CmsExclude` row, written
     normally (single backslashes).
   - **`__aia_allow_host_n__`:** the `Host` entries of your `AIA_Allowlist`, as **lower-case short names** (`cms01`,
     not `CMS01.corp.example`).
   - Leave every unused placeholder **exactly as it is** (it matches nothing), and **never replace one with an empty
     value** (that would widen it to everything). Leave the approved-writer exclusion placeholders (deployment tools
     and folders) unchanged for the pilot.
3. **Copy only the query body**: the lines after `// QUERY:` up to the blank line before the next `// ---- RULE`
   marker. Don't paste the header.
4. **Add the final pilot filter** at the very end, with your pilot servers' full names:
   `| where tolower(DeviceName) in ("web-pilot01.corp.example", "web-pilot02.corp.example")`. Run it. If it fails,
   skip that detection and report it.
5. **Create detection rule** with the header's settings and **no response actions ticked** (no isolate, no collect
   package, no quarantine). Create **one alert-only rule per detection**; leave out the class instances and the
   `-ACT-` action copies the file describes, which come later with DEPLOY's tests.

Don't move devices into new device groups: that can change their protection and automation settings. (Defender marks
hosting servers with a tag and device groups; that is part of the later rollout in [DEPLOY.md](../docs/DEPLOY.md), not
the pilot. In the pilot nothing acts on any server anyway.)

## Step 9: Tune, stage 2, then decide

- **Review every alert for a few weeks.** Expect apps that start other programs (PDF and report generators,
  diagnostic pages) and content systems that write pages. Exclude them narrowly through the **watchlists** (a
  `CmsExclude` or `DeployTool` + `DeployFolder` row in `AIA_Config`, or a `Host` row in `AIA_Allowlist`), tested
  against the intended folder and a neighbouring one, and run pre-flight 2 after every change. Never edit the
  Sentinel queries, and never add exclusions to existing Defender policies, AV/ASR exclusions, device groups or other
  rules. The [agent tuning guide](../docs/TUNING-WITH-AN-AGENT.md) shows how to do this safely.
- **Widen the scope** (more `Pilot` = `yes` servers, then the remaining rules) one step at a time, repeating the step 1
  checks and the capacity check each time.
- **Stage 2: the other 14 rules, later.** After the audit weeks, open [sentinel/deploy/README.md](sentinel/deploy/README.md),
  press **Deploy to Azure** for `stage2-all`, and set **`deployStage2Rules_DisablesIfRedeployed`** to **true** (this
  one time). Leave the other three options **false**: stage 1 already created the functions, and your watchlists and
  five running rules stay untouched. The 14 rules arrive disabled. Each one then needs its own checks (step 1), its own
  pre-flight result (step 6) and its own place in the budget before you enable it, one at a time as in step 7. Some
  rules look at network traffic rather than one server; read their entry in the rules guide first.
- **Re-deploying (for example a newer version).** The rule IDs are fixed, so a re-deployment **updates the same rules**:
  it writes each rule it deploys back to **disabled** and replaces any local edit (such as incident settings). Your
  pilot scope and site values live in the watchlists and survive. On a re-deployment of stage 1, set **`deployRules`**
  and **`deployFunctions_ReplacesExisting`** to **false** unless you mean to reset those, and keep the watchlist option
  **false**. Replacing the saved functions changes every enabled rule that calls them at once. If you did re-deploy
  rules, open **Analytics** afterwards and enable again what was enabled. A rule you once created by hand in the wizard
  has its own random ID, so a deployment adds a second copy next to it: disable the hand-made one (pre-flight 3 flags
  two copies of one name).
- **Automated response is outside this quickstart.** Before considering any, read the
  [response matrix](../docs/RESPONSE-MATRIX.md) (it sets out exactly which actions each asset class can get) and pass
  the tests in [DEPLOY.md](../docs/DEPLOY.md) on a test server. Domain controllers and critical servers are never
  isolated automatically; a person decides. Servers with the Role `hosting` never get any automated action at all.

## If something goes wrong

As you go, **write down everything the pilot creates** (rules, saved functions, watchlists, the deployment, data
collection rules, connectors) and who can undo it. To roll back, disable or delete **only those**: disable the rules
first (Analytics → the rule → **Disable**), and disable `AIA-SEQ` before deleting its saved functions. Never delete or
change a data collection rule, connector or watchlist that existed before the pilot and was reused.

Questions, false positives or field-name problems on your version: see
[Testing feedback](../README.md#testing-feedback).
