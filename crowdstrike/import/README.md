# CrowdStrike import files (v0.1.2-test "easy import")

**AIA** = AI-agent attack: an intrusion run by an AI agent rather than a person.

Load the AIA CrowdStrike detections **without typing each rule into the console**, without anything being able to act.
Everything here is generated from `../falcon_custom_ioa.md` and `../aia_logscale.md` by `gen_falcon_import.py`
(standard-library Python). **Nothing here has been loaded into a tenant yet**: every API, provider and package field
shape is marked **[ASSUMPTION]** below and must be checked on a first run.

## What is generated

| Path | What | For |
|---|---|---|
| `terraform/aia_ioa_rule_groups.tf.json` | Terraform (JSON syntax) for the CrowdStrike provider, resource `crowdstrike_ioa_rule_group`: the custom IOA group `AIA-IOA-Windows-Detect`, 24 rules | Terraform route |
| `falcon_api/AIA-IOA-Windows-Detect.json` | Falcon API payloads for the custom-IOA rule-group and rule endpoints (`_aia` = metadata: assumptions, field-length warnings; never sent) | `falcon_loader.py` |
| `logscale_package/` | LogScale package files: `manifest.yaml`, one email action, 5 alerts, 10 saved searches | LogScale / Next-Gen SIEM package import |
| `aia_falcon_ioa_rules.json` | which building block goes into which IOA field (the names and regexes themselves are read from the md) | generator input |
| `aia_logscale_import.json` | which queries become alerts / saved searches, their windows, throttles, labels and pilot filters | generator input |

**Custom IOA.** Every rule of `falcon_custom_ioa.md` for Windows hosts, in one group `AIA-IOA-Windows-Detect`. Every
rule uses the **Detect** action, including the rules whose md "Block action" column says Kill Process or Block (the
import copy records that column in the rule description). The Kill / Block copy (`AIA-IOA-Windows-Block`) is **not
generated**: it needs DEPLOY's tests and is built by hand later. The three non-Windows rules (01c, 04d, 04d2) are held
for this release and never generated.

**LogScale.** The four watch-only starter alerts of `crowdstrike/QUICKSTART.md` step 5 (`AIA-03 High: KEY PROVEN` =
03p, `AIA-03e High: KEY EXPRESSION` = 03a, `AIA-04 Medium: page write` = 04a, `AIA-05 High / Medium: web shell` =
WEBSHELL rows + `| n_cmd >= 1` + `| high_cmd = 1 / 0`), each also as a saved search, plus five hunting-only saved
searches (H-03n, H-03b, H-04b, H-05b, H-05c). Every other rule needs building blocks pasted in (`<STEPCASE>`,
ATTACKERIP, ...) and stays a hand-assembled query (docs/DEPLOY.md). **Not generated, on purpose:** NG-SIEM correlation rules
and Fusion workflows (both create detections or act; existing automation could act on them), and the paging action
`AIA-Email-Page`.

## Safety model

| Property | How it is enforced |
|---|---|
| Detect only | generator: every rule `disposition_id` = the Detect id, Terraform `action = "Detect"`; `validate_outputs()` refuses anything else on every run. Loader: `--preflight` / `--apply` read the tenant's rule types and refuse unless that id is labelled **Detect** there; the request guard refuses any rule whose disposition is not the verified Detect id |
| Created disabled | Terraform `enabled = false` on the group and every rule; API payloads carry no `enabled` field (new groups / rules are created disabled **[ASSUMPTION]**); the loader refuses any payload with `enabled`, and rolls back if the tenant returns an enabled group or rule |
| Never attached to a prevention policy | no prevention-policy resource in the Terraform (checked); the loader has no request that can attach (no PATCH / PUT at all: method + path allowlist) |
| Never enables, never edits | the same allowlist: token, revoke, rule-group query / read / create / delete, rule create, rule-type read, prevention-policy read (delete check only) |
| Only its own objects | **creation record** (primary): a local append-only JSON-lines file, default `~/.aia-falcon-loader/created.jsonl` (`--record`), mode 0600, owner only, refused inside any git repository or the pack. Every group / rule id a create returns (strict id format) is recorded at once, bound to cloud + member CID + group name + body hash. `--list` / `--delete` / rollback act only on groups with a record entry for this cloud + member CID; the fixed name (`AIA-` prefix) and the marker `[aia-import:v1]` are secondary checks. A same-named or marker-copied group without a record entry is counted as a look-alike and never touched. Unreadable / unsafe record = refuse before any request |
| Identity before recording | before each group create the loader takes a strict, complete snapshot of every rule-group id; after the create it lists again. The returned id must be new (not in the snapshot), must be the only new group with our name, and must pass a read-back by id (name, marker, body hash). Only then is it written to the creation record; otherwise a `create_unverified` entry is logged and the run stops without touching it. **Residual risk:** this assumes a single writer of AIA group names in the tenant during the run - a concurrent writer creating a same-named group in the same window is detected (two new groups: none claimed), but the loader cannot tell which one it created |
| Read-back before every mutation | before each rule create and each delete, the group is read back **by id**: same id, our name, marker, record entry, body hash, `enabled` exactly `false`, and the exact rule set. Every live rule must match **its own record entry**: name, full body hash (name, description, severity, rule type, disposition and every field include / exclude) and Detect as verified against the tenant's rule types; a missing or changed field = refuse. Each rule create response must return a valid new id, our name, our group id, Detect and `enabled: false`, **and** the rule must then read back in the group exactly once with our full body, Detect and `enabled: false`; only then does its id join this run's verified rule set and the record. Success is printed only after a final read-back |
| Rollback | only this run's own groups: new (not in the pre-create snapshot), recorded this run, identity verified by a read-back of the group in which **every** rule is one this run verified, and provably attached to **no** prevention policy (explicit, complete policy data). An unverified or unexpected rule in the group = no delete. A new group that came back **enabled: true** is still rolled back when unattached: removing our own enabled group is the safe direction. `enabled` must be present and boolean on the group and every rule (missing / null = uncertain = no delete), and every rule must match its recorded full body hash and the tenant-verified Detect disposition. Attached, or attachment data uncertain = no delete; the loader prints `!!! NEEDS A PERSON !!!` with the group name and stops |
| Enabled-on-create (accepted residual) | the create API has no documented enabled-on-create field the loader can rely on, so it cannot force a new group or rule to be created disabled. A custom IOA group has **no effect until it is assigned to a prevention policy**: an enabled but unassigned group is inert. The loader never assigns (no such request exists in its allowlist), sends only Detect rules, and anything that comes back enabled is rolled back (our own new, unassigned group) or stopped with NEEDS A PERSON |
| Response errors and dispositions | every response, 2xx included, with a non-empty or malformed `errors` field is refused before any of its data is used (a missing / null `errors` is accepted: **[ASSUMPTION]** Falcon usually sends `errors: []`, but not certainly on every endpoint). The tenant's disposition map is validated entry by entry (integer id, non-empty `label`, no duplicate ids) and must hold exactly one entry for the Detect id, labelled Detect |
| Tenant binding | after login the loader resolves the authenticated tenant CID (`GET /sensors/queries/installers/ccid/v1` **[ASSUMPTION]**; with `FALCON_MEMBER_CID` it must equal that child CID). Unresolvable = `--apply` / `--delete` / `--list` refused. Every record entry carries `tenant_cid`; every later mutation needs an exact cloud + tenant match. A record holding entries without a tenant CID (older format) is refused |
| Exact POST schemas | group bodies = exactly `name, platform, description, comment` (strings); rule bodies = exactly `name, description, comment, pattern_severity, ruletype_id, disposition_id, field_values` (+ `rulegroup_id` when sent), with `field_values` entries of exactly `name, label, type=excludable, values[{label: include/exclude, value}]`. Checked by the generator on every run (including a `--placeholders` copy), when the loader reads the payload files (refused before any request) and again in the request guard |
| Response schemas | `resources` must be present and a list; pagination must report a constant total, advance on every page, carry valid ids unique across all pages and end exactly at the total (group listing and prevention policies alike); a batch group read must return exactly one valid group per requested id (no missing, duplicate, unexpected or malformed entry), else the run aborts before the name-collision check; every prevention policy must carry an explicit `ioa_rule_groups` list; a group's rule list must be explicit. Missing / null / malformed = unknown = refuse |
| No overwrite | `--apply` refuses when a rule group with the same name exists (any owner), before creating anything |
| Safe delete | dry by default (`--delete` alone only shows); `--delete --apply` needs the record entry and the read-back above, and refuses a group that is enabled (or of unknown state), assigned to any prevention policy, or holds a rule not created by this tool; it refuses everything if the prevention-policy attachment can't be established |
| Credentials and output | any response whose values (ids and names included) contain the client id, secret, token or Basic credential stops the run: nothing from it is recorded or used, and no redacted copy is carried on. Credentials from the environment only (`FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, optional `FALCON_MEMBER_CID`); no option or file for them. The loader prints only our own names, strictly validated ids and its own messages (never server text, only HTTP status and numeric error codes), all through one redaction function (client id, secret, token, Authorization values; the environment credentials are registered with it before payloads are loaded or anything is printed, in every mode including the offline dry run); no raw tracebacks; the token is revoked at the end. The record holds no secret |
| Transport | fixed https base URL per cloud (`us-1`, `us-2`, `eu-1`, `us-gov-1`), certificate verification on, 30 s timeout, environment proxies ignored, **no redirects** followed |
| Terraform shape | every generated string is template-escaped (`${` -> `$${`, `%{` -> `%%{`, the group name included) and the file is validated against an allowlist on every run: top-level keys, the provider pin, the one resource type, group / rule / field keys, no unescaped template sequence |
| Alerts can't act | every LogScale alert `enabled: false`, the only action is the built-in email `AIA-Email-SOC` with a placeholder recipient, every alert ends with a pilot host filter |

## Route A: Terraform

1. Read the QUICKSTART step 1 checks first: deploying a rule group changes nothing by itself, but **assigning** it does.
2. Check the provider documentation for `crowdstrike_ioa_rule_group` against the [ASSUMPTION]s below; fix attribute
   names in your copy if they differ (and report them).
3. Put `aia_ioa_rule_groups.tf.json` in an **empty** Terraform working directory, configure the provider with
   credentials from the environment, `terraform init`, `terraform plan`. The plan must show **one** resource to add and
   nothing to change or destroy. Then `terraform apply`.
4. Confirm in the console: group `AIA-IOA-Windows-Detect` disabled, 24 rules, every action Detect, assigned to no
   policy. Never add a prevention-policy resource to this configuration.

## Route B: loader

```
cd crowdstrike/import
python3 -I falcon_loader.py                               # dry run, offline: what it would create
export FALCON_CLIENT_ID=... FALCON_CLIENT_SECRET=...      # API client: Custom IOA rules read+write, Prevention policies read, Sensor download read
python3 -I falcon_loader.py --cloud us-1 --preflight      # read-only: rule types / Detect id / field names, name collisions
python3 -I falcon_loader.py --cloud us-1 --apply          # create (disabled, Detect, no policy)
python3 -I falcon_loader.py --cloud us-1 --list           # what this tool created
```

Set the variables in a way that keeps them out of your shell history (e.g. `read -s`). Use an API client created for
this, and delete it afterwards.

**Fixed names / re-runs.** Names are fixed, so a second `--apply` refuses (the group exists). To reload after a pack
update: `--delete` (check the output), `--delete --apply`, then `--apply`, **from the same machine and account** (the
creation record lives there; keep it). A group you have assigned, enabled or edited, or one created elsewhere, can't
be deleted by the loader. **Stop there:** if that group is assigned to a prevention policy or enabled, it may be
protecting hosts. Don't unassign or disable it as part of a reload; agree a change plan with the Falcon owner that keeps
protection in place first. A group that is unassigned and disabled can be removed in the console. If an apply stops, the loader rolls
back only the group it created in that run after verifying it by id; anything it could not verify is reported for
manual removal.

## LogScale package

1. Run every query as a search first (QUICKSTART step 4).
2. Make a district copy with your values (the shipped files keep the placeholders):
   ```
   python3 -I gen_falcon_import.py --placeholders my_values.json --out ../../my-aia-import
   ```
   `my_values.json`: `{"IIS": "#repo=iis", "HDR_CMD": null, "PILOT_FALCON_HOSTS": "WEB-PILOT01|WEB-PILOT02",
   "PILOT_IIS_HOSTS": "web-pilot01\\.corp\\.example", "PILOT_MAILBOX": "aia-pilot@example.org"}`. `HDR_CMD: null`
   drops the three header lines (QUICKSTART step 4); host names are joined by `|`, dots written `\.`. The generator
   refuses an unfilled placeholder in the copy.
3. Zip the copy's `logscale_package/` contents and import it as a package into the repository / NG-SIEM
   **[ASSUMPTION: package import is available to you]**, or create each saved search / alert by hand from its YAML.
4. The alerts arrive **disabled**. Enable them one at a time per QUICKSTART step 5. The generated `AIA-04` keeps only
   the built-in web-root folders (`inetpub`, `wwwroot`, `htdocs`, `webapps`, `www`): for a pilot site elsewhere, add its
   folder to the `04a` list in the copy's `AIA-04` saved search and alert before importing and confirm with one search,
   or keep `AIA-04` disabled for that site.
5. **Importing again later:** the package re-import behaviour for objects with the same names is **[ASSUMPTION:
   unverified]** (it may replace local edits, enabled state or the email action). Before importing again, list the
   existing `AIA-` alerts, saved searches and actions, note local changes and which alerts are enabled, and review what
   the import would change; when in doubt, update the existing alert by hand.

## Assumptions to verify on the first run

- Terraform: provider `CrowdStrike/crowdstrike`, resource `crowdstrike_ioa_rule_group` (attributes `name`, `platform`,
  `description`, `comment`, `enabled`, `rules[]` with `name`, `description`, `comment`, `pattern_severity`, `type`,
  `action`, `enabled` and `{include, exclude}` objects `grandparent_image_filename`, `grandparent_command_line`,
  `parent_image_filename`, `parent_command_line`, `image_filename`, `command_line`, `file_path`,
  `remote_ip_address`, `remote_port`, `domain_name`); the action name `Detect`.
- API: `POST /ioarules/entities/rule-groups/v1` and `/ioarules/entities/rules/v1` body shapes (`field_values` with
  `type: excludable` and include / exclude values); new groups and rules created disabled; rule-type ids (1 Process
  Creation, 2 File Creation, 9 Network Connection, 10 Domain Name) and Detect = disposition 20 (`--preflight` checks
  these three against the tenant and refuses on a mismatch); an empty exclude may be omitted; Network Connection rules
  need no ConnectionType value; `GET /policy/combined/prevention/v1` returns `ioa_rule_groups` per policy.
- Length: 18 include / exclude regexes are longer than 256 characters (listed in the API file's
  `_aia.length_warnings`; the md assumes a 256-character cap on excludes). If the console refuses one, split it as the
  md says and report it; the STEPS_ABOVE_VERIFY exclude of 01a / 01b (about 3,000 characters) can't be split into rules.
- LogScale: package layout and schema URLs (`manifest.yaml`, `actions/`, `alerts/`, `savedQueries/`), alert fields
  (`query.queryString`, `start`, `isLive`, `throttleTimeMillis`, `throttleField`, `actions`, `labels`, `enabled`),
  email action fields, template variables. A standard alert has no separate "interval" field: the window is `start`.
- Id formats: rule group and prevention policy ids 32 lower-case hex, rule `instance_id` numeric; a rule create
  returns the rule (`instance_id`, `name`, `rulegroup_id`, `disposition_id`, `enabled`); a group read returns its
  `rules` with those fields. If a format differs, the loader refuses (fail closed): report it.
- Tenant CID: `GET /sensors/queries/installers/ccid/v1` returns one `<32-hex CID>-<checksum>` string for the
  authenticated tenant (needs the Sensor download read scope); if not, the loader refuses: report it.
- Description length: the longest generated rule description is 354 characters. Falcon's custom IOA description
  limit is not known here and is not enforced; if the console or API refuses one, report it.
- Approved-folder and deployment exclusions (APP_WRITE_PATHS, DEPLOY_PARENTS, the AIA-12a approved AI apps) are the
  md defaults: add your own in the console during Audit.

## Checks

```
python3 -I gen_falcon_import.py --check       # regenerate from the md, compare with the shipped files
python3 -I gen_falcon_import.py --selftest    # safety invariants + sync / safety mutation tests
python3 -I falcon_loader.py --selftest        # loader against a fake Falcon (no network)
```

The test lab runs all three (`testlab/checks/crowdstrike_import.py`). After editing `falcon_custom_ioa.md` or
`aia_logscale.md`, run `gen_falcon_import.py` and review the diff: `--check` fails on any drift, on a rule row the md
gained or lost, and on a row that no longer names the blocks a rule uses.
