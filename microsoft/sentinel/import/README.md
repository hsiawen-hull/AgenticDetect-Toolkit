# Sentinel import files (ARM templates)

**AIA = AI-agent attack: an intrusion run by an AI agent (an LLM-driven attack tool) rather than a person typing commands.**

Ready-made ARM templates for the AIA analytics rules and saved functions, generated from `../rules/*.yaml` and
`../functions/*.yaml` by `gen_sentinel_import.py` (standard-library Python; run it with `python3 -I`). Nothing in them
names an organisation: the workspace is a parameter you choose at import time.

| Folder | What | How to load it |
|---|---|---|
| `functions/` | one template per saved function (`AIA_IdentityMap`, `AIA_NetRecon`, `AIA_SEQ_*`) and `AIA_all_functions.json` with all seven | Azure portal: **Deploy a custom template** -> Build your own template in the editor -> Load file -> resource group of the Sentinel workspace, `workspace` = the workspace name. Or `az deployment group create -g <resource group> --template-file functions/AIA_all_functions.json --parameters workspace=<workspace name>` |
| `rules/` | one template per analytics rule (19) | Microsoft Sentinel -> **Analytics** -> **Import** -> pick the `.json` file(s) |

Shipped rule files: **fixed rule IDs** (the YAML `id`), **`enabled: false`**, production incident grouping. A rule is
created disabled: enable it in Analytics once its watchlists (`AIA_Config`, `AIA_AssetClass`, `AIA_Allowlist`, ...) exist
and return rows.

**v0.1.2-test: import the files unedited.** Nothing in a query needs replacing: the pilot scope and every site value come
from the watchlists, so re-importing a newer version (same rule IDs) changes nothing you configured.
- **Pilot:** add the column `Pilot` to `AIA_AssetClass` and put `yes` on the rows of the pilot servers (a Host is required - an IP-only pilot row is ignored; Host and IP on the
  same row). While any row says `yes`, every rule alerts only for those hosts / IPs; remove the `yes` values to go wide.
  During a pilot, AIA-06 and AIA-SCORE are built from `SecurityAlert`, which then holds only the pilot servers'
  alerts, so scores and the multi-alert view can read lower than in a full deployment. That is expected: a pilot is
  watch-only and nothing acts on it. Pilot rows need a Host: IP-only `Pilot = yes` rows are ignored, and if they are the
  only pilot rows the pilot is off and everything alerts (fail-open, never silent); the pre-flight query
  `../preflight/aia_preflight_2_watchlists.kql` flags IP-only Pilot rows (WARN).
- **Site values:** `AIA_Config` rows `WebRoot` (extra site roots, e.g. `D:\Sites`), `CmsExclude` (CMS page folders, full
  path), `DeployTool` (e.g. `msdeploy.exe`) with `DeployFolder` (e.g. `D:\Release`; they exclude only as a pair), `InternalNet` (extra internal CIDR). One row
  per value, plain text (no regex, no escaping), empty = none. See `../README.md` §4 and §11.
- **What an analyst sees:** the rule description is a short analyst text - first line `AgenticDetect-Toolkit v0.1.2-test,
  rule AIA-xx. AIA = AI-agent attack: an intrusion run by an AI agent (an LLM-driven attack tool) rather than a person
  typing commands.`, then what it catches, its severity and the first step (the long developer description stays in the YAML).
  Every alert carries the custom detail `AIA_Version` (`v0.1.2-test`), and its title starts with the exact rule ID
  (`AIA-04a`, `AIA-04b`, `AIA-03a`, `AIA-03e`, `AIA-03w`, ...).
- **Check it in your tenant:** `../replay/queries/<rule>_replay.kql` runs the same logic, read-only, over synthetic events
  with your real watchlists and says what it should return.

## Import order

1. **Watchlists first** (`../watchlist_*.csv`, see `../README.md`), and wait until each returns its rows.
2. **Saved functions** (`functions/`): AIA-SEQ and AIA-14 call them; a rule that names a missing function fails
   validation on import. `AIA_all_functions.json` deploys all seven in the right order (each function after the
   functions it calls). With the single files: `AIA_IdentityMap` first, then `AIA_NetRecon`, `AIA_SEQ_ProcSteps`,
   `AIA_SEQ_WebStepsAll`, `AIA_SEQ_FileSteps`, and last `AIA_SEQ_FpSteps` and `AIA_SEQ_ImpairHost`.
3. **Rules** (`rules/`): Analytics -> Import. Then review each rule and enable it. Do not edit the queries: configure
   the watchlists instead (above).

**No placeholders (v0.1.2-test).** The former `__AIA_EXCLUDE_CMS_FOLDER_n__`, `__AIA_WEBROOT_n__`, `__AIA_DEPLOY_TOOL_n__`,
`__AIA_EXCLUDE_DEPLOY_FOLDER_n__` and `__AIA_INTERNAL_NET_n__` are `AIA_Config` rows now; `--check` fails if a template
carries a placeholder. (The Defender queries keep theirs: Defender cannot read watchlists.)

## Pilot files: `--pilot` and `--filter`

Generate your own copies instead of editing the shipped ones:

```
python3 -I gen_sentinel_import.py --out ./pilot --pilot --filter '| where DeviceName in~ ("web01.example.org")'
```

- `--pilot` turns incident alert grouping off (one incident per alert), so every pilot alert can be reviewed on its own.
- `--filter 'KQL'` appends one final query line after the version line. **Prefer the `Pilot` column** (above): a filter
  lives in your own copy and is lost on the next re-import of the shipped files. A rule whose query would exceed
  Sentinel's 10,000-character limit is skipped and reported (exit 1), never truncated.
- `--fresh-ids` gives every rule a new random ID; `--enabled` writes the rules enabled.
- `--check` compares the shipped files with a fresh generation (exit 1 on any difference); `--selftest` checks the
  query round-trip and length of every generated file.

Whole-line `//` comments are removed from the query; every other line is copied verbatim from the YAML, followed by
`| extend AIA_Version = "v0.1.2-test"` (custom detail `AIA_Version`). The rule `description` is built from the YAML's
`analystDescription` (2-4 plain sentences; `--check` / `--selftest` fail on a missing or malformed one).

## Fixed rule IDs: what that means

The shipped rule files carry the rule ID from the YAML, so:

1. **Re-importing a newer version updates the same rule and overwrites local edits** to it (changed thresholds, grouping,
   enabled state, a `--filter` copy). The pilot scope and the site values live in the watchlists and survive; anything
   else, re-apply after the import, or generate the files with `--fresh-ids` to import a separate copy instead.
2. **Importing into a tenant that already has the rule from an earlier import** (same ID) **updates that rule in
   place**; it does not create a second copy. A rule you created by hand in the wizard has its own random ID, so
   importing the file **adds a second rule** next to it: disable or delete the hand-made one first, or you'll get
   duplicate alerts. Use `--fresh-ids` if you deliberately want a separate copy.

3. **Every rule file arrives disabled.** Re-importing an update onto a rule that is already live (same ID) therefore
   **turns that live detection off**. After every import, including updates, open the rule and check that it shows
   **Enabled** again where it was enabled before.

Saved functions are always deployed under their function alias: redeploying updates the function.
