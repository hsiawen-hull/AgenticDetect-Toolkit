# Sentinel import files (ARM templates)

Ready-made ARM templates for the AIA analytics rules and saved functions, generated from `../rules/*.yaml` and
`../functions/*.yaml` by `gen_sentinel_import.py` (standard-library Python; run it with `python3 -I`). Nothing in them
names an organisation: the workspace is a parameter you choose at import time.

| Folder | What | How to load it |
|---|---|---|
| `functions/` | one template per saved function (`AIA_IdentityMap`, `AIA_NetRecon`, `AIA_SEQ_*`) and `AIA_all_functions.json` with all seven | Azure portal: **Deploy a custom template** -> Build your own template in the editor -> Load file -> resource group of the Sentinel workspace, `workspace` = the workspace name. Or `az deployment group create -g <resource group> --template-file functions/AIA_all_functions.json --parameters workspace=<workspace name>` |
| `rules/` | one template per analytics rule (19) | Microsoft Sentinel -> **Analytics** -> **Import** -> pick the `.json` file(s) |

Shipped rule files: **fixed rule IDs** (the YAML `id`), **`enabled: false`**, production incident grouping, no pilot
filter. A rule is created disabled: enable it in Analytics once its watchlists (`AIA_Config`, `AIA_AssetClass`,
`AIA_Allowlist`, ...) exist and return rows.

## Import order

1. **Watchlists first** (`../watchlist_*.csv`, see `../README.md`), and wait until each returns its rows.
2. **Saved functions** (`functions/`): AIA-SEQ and AIA-14 call them; a rule that names a missing function fails
   validation on import. `AIA_all_functions.json` deploys all seven in the right order (each function after the
   functions it calls). With the single files: `AIA_IdentityMap` first, then `AIA_NetRecon`, `AIA_SEQ_ProcSteps`,
   `AIA_SEQ_WebStepsAll`, `AIA_SEQ_FileSteps`, and last `AIA_SEQ_FpSteps` and `AIA_SEQ_ImpairHost`.
3. **Rules** (`rules/`): Analytics -> Import. Then review each rule, replace the placeholders, and enable it.

**Placeholders.** The templates carry the same placeholders as the YAML (`__AIA_EXCLUDE_CMS_FOLDER_n__` in AIA-04a and
the function `AIA_SEQ_FileSteps`, `__AIA_WEBROOT_n__` in AIA-04a, AIA-04b and the AIA-SEQ functions). Left as they
are, they match nothing. Set them in the imported rule / function (see `../README.md`, "Deploy the rules"), or in the
YAML before you generate your own files; a later re-import of the shipped files puts the placeholders back.

## Pilot files: `--pilot` and `--filter`

Generate your own copies instead of editing the shipped ones:

```
python3 -I gen_sentinel_import.py --out ./pilot --pilot --filter '| where DeviceName in~ ("web01.example.org")'
```

- `--pilot` turns incident alert grouping off (one incident per alert), so every pilot alert can be reviewed on its own.
- `--filter 'KQL'` appends one final query line (for example, limit the rule to the pilot hosts). A rule whose query
  would exceed Sentinel's 10,000-character limit is skipped and reported (exit 1), never truncated.
- `--fresh-ids` gives every rule a new random ID; `--enabled` writes the rules enabled.
- `--check` compares the shipped files with a fresh generation (exit 1 on any difference); `--selftest` checks the
  query round-trip and length of every generated file.

Whole-line `//` comments are removed from the query; every other line is copied verbatim from the YAML.

## Fixed rule IDs: what that means

The shipped rule files carry the rule ID from the YAML, so:

1. **Re-importing a newer version updates the same rule and overwrites local edits** to it (a pilot filter, changed
   thresholds, grouping, enabled state). Re-apply your edits after the import, or generate the files with
   `--fresh-ids` to import a separate copy instead.
2. **Importing into a tenant that already has the rule from an earlier import** (same ID) **updates that rule in
   place**; it does not create a second copy. A rule you created by hand in the wizard has its own random ID, so
   importing the file **adds a second rule** next to it: disable or delete the hand-made one first, or you'll get
   duplicate alerts. Use `--fresh-ids` if you deliberately want a separate copy.

3. **Every rule file arrives disabled.** Re-importing an update onto a rule that is already live (same ID) therefore
   **turns that live detection off**. After every import, including updates, open the rule and check that it shows
   **Enabled** again where it was enabled before.

Saved functions are always deployed under their function alias: redeploying updates the function.
