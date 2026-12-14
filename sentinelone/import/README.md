# AIA pack: SentinelOne easy import (v0.1.2-test)

**AIA = AI-agent attack:** an intrusion run by an AI agent rather than a person (AgenticDetect-Toolkit).

Loads the STAR rules of `../aia_star_rules.md` into a SentinelOne console without retyping
each one, **watch-only**: every rule is created as **Draft**, alert only, **Treat as Threat off, Network Quarantine
off**, no response action, scoped to a site or an **existing** group you name. Nothing here has run against a real
console: every API field shape is an **[ASSUMPTION]** (list below) taken from the request templates in the rules file.
Verify them on your first run with one rule.

## Files

| File | What it is |
|---|---|
| `gen_s1_import.py` | Generator (stdlib, no network). Parses `../aia_star_rules.md` and writes `generated/`. `--check` regenerates in memory and compares byte for byte |
| `generated/<RULE>.json` | One STAR rule create request body per rule: 13 single-event (`events`), 5 correlation (AIA-06a/06b, AIA-SEQ-c1/c2/c3), 8 scheduled PowerQuery (AIA-14i/p/l, AIA-SEQ-ep/sl, AIA-SEQ-cap parts 1a / 1b / 2). Scope is the placeholder `__AIA_SITE_ID__` (a manual POST fails instead of landing at account scope) |
| `generated/manifest.json` | Source hash, per-rule file hash, type, severity, query lengths, skipped rules with the reason, the assumptions |
| `s1_loader.py` | Loader (stdlib `urllib`). Dry-run by default; `--apply` creates; `--list` / `--delete` only rules in its local creation record, re-verified live |
| `~/.aia-s1-loader/created.jsonl` (default `--record`) | The **creation record**: append-only JSON lines, mode 0600 in a 0700 folder, never in a git repository or this pack. One `created` entry per verified create (console, scope, rule id, name, description, the list of identity fields and their hash), `deleted` when the loader deletes it, `create_unverified` for a create whose id did not read back as ours. Keep it: without it the loader will not disable or delete anything |
| `../../testlab/checks/sentinelone_import.py` | Checks: `--check`, every generated body's safety fields, the test lab's S1QL lint on every body, loader selftests with a fake console (run by `run_tests.py`) |

Never edit `generated/` by hand: edit `../aia_star_rules.md` (and the test lab's `_s1.py`, as that file says), then run
`python3 -I gen_s1_import.py`. The loader refuses a generated file whose hash no longer matches the manifest.

## What every rule is, whatever the rules file says about Full mode

- `status: Draft`; the loader has **no enable call**. You Simulate and activate each rule by hand.
- `treatAsThreat: UNDEFINED`, `networkQuarantine: false`, no other response field. The import is the Audit stage; the
  Full-mode Network Quarantine on the C / D / E copies of AIA-03 and AIA-SEQ-c* (rules file) is a later, manual change
  after the rollout checklist in `../README.md` § 8.
- `queryLang: "2.0"` set explicitly (a rule stored as S1QL 1.0 silently matches nothing).
- Name = the exact "Name / alert title" from the rules file (starts with the rule id, so alert filters and routing keep
  working). AIA-SEQ-cap is three rules, `... (row limit) [part 1a|1b|2]`.
- Description = a fixed text plus the ownership marker `[aia-import:v1 rule=<id> h=<hash of name+type+query>]`.
- **Size limits** (a rule that does not fit is **skipped and reported, never truncated**): correlation sub-query
  <= 8,192 characters; every regex <= 1,000 bytes; scheduled query <= 32,768 characters **[ASSUMPTION: no documented
  limit; the shipped join form is about 28,700 characters]**. In the shipped form nothing is skipped. With
  `--pilot-host` the loader re-checks: a sub-query pushed over 8,192 is skipped (keep that rule as searches).
- Placeholders (`__aia_allow_host_n__`, `__AIA_WEBROOT_n__`, `__AIA_INTERNAL_PREFIX_n__` ...) are left as shipped: they
  match nothing. Fill them in the rules file and regenerate if you need them (QUICKSTART step 4).

## Loader safety model

| Property | How |
|---|---|
| Dry-run by default | Without `--apply` the token is not used (only registered for redaction) and nothing is sent; the plan is printed (`--write-payloads DIR` writes the exact bodies for review or for the console editor) |
| Token | Only from an environment variable (`S1_API_TOKEN`, or the name given with `--token-env`), sent only in the `Authorization: ApiToken` header; used only if every character is in `[A-Za-z0-9._~+/=-]` (anything else - quotes, backslashes, whitespace, control characters - is refused, so no encoding step can alter it), and at least 16 characters. **Every** output line (argparse usage / errors, plan lines, errors, exceptions, rule names, statuses, unsafe-state values) goes through one redaction function: the token value (raw, plus its JSON-escaped and repr-escaped forms, belt and braces) and any Authorization / ApiToken / Bearer value become `***`. The value of `S1_API_TOKEN` and of any `--token-env` variable is registered with the redactor before argv is parsed or anything is printed; in `--apply` / `--list` / `--delete` modes the token (>= 16 printable characters) and console URL are validated before any plan output |
| Console URL | `https://host[:port]` only (no http, path, query or user info). Redirects are **refused** (any 3xx stops the run), so there is no http downgrade; TLS verified with the default context; timeout 30 s (`--timeout`); environment proxies ignored unless `--use-env-proxy` |
| Fixed calls | Only `GET rules / sites / groups`, `POST rules`, `DELETE rules` (one id), `PUT rules/disable` (one id). DELETE / PUT also need the id in the creation record for this console and in the run's verified set. Anything else raises before reaching the network; there is no enable, update, group or policy call |
| Create body | Re-validated whatever the file says: exact field allowlist, Draft, UNDEFINED, `networkQuarantine` false, 2.0, Permanent, name prefix `AIA-`, size limits, scope = exactly one numeric site id **or** one group id. Scheduled rules need `--site-id` (with a group they are skipped) |
| Scope exists | `--apply` first reads the site / group by id; if it is not visible the run stops. Sites and groups are never created |
| Strict listing | Every rule listing (collision check, per-create snapshot, `--list`, `--delete`) is strict: each entry must have a string numeric `id` and a string `name`, each page a `pagination.nextCursor` (`null` = end, a new non-empty string = next page). A malformed entry, missing / invalid / repeated cursor aborts before any change |
| Never overwrite | Before creating anything, all rules visible to the token are listed. A rule with the same name (case-insensitive) aborts the **whole** run with nothing created, unless it is our own identical rule (same marker), which is reported `ALREADY PRESENT` and left alone |
| After create | Right before each POST the loader takes a complete, strict snapshot of all visible rule ids; a returned id that was already in it is **never ours** (logged `create_unverified`, run stops, nothing recorded / disabled / deleted), even if its body matches exactly. Right after the POST a second strict listing must show **exactly one** new id (not in the snapshot) with our name or marker, and it must be the returned id; two or more (a concurrent writer) = no claim at all (each logged `create_unverified`), run stops. A new id is then **read back by id** (strict: a dict body, a data list, `pagination.nextCursor` present and null, every entry an object whose string id is the requested id, identical duplicates only; anything else refuses) and must match name, description (marker), scope and every identity field of what was just sent (differing fields are named); otherwise the run stops, the id is logged as `create_unverified` and nothing is disabled or deleted. Only then is it recorded. The **read-back is authoritative** for the safety fields: status (`Draft`/`Disabled` string), `treatAsThreat` (`"UNDEFINED"`) and `networkQuarantine` (boolean `false`) must all be present, non-null, correctly typed and safe in it, and the create response must not report any of them differently: an unsafe or wrongly typed value = disable that verified, recorded rule at once, confirm by read-back, stop with **NEEDS A PERSON**; absent / null in the read-back, or a disagreement with the create response = no further creates, stop with **NEEDS A PERSON** naming the rule |
| Confirmed mutations | A 2xx is not proof. The body must be a JSON object; a non-empty `errors` or `error` field refuses; when it carries `data.affected` it must be exactly 1 **[ASSUMPTION: shape]**. When `affected` is absent (or the body is empty), the read-back below is the only confirmation: requiring a field we cannot verify without a console would break every real run. Then a read-back by id: a delete is confirmed only when the rule no longer reads back (only then is `deleted` written to the record); a disable only when the status reads `Disabled`. Otherwise the run stops and the ownership record is kept |
| Ours only | Ownership = a `created` entry in the creation record for **this console** (not closed by `deleted`) **and** a live read-back by id that still matches it: name, description, scope and the **identity hash** = SHA-256 of the canonical JSON (sorted keys) of **every field we send** (queries, severity, cool-off, correlation entity / window / sub-queries, scheduled interval / lookback / entity mappings, name, description, ...) plus the full scope. `status`, `treatAsThreat` and `networkQuarantine` are left out of the hash (a person activating the rule keeps it ours, and a rule that came back with a response switched on must still be recognised as ours so it is disabled at once); they are checked explicitly instead: after a create (unsafe on a verified new rule = disable at once, confirm by read-back, stop with **NEEDS A PERSON**) and before every delete (Treat as Threat must read `UNDEFINED` and Network Quarantine `false`, else a person changed it and removes it in the console). Each rule is re-read and re-verified immediately before its own DELETE. A field missing on read-back, or any difference = refused. The description marker is only a secondary check (it can be copied). Scope = every representation in the rule and its `filter` / `scope` objects (`siteIds` / `groupIds` / `accountIds` lists, `siteId` / `groupId` / `accountId`, `scopeLevel` + `scopeId`) must together name exactly the recorded site or group and nothing else. Query text or scope not returned, an edit by a person, another console, or no record = refused (fail closed); `--delete-all-created` skips and reports unverifiable entries. A delete naming any non-own id deletes nothing. `--delete` is a dry-run without `--apply`; each delete sends `{"filter": {"ids": [one id]}}` |

Residual risks: **single-writer assumption** - SentinelOne has no idempotency key and no conditional delete. The loader cannot prove which of two rules created in the same instant is its own, and although it re-reads and re-verifies each rule immediately before its own DELETE, a change made between that read and the DELETE is not detectable; it refuses to claim when a second new rule with our name or marker is visible right after the POST, but a concurrent writer that creates an identical rule between that listing and the read-back, or one the token cannot see, is not detectable: run the loader from one place at a time and do not create `AIA-` rules by hand during a run; losing the creation record means the loader can no longer remove its rules (do it in the console);
anyone who can write your record file could make the loader treat a matching live rule as ours (keep it 0600; the
live re-verification still has to match); the collision check sees only rules visible to the token; if the console
ignores `status: Draft` the post-create check is the only guard (it disables the verified rule and stops).

## Step by step

0. Read `../README.md` (prerequisites, classes) and the public QUICKSTART. The safe start is the QUICKSTART's four
   watch-only rules, which is the loader's default selection (`starter` = AIA-03, AIA-03e, AIA-02k, AIA-04a).
1. Check the generated files are current: `python3 -I gen_s1_import.py --check` (exit 0).
2. Dry-run and review the plan:
   `python3 -I s1_loader.py --site-id <site id> --pilot-host web-pilot01 --pilot-host web-pilot02 --write-payloads ./review`
3. Create an API token for a user who can manage STAR rules, with the least role that allows it, and put it in the
   environment without it landing in shell history (e.g. `read -rs S1_API_TOKEN; export S1_API_TOKEN`).
4. **First run: one rule.** `python3 -I s1_loader.py --console https://<console> --site-id <id> --rules AIA-03
   --pilot-host ... --apply`. In the console open the rule and verify the [ASSUMPTION]s below (Draft, S1QL 2.0, Treat
   as Threat off, Network Quarantine off, scope, description). Then add the other rules.
5. For each rule: Simulate, compare with the Event Search, then activate it **by hand** (QUICKSTART step 5).
6. `--list` shows what the loader created; `--delete <id>` / `--delete-all-created` (dry-run, then `--apply`) removes
   them. Prefer disabling in the console: deletion is permanent.

Options: `--rules` takes ids and presets (`starter`, `events`, `correlation`, `scheduled`, `all`; `AIA-SEQ-cap` = its
three parts). `--group-id` scopes to an existing group. `--copy A|R|B|C|D|E` names the rules as the pack's class
copies (`AIA-03-C High: ...`; copy A raises Medium to High, as in the rules file), for loading the same rule into
several class groups; Network Quarantine still stays off.

## Re-run behaviour

Re-running the same selection and scope **with the same creation record** is safe: our recorded, verified identical
rules are reported `ALREADY PRESENT` and nothing is created. With another record (or none) they count as name
collisions and nothing is created. After the rules file changes (new hash) the old rule has the same name, so the run **refuses** and creates
nothing. Before deleting anything: list our rules (`--list`) and check which are **Active**. Deleting is permanent and
removes that detection immediately, and the loader can delete an Active rule it created. Agree a plan that keeps
coverage (for example create the new version under a new name with `--copy`, enable it, then delete the old one), or
delete only reviewed Draft/Disabled copies **one by id** (`--delete <id>`), then re-run. Don't use `--delete-all-created`
here: it also deletes our Active rules. A run that stopped half
way lists what it created; the next run picks up the rest. The same rule in two scopes needs `--copy` (distinct names).

## Assumptions to verify on the first run

| # | [ASSUMPTION] | How to check |
|---|---|---|
| 1 | `POST /web/api/v2.1/cloud-detection/rules` with `{data, filter: {siteIds\|groupIds: [id]}}`; response `{data: {id, status, ...}}` | the first create |
| 2 | `queryLang: "2.0"` accepted on events, correlation and scheduled rules (rules file § 9 row 1) | open the rule: S1QL 2.0 |
| 3 | `status: "Draft"` accepted on create and keeps the rule inactive | rule list shows Draft |
| 4 | `treatAsThreat: "UNDEFINED"` / `networkQuarantine: false` = both off | rule's response section |
| 5 | A `description` field exists and is returned on list (ownership marker) | `--list` shows the rule as ours |
| 6 | Rule list: `GET .../cloud-detection/rules?limit=100&isLegacy=false|true&cursor=`, `{data: [...], pagination: {nextCursor}}`; both `isLegacy` values accepted | `--list`; if it errors the loader stops (fail closed) |
| 7 | `GET /web/api/v2.1/sites?siteIds=` → `{data: {sites: [...]}}`, `GET /web/api/v2.1/groups?groupIds=` → `{data: [...]}` | the scope check passes |
| 8 | Delete: `DELETE .../cloud-detection/rules` with `{filter: {ids: [id]}}`; disable: `PUT .../rules/disable` same body | delete one test rule |
| 9 | Correlation shape `correlationParams {entity, customEntity, matchInOrder, timeWindow.windowMinutes, subQueries[{matchesRequired, subQuery}]}` and the `customEntity` key name (rules file § 9 row 3) | AIA-06a in the console editor |
| 10 | Scheduled shape `scheduledParams {query, runIntervalMinutes, lookbackWindowMinutes, entityMappings}`, site scope, 1-min interval for AIA-14i/p/l, Scheduled Detections enabled (else `4000010`) | AIA-14i; then AIA-SEQ-ep |
| 11 | A ~28,700-character scheduled PowerQuery with `join` / `now()` is accepted (rules file § 9 row 13); our guard 32,768 | AIA-SEQ-ep; if refused keep it disabled, do **not** shorten it |
| 12 | Object ids are numeric strings | the ids the console shows |
| 15 | The console returns every field we sent unchanged (no added defaults inside `correlationParams` / `scheduledParams` / `coolOffSettings`); otherwise read-back verification fails closed after the first create: report the shape |
| 14 | Read-back by id: `GET .../cloud-detection/rules?ids=<id>` returns that one rule **with** its name, description, query text(s), status, `treatAsThreat`, `networkQuarantine` and scope (`siteIds` / `groupIds`, directly or under `filter` / `scope`) | the first create; if any is missing the loader stops after one rule (fail closed): report the field shape |
| 13 | `coolOffSettings.renotifyMinutes` (0 on High, 60 on Medium) | rule settings |
