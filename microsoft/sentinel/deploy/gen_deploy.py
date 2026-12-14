#!/usr/bin/env python3
"""gen_deploy.py - "Deploy to Azure" ARM templates for the AIA Sentinel pack (watchlists + staged rule bundles).

AIA = AI-agent attack: an intrusion run by an AI agent (an LLM-driven attack tool) rather than a person typing commands.

Usage (standard-library Python; always run with `python3 -I`):
    python3 -I gen_deploy.py              # (re)write watchlists/*.json, stage1-starter/*.json, stage2-all/*.json
    python3 -I gen_deploy.py --check      # regenerate in memory, compare with the shipped files + limits (exit 1 = problem)
    python3 -I gen_deploy.py --buttons    # print the "Deploy to Azure" markdown snippets (paste into README.md)

What it builds (nothing organisation-specific; the workspace is a deployment parameter):
  watchlists/<alias>.json  one template per watchlist the Sentinel rules / functions read by name (derived from their
                           _GetWatchlist() calls) plus AIA_Released (optional playbook). Content = the CSV template's
                           header + one clearly fake placeholder row (documentation address, example-* host) - or, for
                           AIA_Config and AIA_Released, the template's own rows (key catalogue with defaults / the
                           required marker row). Districts replace the placeholder rows.
  stage1-starter/          the QUICKSTART starter set: AIA_Config / AIA_AssetClass / AIA_Allowlist (only with
                           createPlaceholderWatchlists_OverwritesExisting = true, default FALSE: it replaces existing lists),
                           the 7 saved functions AIA-SEQ calls, and the rules AIA-03a, AIA-03e, AIA-04a, AIA-05, AIA-SEQ
                           (deployRules, default true for the first deployment; a REDEPLOY writes them disabled).
  stage2-all/              every function; the 14 stage-2 rules only with deployStage2Rules_DisablesIfRedeployed = true and
                           the 5 stage-1 rules only with includeStage1Rules_DisablesIfRedeployed = true (both default FALSE:
                           a fixed-ID re-deploy writes a rule enabled=false and would turn off a live rule); + AIA_TI and the
                           stage-1 watchlists behind the same createPlaceholderWatchlists_OverwritesExisting (default false).
Rule and function resources are taken from gen_sentinel_import.generate() (the code that writes ../import/), so their
properties are identical to the shipped import files; --check verifies that against ../import/ on disk as well.
Every rule is enabled=false. Limits checked: template size <= 4 MB, <= 800 resources, <= 256 parameters, ARM expression
strings <= 24,576 characters, no data string that ARM would evaluate as an expression ("[...]").
"""
import argparse
import csv
import importlib.util
import io
import json
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SENTINEL = os.path.dirname(HERE)
PACK = os.path.dirname(os.path.dirname(SENTINEL))
IMPORT_DIR = os.path.join(SENTINEL, "import")
RULES_DIR = os.path.join(SENTINEL, "rules")
FUNCS_DIR = os.path.join(SENTINEL, "functions")
FEED_SCRIPT = os.path.join(PACK, "analyzer", "build_feed_lists.py")

# [ASSUMPTION] Microsoft.SecurityInsights watchlists GA API with rawContent / contentType / itemsSearchKey /
# numberOfLinesToSkip / source / sourceType / provider (verify on the first deployment; README "Assumptions").
WL_API = "2023-02-01"
WL_TYPE = "Microsoft.OperationalInsights/workspaces/providers/Watchlists"
# learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2023-02-01/watchlists: `source` is a REQUIRED enum
# ('Local file' | 'Remote storage'); there is no `sourceType` at this apiVersion (it appears in 2025-10-01-preview only).
WL_SOURCE = "Local file"
WL_REQUIRED = ("displayName", "itemsSearchKey", "provider", "source")
FUNC_TYPE = "Microsoft.OperationalInsights/workspaces/savedSearches"
RELEASE_TAG = "v0.1.2-test"     # buttons / CLI lines deploy exactly this reviewed release (a newer release gets its own)
RAW_REPO = "https://raw.githubusercontent.com/hsiawen-hull/AgenticDetect-Toolkit/"
PUBLIC_BASE = RAW_REPO + RELEASE_TAG + "/microsoft/sentinel/deploy/"
PORTAL = "https://portal.azure.com/#create/Microsoft.Template/uri/"
BUTTON_IMG = "https://aka.ms/deploytoazurebutton"

# ARM limits (Azure Resource Manager "Template limits", Microsoft Learn)
MAX_TEMPLATE_BYTES = 4 * 1024 * 1024
MAX_RESOURCES = 800
MAX_PARAMETERS = 256
MAX_EXPRESSION = 24576

STAGE1_RULES = ("AIA-03a", "AIA-03e", "AIA-04a", "AIA-05", "AIA-SEQ")     # QUICKSTART step 5a, "The five starter rules"
STAGE1_WATCHLISTS = ("AIA_Config", "AIA_AssetClass", "AIA_Allowlist")      # read by every rule
STAGE2_WATCHLISTS = ("AIA_Config", "AIA_AssetClass", "AIA_Allowlist", "AIA_TI")
SHARED_FEED_LISTS = ("ARTEX_AI", "NemesIIS_IOC")     # shared with the existing hunts: standalone templates only

PH = "PLACEHOLDER ROW - replace or delete"
# deployment parameters (names say what they do: a green analyst reads them in the portal form)
P_WL = "createPlaceholderWatchlists_OverwritesExisting"
P_RULES1 = "deployRules"
P_RULES2 = "deployStage2Rules_DisablesIfRedeployed"
P_S1 = "includeStage1Rules_DisablesIfRedeployed"
P_FN = "deployFunctions_ReplacesExisting"
DESC_FN1 = ("true (default) = create the saved functions AIA-SEQ / AIA-14 call (a first deployment needs them). On a REDEPLOY it "
            "replaces any local edit to those functions and immediately changes every ENABLED rule that calls them: set false "
            "unless you mean to update them.")
DESC_FN2 = ("DEFAULT false (stage 1 already created them). true replaces the saved functions: on a REDEPLOY any local edit is "
            "lost and every ENABLED rule that calls them changes immediately. Set true only where stage 1 was never deployed "
            "(AIA-14 and AIA-SEQ need them) or to update them deliberately.")
DESC_WL = ("DEFAULT false. true REPLACES any existing AIA_Config / AIA_AssetClass / AIA_Allowlist (/ AIA_TI) watchlist with "
           "placeholder rows - your filled-in values are lost. Set true ONLY in a workspace that has no AIA watchlists yet; "
           "otherwise upload the CSV templates instead.")
DESC_WL_ONE = ("DEFAULT false (nothing is created). true REPLACES any existing %s watchlist with the placeholder content "
               "- your filled-in values are lost. Set true ONLY when Settings > Watchlists shows no such alias; otherwise "
               "add rows through the portal or upload the CSV template.")
DESC_R1 = ("true (default) = create the five starter rules, DISABLED. On a REDEPLOY set false: a redeployment writes them "
           "disabled again (turns off a rule you enabled) and replaces local edits.")
DESC_R2 = ("DEFAULT false. Set true on your FIRST stage-2 deployment to create the 14 stage-2 rules, DISABLED. A REDEPLOY "
           "with true writes them disabled again (turns off rules you enabled) and replaces local edits.")
DESC_S1 = ("DEFAULT false. true also (re)creates the five stage-1 rules, DISABLED: on a REDEPLOY an enabled stage-1 rule is turned off. "
           "Use true only where stage 1 was never deployed.")
# alias -> (CSV template or None, SearchKey, rows mode, placeholder row dict, description)
WATCHLISTS = {
    "AIA_Config": ("watchlist_AIA_Config.csv", "Key", "template", None,
                   "AIA rollout mode and site values (Key / Value). Keep Mode = Audit until the rollout checklist says "
                   "otherwise. Add one row per WebRoot / CmsExclude / DeployTool / DeployFolder / InternalNet value."),
    "AIA_AssetClass": ("watchlist_AIA_AssetClass.csv", "Class", "placeholder",
                       {"Host": "example-web01", "IP": "192.0.2.10", "Class": "B", "Owner": "PLACEHOLDER",
                        "Role": "", "Pilot": "", "Notes": PH + " (fake host, documentation address)"},
                       "AIA asset classes A-E per host / IP (untagged = B), Role, optional Pilot = yes. Replace the "
                       "placeholder row with your servers."),
    "AIA_Allowlist": ("watchlist_AIA_Allowlist.csv", "Value", "placeholder",
                      {"Value": "192.0.2.1", "Type": "Example", "Owner": "PLACEHOLDER",
                       "Reason": PH + " (Type Example is read by no rule)", "Expires": ""},
                      "AIA allowlist (Type IP, CIDR, Host, LLMHost, Proxy, OwnNet). Replace the placeholder row."),
    "AIA_TI": ("watchlist_AIA_TI.csv", "ip", "placeholder",
               {"ip": "192.0.2.254", "Category": "example", "Source": "PLACEHOLDER", "Basis": PH + " (documentation address)"},
               "Optional: your own threat-intel addresses for AIA-11 (single addresses only)."),
    "AIA_Released": ("watchlist_AIA_Released.csv", "IP", "template", None,
                     "Release watermark for the OPTIONAL firewall-block playbook. Keep the 0.0.0.0 marker row."),
    "ARTEX_AI": (None, "ip", "placeholder",
                 {"ip": "192.0.2.253", "cluster": "placeholder", "source": "PLACEHOLDER - upload the build_feed_lists.py output",
                  "added": ""},
                 "Optional AIA-11 feed list (shared with the ARTEX hunts). Do NOT deploy over an existing ARTEX_AI list."),
    "NemesIIS_IOC": (None, "ip", "placeholder",
                     {"ip": "192.0.2.252", "category": "placeholder",
                      "source": "PLACEHOLDER - upload the build_feed_lists.py output", "added": ""},
                     "Optional AIA-11 feed list (shared with the NemesIIS hunts). Do NOT deploy over an existing list."),
}

STAGES = {
    "stage1-starter/aia_stage1_starter.json": {
        "rules": STAGE1_RULES, "watchlists": STAGE1_WATCHLISTS, "stage1Param": False,
        "description": "AIA stage 1 (starter): the 7 saved functions AIA-SEQ calls and the rules AIA-03a, AIA-03e, AIA-04a, "
                       "AIA-05, AIA-SEQ (deployRules), all DISABLED; placeholder watchlists only with "
                       "createPlaceholderWatchlists_OverwritesExisting = true (replaces existing lists)."},
    "stage2-all/aia_stage2_all.json": {
        "rules": None, "watchlists": STAGE2_WATCHLISTS, "stage1Param": True,
        "description": "AIA stage 2 (all): every AIA saved function; the 14 stage-2 rules only with "
                       "deployStage2Rules_DisablesIfRedeployed = true, the five stage-1 rules only with "
                       "includeStage1Rules_DisablesIfRedeployed = true (all DISABLED); placeholder watchlists only with "
                       "createPlaceholderWatchlists_OverwritesExisting = true (replaces existing lists)."},
}


def _load_mod(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gen_import():
    return _load_mod(os.path.join(IMPORT_DIR, "gen_sentinel_import.py"), "aia_deploy_gen_import")


def rules_watchlists():
    """Watchlist aliases the shipped rules + functions read by name (_GetWatchlist('X'))."""
    names = set()
    for d in (RULES_DIR, FUNCS_DIR):
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".yaml"):
                names |= set(re.findall(r"_GetWatchlist\('([A-Za-z0-9_]+)'\)", open(os.path.join(d, fn), encoding="utf-8").read()))
    return names


def feed_headers():
    """ARTEX_AI / NemesIIS_IOC headers as analyzer/build_feed_lists.py writes them."""
    text = open(FEED_SCRIPT, encoding="utf-8").read()
    out = {}
    for alias in SHARED_FEED_LISTS:
        m = re.search(r'"%s\.csv":\s*\(\[([^\]]*)\]' % re.escape(alias), text)
        if not m:
            raise SystemExit("error: header of %s.csv not found in %s" % (alias, FEED_SCRIPT))
        out[alias] = re.findall(r'"([^"]*)"', m.group(1))
    return out


def read_csv(name):
    with open(os.path.join(SENTINEL, name), encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    return rows[0], [r for r in rows[1:] if any(c.strip() for c in r)]


def watchlist_content(alias):
    """(header, rows) of the watchlist as deployed."""
    src, _key, mode, ph, _d = WATCHLISTS[alias]
    if src:
        header, trows = read_csv(src)
    else:
        header, trows = feed_headers()[alias], []
    if mode == "template":
        return header, trows
    if set(ph) != set(header):
        raise SystemExit("error: %s placeholder columns %s differ from the header %s" % (alias, sorted(ph), header))
    return header, [[ph[c] for c in header]]


def raw_csv(header, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(header)
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def watchlist_resource(alias, condition=None):
    src, key, _m, _p, desc = WATCHLISTS[alias]
    header, rows = watchlist_content(alias)
    if key not in header:
        raise SystemExit("error: %s SearchKey %s not in header %s" % (alias, key, header))
    r = {"type": WL_TYPE, "apiVersion": WL_API,
         "name": "[concat(parameters('workspace'), '/Microsoft.SecurityInsights/%s')]" % alias,
         "properties": {"displayName": alias, "watchlistAlias": alias, "provider": "AgenticDetect-Toolkit",
                        "source": WL_SOURCE, "description": desc,
                        "itemsSearchKey": key, "contentType": "text/csv", "numberOfLinesToSkip": 0,
                        "rawContent": raw_csv(header, rows)}}
    if condition:
        r = dict([("condition", condition)] + list(r.items()))
    return r


def base_template(description, params):
    p = {"workspace": {"type": "String", "metadata": {"description": "Name of the Log Analytics workspace that has Microsoft "
                                                                     "Sentinel (same resource group as this deployment)"}}}
    p.update(params)
    return {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "contentVersion": "1.0.0.0", "metadata": {"description": description, "generator": "microsoft/sentinel/deploy/gen_deploy.py"},
            "parameters": p, "resources": []}


def dump(t):
    return json.dumps(t, indent=2, ensure_ascii=True) + "\n"


def import_parts():
    """(rule resources by title ID, rule file stem by title ID, function resources in deployment order)."""
    g = gen_import()
    load, _how = g._loader()
    files, _msgs, skipped = g.generate(RULES_DIR, FUNCS_DIR, load)
    if skipped:
        raise SystemExit("error: gen_sentinel_import skipped %d file(s)" % skipped)
    rules, stems = {}, {}
    for rel, text in sorted(files.items()):
        if rel.startswith("rules/"):
            stem = rel[6:-5]
            rid = g.rule_id_of(stem)
            rules[rid] = json.loads(text)["resources"][0]
            stems[rid] = stem
    funcs = json.loads(files["functions/" + g.ALL_FUNCTIONS])["resources"]
    return rules, stems, funcs, files


def rule_param(st, rid):
    """The opt-in parameter that gates rule rid in stage st (every rule is gated)."""
    if not st["stage1Param"]:
        return P_RULES1
    return P_S1 if rid in STAGE1_RULES else P_RULES2


def build():
    """{relative path: text}."""
    out = {}
    wl_names = sorted(rules_watchlists() | {"AIA_Released"})
    for alias in wl_names:
        if alias not in WATCHLISTS:
            raise SystemExit("error: the rules read watchlist %s but gen_deploy.py has no definition for it" % alias)
        t = base_template("AIA watchlist %s (AgenticDetect-Toolkit). Creates the list only with %s = true, which "
                          "REPLACES an existing list of that alias: use it only when the alias does not exist." % (alias, P_WL),
                          {P_WL: {"type": "Bool", "defaultValue": False, "metadata": {"description": DESC_WL_ONE % alias}}})
        t["resources"] = [watchlist_resource(alias, "[parameters('%s')]" % P_WL)]
        out["watchlists/%s.json" % alias] = dump(t)
    rules, _stems, funcs, _files = import_parts()
    aliases = [f["properties"]["functionAlias"] for f in funcs]
    for rel, st in STAGES.items():
        params = {P_WL: {"type": "Bool", "defaultValue": False, "metadata": {"description": DESC_WL}}}
        if st["stage1Param"]:
            params[P_RULES2] = {"type": "Bool", "defaultValue": False, "metadata": {"description": DESC_R2}}
            params[P_S1] = {"type": "Bool", "defaultValue": False, "metadata": {"description": DESC_S1}}
            params[P_FN] = {"type": "Bool", "defaultValue": False, "metadata": {"description": DESC_FN2}}
        else:
            params[P_RULES1] = {"type": "Bool", "defaultValue": True, "metadata": {"description": DESC_R1}}
            params[P_FN] = {"type": "Bool", "defaultValue": True, "metadata": {"description": DESC_FN1}}
        t = base_template(st["description"], params)
        res = [watchlist_resource(a, "[parameters('%s')]" % P_WL) for a in st["watchlists"]]
        wanted = st["rules"] or sorted(rules)
        needed_funcs = set()
        rule_res = []
        for rid in wanted:
            r = json.loads(json.dumps(rules[rid]))
            calls = [a for a in aliases if re.search(r"\b%s\b" % re.escape(a), r["properties"]["query"])]
            needed_funcs |= set(calls)
            if calls:
                r["dependsOn"] = ["[resourceId('%s', parameters('workspace'), '%s')]" % (FUNC_TYPE, a) for a in calls]
            r = dict([("condition", "[parameters('%s')]" % rule_param(st, rid))] + list(r.items()))
            rule_res.append(r)
        # functions: the ones the stage's rules call, plus every function those call (closure), in import order
        changed = True
        while changed:
            changed = False
            for f in funcs:
                if f["properties"]["functionAlias"] in needed_funcs:
                    for a in aliases:
                        if a not in needed_funcs and re.search(r"\b%s\b" % re.escape(a), f["properties"]["query"]):
                            needed_funcs.add(a)
                            changed = True
        if st["rules"] is None:
            needed_funcs = set(aliases)
        res += [dict([("condition", "[parameters('%s')]" % P_FN)] + list(json.loads(json.dumps(f)).items()))
                for f in funcs if f["properties"]["functionAlias"] in needed_funcs]
        t["resources"] = res + rule_res
        out[rel] = dump(t)
    return out


def cli_line(rel, text):
    """The az CLI equivalent of the button: same raw URL, every opt-in parameter spelled out with its safe default."""
    ps = json.loads(text)["parameters"]
    opts = " ".join("%s=%s" % (k, str(v["defaultValue"]).lower()) for k, v in ps.items() if k != "workspace")
    return ("az deployment group create -g <resource-group> --template-uri %s --parameters workspace=<workspace-name>%s"
            % (PUBLIC_BASE + rel, (" " + opts) if opts else ""))


def cli_cell(rel, text):
    """The CLI column. Bundles: every opt-in at its safe default. A standalone watchlist template with its default (false)
    creates nothing, so its row gives the first-creation command (true) and the warning instead; the shared feed lists say
    to reuse an existing list."""
    if not rel.startswith("watchlists/"):
        return "`%s`" % cli_line(rel, text)
    alias = rel[len("watchlists/"):-len(".json")]
    create = "`%s`" % cli_line(rel, text).replace("%s=false" % P_WL, "%s=true" % P_WL)
    if alias in SHARED_FEED_LISTS:
        return ("Reuse the existing list unchanged; create it only if the alias doesn't exist: %s (true REPLACES an existing "
                "list and its contents)" % create)
    return ("First creation: %s - only when this alias does not exist yet: true REPLACES an existing list and its contents. "
            "(With the default false the template creates nothing.)" % create)


def buttons():
    lines = []
    for rel, text in sorted(build().items()):
        url = PUBLIC_BASE + rel
        lines.append("| `%s` | [![Deploy to Azure](%s)](%s%s) | %s |" % (
            rel, BUTTON_IMG, PORTAL, urllib.parse.quote(url, safe=""), cli_cell(rel, text)))
    return lines


def _strings(x):
    if isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v)
    elif isinstance(x, str):
        yield x


def problems(files):
    probs = []
    rules, stems, funcs, gfiles = import_parts()
    shipped_imp = {}
    for rid, stem in stems.items():
        p = os.path.join(IMPORT_DIR, "rules", stem + ".json")
        if not os.path.isfile(p):
            probs.append("import/rules/%s.json missing (run gen_sentinel_import.py)" % stem)
            continue
        shipped_imp[rid] = json.load(open(p, encoding="utf-8"))["resources"][0]
    ship_funcs = {}
    pf = os.path.join(IMPORT_DIR, "functions", "AIA_all_functions.json")
    if os.path.isfile(pf):
        ship_funcs = {r["properties"]["functionAlias"]: r for r in json.load(open(pf, encoding="utf-8"))["resources"]}
    for rel, text in sorted(files.items()):
        size = len(text.encode("utf-8"))
        t = json.loads(text)
        if size > MAX_TEMPLATE_BYTES:
            probs.append("%s: %d bytes > ARM template limit %d" % (rel, size, MAX_TEMPLATE_BYTES))
        if len(t["resources"]) > MAX_RESOURCES:
            probs.append("%s: %d resources > %d" % (rel, len(t["resources"]), MAX_RESOURCES))
        if len(t["parameters"]) > MAX_PARAMETERS:
            probs.append("%s: too many parameters" % rel)
        for s in _strings(t):
            if s.startswith("[") and not s.startswith("[["):
                if not re.match(r"^\[(concat|resourceId|parameters)\(", s) or not s.endswith("]"):
                    probs.append("%s: string %r would be evaluated as an ARM expression" % (rel, s[:60]))
                elif len(s) > MAX_EXPRESSION:
                    probs.append("%s: ARM expression over %d characters" % (rel, MAX_EXPRESSION))
        for r in t["resources"]:
            if r["type"].endswith("/alertRules"):
                if r["properties"].get("enabled") is not False:
                    probs.append("%s: rule %s is not enabled=false" % (rel, r["properties"].get("displayName")))
                rid = next((k for k, v in rules.items() if v["name"] == r["name"]), None)
                if rid is None or rid not in shipped_imp:
                    probs.append("%s: rule %s not found in import/rules" % (rel, r["name"]))
                    continue
                for k in ("id", "name", "type", "kind", "apiVersion", "properties"):
                    if r.get(k) != shipped_imp[rid].get(k):
                        probs.append("%s: rule %s %s differs from import/rules/%s.json" % (rel, rid, k, stems[rid]))
                for dep in r.get("dependsOn", []):
                    a = re.search(r"'([A-Za-z0-9_]+)'\)\]$", dep).group(1)
                    if not any(x["type"] == FUNC_TYPE and x["properties"]["functionAlias"] == a for x in t["resources"]):
                        probs.append("%s: rule %s depends on function %s, not in the template" % (rel, rid, a))
            elif r["type"] == FUNC_TYPE:
                a = r["properties"]["functionAlias"]
                if r.get("condition") != "[parameters('%s')]" % P_FN:
                    probs.append("%s: function %s deploys without the %s gate" % (rel, a, P_FN))
                if ship_funcs.get(a) != {k: v for k, v in r.items() if k != "condition"}:
                    probs.append("%s: function %s differs from import/functions/AIA_all_functions.json" % (rel, a))
            elif r["type"] == WL_TYPE:
                wp = r["properties"]
                if r["apiVersion"] != WL_API or not wp.get("rawContent") or not r.get("name"):
                    probs.append("%s: watchlist resource malformed" % rel)
                for k in WL_REQUIRED:
                    if not wp.get(k):
                        probs.append("%s: watchlist %s lacks required property %s (apiVersion %s)" % (rel, r.get("name"), k, WL_API))
                if wp.get("source") != WL_SOURCE:
                    probs.append("%s: watchlist source %r - must be 'Local file' at apiVersion %s" % (rel, wp.get("source"), WL_API))
                if "sourceType" in wp:
                    probs.append("%s: watchlist has sourceType, which does not exist at apiVersion %s" % (rel, WL_API))
                body = r["properties"]["rawContent"]
                ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", body)
                bad = [i for i in ips if not re.match(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.", i)
                       and i not in ("0.0.0.0", "100.64.0.0")]     # marker row; the InternalNet example range name
                if bad:
                    probs.append("%s: non-documentation address(es) in watchlist content: %s" % (rel, bad))
    # stage contents
    s1 = json.loads(files["stage1-starter/aia_stage1_starter.json"])
    got = sorted(rid for rid, v in rules.items() if any(x.get("name") == v["name"] for x in s1["resources"]))
    if got != sorted(STAGE1_RULES):
        probs.append("stage 1 rules %s != %s" % (got, sorted(STAGE1_RULES)))
    s2 = json.loads(files["stage2-all/aia_stage2_all.json"])
    n2 = sum(1 for x in s2["resources"] if x["type"].endswith("/alertRules"))
    if n2 != len(rules):
        probs.append("stage 2 has %d rules, the pack %d" % (n2, len(rules)))
    if sum(1 for x in s2["resources"] if x["type"] == FUNC_TYPE) != len(funcs):
        probs.append("stage 2 does not carry every saved function")
    for x in s2["resources"]:
        isr = x["type"].endswith("/alertRules")
        rid = next((k for k, v in rules.items() if v["name"] == x.get("name")), None) if isr else None
        want = "[parameters('%s')]" % (P_S1 if rid in STAGE1_RULES else P_RULES2)
        if isr and x.get("condition") != want:
            probs.append("stage 2: rule %s condition %r (want %r)" % (rid, x.get("condition"), want))
    want_params = {"stage1-starter/aia_stage1_starter.json": {P_WL: False, P_RULES1: True, P_FN: True},
                   "stage2-all/aia_stage2_all.json": {P_WL: False, P_RULES2: False, P_S1: False, P_FN: False}}
    want_params.update({rel: {P_WL: False} for rel in files if rel.startswith("watchlists/")})
    for rel, want in want_params.items():
        ps = json.loads(files[rel])["parameters"]
        for name, dflt in want.items():
            if name not in ps or ps[name].get("defaultValue") is not dflt:
                probs.append("%s: parameter %s missing or its default is not %s" % (rel, name, dflt))
        if "REPLACES" not in ps.get(P_WL, {}).get("metadata", {}).get("description", ""):
            probs.append("%s: %s description must say it REPLACES existing lists" % (rel, P_WL))
        for name in want:
            if name != P_WL and "REDEPLOY" not in ps.get(name, {}).get("metadata", {}).get("description", ""):
                probs.append("%s: %s description must say what a REDEPLOY does" % (rel, name))
        fd = ps.get(P_FN, {}).get("metadata", {}).get("description", "")
        if P_FN in want and not ("replaces" in fd and "ENABLED" in fd and "REDEPLOY" in fd):
            probs.append("%s: %s description must say a REDEPLOY replaces local edits and changes ENABLED rules" % (rel, P_FN))
        if set(ps) != {"workspace"} | set(want):
            probs.append("%s: unexpected parameters %s" % (rel, sorted(set(ps) - {"workspace"} - set(want))))
    for rel in sorted(set(STAGES) | {r for r in files if r.startswith("watchlists/")}):
        for x in json.loads(files[rel])["resources"]:
            if x["type"] == WL_TYPE and x.get("condition") != "[parameters('%s')]" % P_WL:
                probs.append("%s: watchlist %s not behind %s" % (rel, x["name"], P_WL))
            if x["type"] == FUNC_TYPE and x.get("condition") != "[parameters('%s')]" % P_FN:
                probs.append("%s: saved function %s deploys without %s" % (rel, x["name"], P_FN))
            if x["type"].endswith("/alertRules") and not x.get("condition"):
                probs.append("%s: rule %s deploys unconditionally (every rule needs an opt-in parameter)" % (rel, x["name"]))
            if rel in STAGES and x["type"] == WL_TYPE and any(a in x["name"] for a in SHARED_FEED_LISTS + ("AIA_Released",)):
                probs.append("%s: a shared / playbook watchlist is in a stage bundle" % rel)
    # every watchlist the rules read has a standalone template; README carries every button
    for a in rules_watchlists():
        if "watchlists/%s.json" % a not in files:
            probs.append("no watchlist template for %s (read by the rules)" % a)
    readme = os.path.join(HERE, "README.md")
    rtext = open(readme, encoding="utf-8").read() if os.path.isfile(readme) else ""
    for line in buttons():
        if line not in rtext:
            probs.append("README.md is missing the button line for %s (python3 -I gen_deploy.py --buttons)" % line.split("`")[1])
    # every raw template URL (button-encoded or plain) is pinned to RELEASE_TAG - never a branch
    for m in re.finditer(r"https(?::|%3A)(?://|%2F%2F)raw\.githubusercontent\.com(?:/|%2F)[^)\s`|]+", rtext):
        u = urllib.parse.unquote(m.group(0))
        if not u.startswith(RAW_REPO + RELEASE_TAG + "/"):
            probs.append("README.md raw URL not pinned to %s: %s" % (RELEASE_TAG, u[:110]))
    for m in re.finditer(re.escape(PORTAL) + r"(https[^)\s]+)", rtext):
        url = urllib.parse.unquote(m.group(1))
        if not url.startswith(PUBLIC_BASE) or url[len(PUBLIC_BASE):] not in files:
            probs.append("README.md button points at %s, which is not a generated template" % url)
    return probs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=HERE)
    ap.add_argument("--check", action="store_true", help="compare the shipped files with a fresh generation + limits")
    ap.add_argument("--buttons", action="store_true", help="print the Deploy to Azure markdown rows")
    a = ap.parse_args(argv)
    if a.buttons:
        print("\n".join(buttons()))
        return 0
    files = build()
    if a.check:
        probs = problems(files)
        for rel, text in sorted(files.items()):
            p = os.path.join(a.out, rel)
            if not os.path.isfile(p):
                probs.append("%s: generated but not shipped" % rel)
            elif open(p, encoding="utf-8", newline="").read() != text:
                probs.append("%s: shipped file differs from a fresh generation (re-run gen_deploy.py)" % rel)
        for sub in ("watchlists", "stage1-starter", "stage2-all"):
            d = os.path.join(a.out, sub)
            for fn in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                if fn.endswith(".json") and "%s/%s" % (sub, fn) not in files:
                    probs.append("%s/%s: shipped but not generated (stale)" % (sub, fn))
        for rel, text in sorted(files.items()):
            t = json.loads(text)
            print("      %-40s %8d bytes (%.1f%% of 4 MB), %2d resources" % (
                rel, len(text.encode("utf-8")), 100.0 * len(text.encode("utf-8")) / MAX_TEMPLATE_BYTES, len(t["resources"])))
        for p in probs:
            print("PROBLEM " + p)
        print("check: %s" % ("OK" if not probs else "FAIL"))
        return 1 if probs else 0
    for rel, text in sorted(files.items()):
        p = os.path.join(a.out, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print("OK    %s (%d bytes)" % (rel, len(text.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
