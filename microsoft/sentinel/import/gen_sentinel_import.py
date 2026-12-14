#!/usr/bin/env python3
"""gen_sentinel_import.py - Microsoft Sentinel ARM import files for the AIA analytics rules and saved functions.

Usage (standard-library Python; always run with `python3 -I`):
    python3 -I gen_sentinel_import.py [--rules DIR] [--functions DIR] [--out DIR]
                                      [--pilot] [--filter 'KQL'] [--fresh-ids] [--enabled]
    python3 -I gen_sentinel_import.py --check        # regenerate in memory, compare with the shipped files (exit 1 = drift)

Defaults: --rules ../rules, --functions ../functions, --out this folder (writes rules/<rule>.json and
functions/<function>.json + functions/AIA_all_functions.json).

Rules: one ARM template per rule for Sentinel -> Analytics -> Import (schema 2019-04-01, parameter `workspace`, resource
Microsoft.OperationalInsights/workspaces/providers/alertRules, apiVersion 2023-02-01-preview, kind NRT or Scheduled from
the YAML). The rule id/name is the YAML `id` (FIXED IDs: re-importing updates the same rule); --fresh-ids gives new random
ids. Every rule is written **enabled: false** unless --enabled. Whole-line `//` comments are stripped from the query (the
rest is copied verbatim); a rule whose query is still over 10,000 characters is skipped and reported (exit 1), never
truncated.
    --pilot    incident alert grouping off (one incident per alert), the pilot setting.
    --filter   one KQL line appended as the final query line, e.g. '| where DeviceName in~ ("web01.example.org")'.
Functions: one ARM template per saved function (Microsoft.OperationalInsights/workspaces/savedSearches, apiVersion
2020-08-01: functionAlias, category, displayName, query, functionParameters) plus one template holding all of them.
Deploy the functions FIRST (Azure portal "Deploy a custom template", or `az deployment group create`), then import the
rules. No organisation data is read or written: the workspace is chosen at import / deployment time.

v0.1.2-test (easy import): the rule `description` is the short ANALYST text - first line "AgenticDetect-Toolkit
v<TOOLKIT_VERSION>, rule <ID>. AIA = AI-agent attack: ..." (the AIA definition, AIA_DEFINITION; ID = the alert-title rule ID), then the YAML `analystDescription` (2-4 plain sentences: what
it catches, severity, first step); the long developer `description` stays in the YAML only. Every rule query gets one final
line `| extend AIA_Version = "v<TOOLKIT_VERSION>"` and the custom detail AIA_Version. Site values (web roots, CMS / deploy
exclusions, internal ranges) and the pilot scope come from the AIA_Config / AIA_AssetClass watchlists, so the shipped files
are imported unedited. --check / --selftest verify all of it.

YAML is read with the test lab's standard-library loader (testlab/miniyaml.py, found by walking up from this file);
PyYAML is used only if miniyaml is not found. `--selftest` additionally cross-checks miniyaml against PyYAML when both exist.
"""
import argparse
import json
import os
import re
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
LIMIT = 10000
OPS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}
SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
RULE_API = "2023-02-01-preview"
FUNC_API = "2020-08-01"
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ALL_FUNCTIONS = "AIA_all_functions.json"
# copied verbatim from the YAML when present (ARM alertRules property names)
COPY_KEYS = ("entityMappings", "customDetails", "alertDetailsOverride", "eventGroupingSettings")
DEFAULT_SUPPRESSION = ("PT5H", False)     # Sentinel's own defaults (5 h, suppression off); both are required properties
TOOLKIT_VERSION = "0.1.2-test"
VERSION_LINE = '| extend AIA_Version = "v%s"' % TOOLKIT_VERSION
TITLE_ID = {}                             # file ID -> title rule ID (empty since AIA-03b was renamed AIA-03w)
ANALYST_MAX = 1000
DESCRIPTION_MAX = 5000                    # Sentinel analytics-rule description limit
AIA_DEFINITION = ("AIA = AI-agent attack: an intrusion run by an AI agent (an LLM-driven attack tool) rather than a person "
                  "typing commands.")



# ATT&CK technique -> parent tactics (Sentinel tactic names) for every technique the pack uses.
TECHNIQUE_TACTICS = {
    "T1003": ["CredentialAccess"], "T1016": ["Discovery"], "T1018": ["Discovery"], "T1021": ["LateralMovement"],
    "T1027": ["DefenseEvasion"], "T1033": ["Discovery"], "T1036": ["DefenseEvasion"], "T1046": ["Discovery"],
    "T1047": ["Execution"], "T1053": ["Execution", "Persistence", "PrivilegeEscalation"], "T1057": ["Discovery"],
    "T1059": ["Execution"], "T1068": ["PrivilegeEscalation"], "T1070": ["DefenseEvasion"],
    "T1071": ["CommandAndControl"], "T1078": ["DefenseEvasion", "Persistence", "PrivilegeEscalation", "InitialAccess"],
    "T1082": ["Discovery"], "T1083": ["Discovery"], "T1087": ["Discovery"], "T1090": ["CommandAndControl"],
    "T1102": ["CommandAndControl"], "T1105": ["CommandAndControl"], "T1110": ["CredentialAccess"],
    "T1112": ["DefenseEvasion"], "T1136": ["Persistence"], "T1140": ["DefenseEvasion"],
    "T1190": ["InitialAccess"], "T1204": ["Execution"], "T1505": ["Persistence"],
    "T1543": ["Persistence", "PrivilegeEscalation"], "T1547": ["Persistence", "PrivilegeEscalation"],
    "T1552": ["CredentialAccess"], "T1558": ["CredentialAccess"], "T1562": ["DefenseEvasion"],
    "T1567": ["Exfiltration"], "T1569": ["Execution"], "T1570": ["LateralMovement"], "T1583": ["ResourceDevelopment"],
    "T1588": ["ResourceDevelopment"], "T1590": ["Reconnaissance"], "T1592": ["Reconnaissance"],
    "T1595": ["Reconnaissance"],
}

def _find_miniyaml():
    d = HERE
    for _ in range(6):
        p = os.path.join(d, "testlab", "miniyaml.py")
        if os.path.isfile(p):
            return p
        d = os.path.dirname(d)
    return None


def _loader():
    p = _find_miniyaml()
    if p:
        import importlib.util
        spec = importlib.util.spec_from_file_location("aia_miniyaml", p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.loads, "miniyaml (%s)" % os.path.relpath(p, HERE)
    try:
        import yaml
    except ImportError:
        sys.exit("error: neither testlab/miniyaml.py (repository layout) nor PyYAML found")
    return yaml.safe_load, "PyYAML"


def iso(d):
    """Sentinel YAML duration (5m, 2h, 1d) -> ISO-8601 (PT5M, PT2H, P1D)."""
    m = re.fullmatch(r"(\d+)([mhd])", str(d).strip())
    if not m:
        raise ValueError("unrecognised duration %r" % (d,))
    n, u = m.groups()
    return "P%sD" % n if u == "d" else "PT%s%s" % (n, u.upper())


def strip_comment_lines(q):
    """Drop whole-line // comments; every other line (blank lines included) is kept verbatim (KQL string literals
    cannot span lines, so a line starting with // is always a comment). Trailing comments are kept."""
    out = []
    for line in q.split("\n"):
        if line.strip().startswith("//"):
            continue
        out.append(line)
    return "\n".join(out)


def _workspace_id(kind_path, name):
    return "[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', parameters('workspace'), " \
           "'Microsoft.SecurityInsights'),'/%s/%s')]" % (kind_path, name)


def rule_id_of(stem):
    """The alert-title rule ID of a rule file stem (AIA-04a_..., AIA-03b_... -> AIA-03w)."""
    fid = stem.split("_")[0]
    return TITLE_ID.get(fid, fid)


def analyst_problems(y, rid):
    """The analystDescription contract: present, one paragraph, 2-4 plain sentences, <= ANALYST_MAX characters, names no
    placeholder and carries no markdown."""
    a = str(y.get("analystDescription") or "").strip()
    if not a:
        return ["%s: no analystDescription (2-4 plain sentences: what it catches, severity, first step)" % rid]
    probs = []
    n = len([x for x in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", a) if x.strip()])
    if not 2 <= n <= 4:
        probs.append("%s: analystDescription has %d sentences (2-4)" % (rid, n))
    if "\n" in a or len(a) > ANALYST_MAX or re.search(r"[`*#]|__AIA_|\]\(", a):
        probs.append("%s: analystDescription must be one plain paragraph <= %d characters (no markdown, no placeholder)" % (
            rid, ANALYST_MAX))
    if not re.search(r"\bFirst step\b", a) or not re.search(r"\b(High|Medium|Low)\b", a):
        probs.append("%s: analystDescription must give the severity and the first step" % rid)
    return probs


def first_line(rid):
    """The description's first line: version, rule ID and the AIA definition (design decision 2026-12-13: readers don't know AIA)."""
    return "AgenticDetect-Toolkit v%s, rule %s. %s" % (TOOLKIT_VERSION, rid, AIA_DEFINITION)


def analyst_description(y, rid):
    return "%s\n%s" % (first_line(rid), str(y.get("analystDescription") or "").strip())


def shipped_query(y, filt=None):
    """The query as imported: the YAML query minus whole-line // comments, the version line, then the optional filter."""
    q = strip_comment_lines(y["query"]).rstrip("\n") + "\n" + VERSION_LINE
    if filt:
        q += "\n" + filt.strip()
    return q


def build_rule(y, pilot=False, filt=None, fresh_ids=False, enabled=False, rid_title=None):
    """(template, query length) or (None, length) when the query is over LIMIT."""
    q = shipped_query(y)
    if filt:
        q += "\n" + filt.strip()
    if len(q) > LIMIT:
        return None, len(q)
    rid = str(y["id"])
    if not GUID.match(rid):
        raise ValueError("%s: rule id is not a GUID" % y.get("name"))
    if fresh_ids:
        rid = str(uuid.uuid4())
    kind = y.get("kind", "Scheduled")
    if kind not in ("Scheduled", "NRT"):
        raise ValueError("%s: unsupported kind %r" % (y.get("name"), kind))
    sup_d = y.get("suppressionDuration")
    probs = analyst_problems(y, rid_title or y.get("name"))
    if probs:
        raise ValueError("; ".join(probs))
    p = {"displayName": y["name"], "description": analyst_description(y, rid_title), "severity": y["severity"],
         "enabled": bool(enabled), "query": q,
         "suppressionDuration": iso(sup_d) if sup_d else DEFAULT_SUPPRESSION[0],
         "suppressionEnabled": bool(y.get("suppressionEnabled", DEFAULT_SUPPRESSION[1])),
         "tactics": list(y.get("tactics") or []), "techniques": list(y.get("relevantTechniques") or [])}
    bad_t = [t for t in p["techniques"] if not re.fullmatch(r"T\d{4}", str(t))]
    if bad_t:     # apiVersion 2023-02-01-preview takes parent techniques only (no sub-technique field)
        raise ValueError("%s: techniques must be parent IDs (Txxxx): %s" % (y["name"], bad_t))
    # Sentinel refuses an import unless every technique has at least one of its ATT&CK parent tactics in `tactics`
    # ("No valid tactic corresponding to the technique ... was provided"). Unknown techniques must be added to the table.
    for t in p["techniques"]:
        parents = TECHNIQUE_TACTICS.get(str(t))
        if parents is None:
            raise ValueError("%s: technique %s is not in TECHNIQUE_TACTICS; add its ATT&CK parent tactics" % (y["name"], t))
        if not any(x in p["tactics"] for x in parents):
            raise ValueError("%s: technique %s needs one of the tactics %s in `tactics` (Sentinel rejects the import)"
                             % (y["name"], t, parents))
    if kind == "Scheduled":
        p["queryFrequency"] = iso(y["queryFrequency"])
        p["queryPeriod"] = iso(y["queryPeriod"])
        p["triggerOperator"] = OPS[str(y.get("triggerOperator", "gt"))]
        p["triggerThreshold"] = int(y.get("triggerThreshold", 0))
    for k in COPY_KEYS:
        if y.get(k):
            p[k] = json.loads(json.dumps(y[k]))
    p.setdefault("customDetails", {})["AIA_Version"] = "AIA_Version"
    ic = json.loads(json.dumps(y.get("incidentConfiguration") or {"createIncident": True}))
    g = ic.get("groupingConfiguration")
    if g and g.get("lookbackDuration"):
        g["lookbackDuration"] = iso(g["lookbackDuration"])
    if pilot:
        ic["groupingConfiguration"] = {"enabled": False, "reopenClosedIncident": False, "lookbackDuration": "PT5H",
                                       "matchingMethod": "AllEntities", "groupByEntities": [], "groupByAlertDetails": [],
                                       "groupByCustomDetails": []}
    p["incidentConfiguration"] = ic
    t = {"$schema": SCHEMA, "contentVersion": "1.0.0.0", "parameters": {"workspace": {"type": "String"}},
         "resources": [{"id": _workspace_id("alertRules", rid),
                        "name": "[concat(parameters('workspace'),'/Microsoft.SecurityInsights/%s')]" % rid,
                        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                        "kind": kind, "apiVersion": RULE_API, "properties": p}]}
    return t, len(q)


def function_resource(y):
    alias = y["functionAlias"]
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(alias)):
        raise ValueError("bad functionAlias %r" % (alias,))
    q = strip_comment_lines(y["query"]).rstrip("\n")
    props = {"category": y.get("category") or "AIA", "displayName": y.get("displayName") or alias, "query": q,
             "functionAlias": alias, "version": 2}
    if str(y.get("functionParameters") or "").strip():
        props["functionParameters"] = str(y["functionParameters"]).strip()
    return {"type": "Microsoft.OperationalInsights/workspaces/savedSearches", "apiVersion": FUNC_API,
            "name": "[concat(parameters('workspace'), '/%s')]" % alias, "properties": props}, len(q)


def function_template(resources):
    return {"$schema": SCHEMA, "contentVersion": "1.0.0.0", "parameters": {"workspace": {"type": "String"}},
            "resources": resources}


def dump(t):
    return json.dumps(t, indent=2, ensure_ascii=True) + "\n"


def generate(rules_dir, funcs_dir, load, pilot=False, filt=None, fresh_ids=False, enabled=False):
    """({relative output path: text}, [messages], skipped count)."""
    files, msgs, skipped = {}, [], 0
    for fn in sorted(os.listdir(rules_dir)):
        if not fn.endswith(".yaml"):
            continue
        y = load(open(os.path.join(rules_dir, fn), encoding="utf-8").read())
        stem = fn[:-5]
        t, n = build_rule(y, pilot, filt, fresh_ids, enabled, rid_title=rule_id_of(stem))
        if t is None:
            msgs.append("SKIP  %s: query %d chars > %d after stripping comment lines (needs a split)" % (stem, n, LIMIT))
            skipped += 1
            continue
        files["rules/%s.json" % stem] = dump(t)
        msgs.append("OK    rules/%s.json: %s, query %d chars" % (stem, y.get("kind", "Scheduled"), n))
    allres = []
    for fn in sorted(os.listdir(funcs_dir)):
        if not fn.endswith(".yaml"):
            continue
        y = load(open(os.path.join(funcs_dir, fn), encoding="utf-8").read())
        r, n = function_resource(y)
        if n > LIMIT:
            msgs.append("SKIP  function %s: body %d chars > %d" % (y["functionAlias"], n, LIMIT))
            skipped += 1
            continue
        allres.append(r)
        files["functions/%s.json" % y["functionAlias"]] = dump(function_template([r]))
        msgs.append("OK    functions/%s.json: body %d chars" % (y["functionAlias"], n))
    if allres:      # one template: a function deploys after every function its body calls (dependsOn)
        aliases = {r["properties"]["functionAlias"] for r in allres}
        dep = []
        for r in allres:
            r = json.loads(json.dumps(r))
            calls = sorted(a for a in aliases if a != r["properties"]["functionAlias"] and
                           re.search(r"\b%s\b" % re.escape(a), r["properties"]["query"]))
            if calls:
                r["dependsOn"] = ["[resourceId('Microsoft.OperationalInsights/workspaces/savedSearches', "
                                  "parameters('workspace'), '%s')]" % a for a in calls]
            dep.append(r)
        files["functions/" + ALL_FUNCTIONS] = dump(function_template(dep))
    return files, msgs, skipped


def selftest(rules_dir, funcs_dir, load, files):
    """Round-trip and limit checks on generated files. Returns problems."""
    probs = []
    try:
        import yaml as _pyyaml
    except ImportError:
        _pyyaml = None
    yamls = {}
    for d, kind in ((rules_dir, "rules"), (funcs_dir, "functions")):
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".yaml"):
                text = open(os.path.join(d, fn), encoding="utf-8").read()
                y = load(text)
                if _pyyaml is not None and _pyyaml.safe_load(text) != y:
                    probs.append("%s/%s: miniyaml and PyYAML disagree" % (kind, fn))
                yamls[(kind, fn[:-5])] = y
    for rel, text in sorted(files.items()):
        t = json.loads(text)
        for r in t["resources"]:
            q = r["properties"]["query"]
            if len(q) > LIMIT:
                probs.append("%s: query %d > %d" % (rel, len(q), LIMIT))
        if rel.startswith("rules/"):
            y = yamls[("rules", rel[6:-5])]
            want = shipped_query(y)
            p = t["resources"][0]["properties"]
            if p["query"] != want:
                probs.append("%s: query does not round-trip to the YAML query minus comment lines + the version line" % rel)
            rid = rule_id_of(rel[6:-5])
            probs += ["%s: %s" % (rel, x) for x in analyst_problems(y, rid)]
            if p.get("description") != analyst_description(y, rid) or \
                    p.get("description", "").split("\n", 1)[0] != first_line(rid):
                probs.append("%s: description is not the analyst text (first line %r)" % (rel, first_line(rid)))
            if AIA_DEFINITION not in p.get("description", "").split("\n", 1)[0]:
                probs.append("%s: the AIA definition is missing from the description's first line" % rel)
            if len(p.get("description", "")) > DESCRIPTION_MAX:
                probs.append("%s: description over %d characters" % (rel, DESCRIPTION_MAX))
            if str(y.get("description") or "").strip() and str(y["description"]).strip()[:60] in p.get("description", ""):
                probs.append("%s: the developer description leaked into the imported description" % rel)
            if (p.get("customDetails") or {}).get("AIA_Version") != "AIA_Version" or not p["query"].rstrip().endswith(VERSION_LINE):
                probs.append("%s: AIA_Version custom detail / version line missing" % rel)
            if len(p.get("customDetails") or {}) > 20:
                probs.append("%s: more than 20 custom details (Sentinel limit)" % rel)
            if re.search(r"__AIA_[A-Za-z0-9_]+__", p["query"]):
                probs.append("%s: placeholder in the imported query (site values belong in AIA_Config)" % rel)
            if t["resources"][0]["kind"] != y.get("kind", "Scheduled"):
                probs.append("%s: kind differs from the YAML" % rel)
            if str(y["id"]) not in t["resources"][0]["name"]:
                probs.append("%s: name does not carry the YAML id" % rel)
    return probs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rules", default=os.path.join(HERE, "..", "rules"))
    ap.add_argument("--functions", default=os.path.join(HERE, "..", "functions"))
    ap.add_argument("--out", default=HERE)
    ap.add_argument("--pilot", action="store_true", help="incident alert grouping off (one incident per alert)")
    ap.add_argument("--filter", help="KQL line appended as the final query line (pilot scoping)")
    ap.add_argument("--fresh-ids", action="store_true", help="new random rule ids (never updates an existing rule)")
    ap.add_argument("--enabled", action="store_true", help="write rules enabled (default: enabled = false)")
    ap.add_argument("--check", action="store_true", help="compare the shipped files in --out with a fresh generation")
    ap.add_argument("--selftest", action="store_true", help="round-trip / limit / loader cross-checks")
    a = ap.parse_args(argv)
    load, how = _loader()
    if a.check and (a.pilot or a.filter or a.fresh_ids or a.enabled):
        print("error: --check compares the shipped (default) files; no other options", file=sys.stderr)
        return 2
    files, msgs, skipped = generate(a.rules, a.functions, load, a.pilot, a.filter, a.fresh_ids, a.enabled)
    if a.check or a.selftest:
        probs = selftest(a.rules, a.functions, load, files)
        if a.check:
            shipped = set()
            for sub in ("rules", "functions"):
                d = os.path.join(a.out, sub)
                for fn in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                    if fn.endswith(".json"):
                        shipped.add("%s/%s" % (sub, fn))
            for rel in sorted(shipped | set(files)):
                if rel not in files:
                    probs.append("%s: shipped but not generated (stale)" % rel)
                elif rel not in shipped:
                    probs.append("%s: generated but not shipped" % rel)
                elif open(os.path.join(a.out, rel), encoding="utf-8", newline="").read() != files[rel]:
                    probs.append("%s: shipped file differs from a fresh generation (re-run the generator)" % rel)
        print("loader: %s; %d file(s) generated in memory, %d skipped" % (how, len(files), skipped))
        for p in probs:
            print("PROBLEM " + p)
        print("%s: %s" % ("check" if a.check else "selftest", "OK" if not probs and not skipped else "FAIL"))
        return 1 if probs or skipped else 0
    for rel, text in sorted(files.items()):
        path = os.path.join(a.out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    for m in msgs:
        print(m)
    print("loader: %s; %d file(s) written to %s, %d skipped" % (how, len(files), a.out, skipped))
    return 1 if skipped else 0


if __name__ == "__main__":
    sys.exit(main())
