#!/usr/bin/env python3
"""gen_falcon_import.py - CrowdStrike import files for the AIA pack: custom IOA rule groups (Terraform + Falcon API JSON)
and LogScale / Next-Gen SIEM saved searches + alerts (package files). Standard library only; run with `python3 -I`.

Usage:
    python3 -I gen_falcon_import.py                 # (re)write the shipped files in this folder
    python3 -I gen_falcon_import.py --check         # regenerate in memory, compare with the shipped files (1 = drift)
    python3 -I gen_falcon_import.py --selftest      # safety invariants + mutation tests (no network, no writes)
    python3 -I gen_falcon_import.py --placeholders my_values.json --out DIR
                                                    # a district copy: LogScale placeholders filled in, written to DIR

Inputs (single source, read at every run): ../falcon_custom_ioa.md (rule names, md Type / action columns, building-
block regexes), ../aia_logscale.md (query text), aia_falcon_ioa_rules.json (which block goes in which IOA field) and
aia_logscale_import.json (which queries become saved searches / alerts, their settings).

Outputs (this folder unless --out):
    terraform/aia_ioa_rule_groups.tf.json      CrowdStrike Terraform provider, resource crowdstrike_ioa_rule_group
    falcon_api/AIA-IOA-Windows-Detect.json     Falcon API payloads (rule group + rules), read by falcon_loader.py
    logscale_package/...                       manifest.yaml, actions/, alerts/, savedQueries/

Safety model (enforced by validate_outputs() on every run, not only in the self-test):
  * every IOA rule = Detect (the md Kill / Block variants are never generated); every rule group and rule disabled;
    nothing references a prevention policy;
  * LogScale alerts disabled, only the built-in email action (placeholder recipient), every alert ends with a pilot
    host filter; no NG-SIEM correlation rule, no Fusion workflow;
  * held (non-Windows) rule IDs never reach any output.
Every field shape of the provider / API / package formats is [ASSUMPTION] (no network to check docs): see README.md.
"""
import argparse
import copy
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PACKDIR = os.path.dirname(HERE)
IOA_MD = os.path.join(PACKDIR, "falcon_custom_ioa.md")
LS_MD = os.path.join(PACKDIR, "aia_logscale.md")
IOA_SPEC = os.path.join(HERE, "aia_falcon_ioa_rules.json")
LS_SPEC = os.path.join(HERE, "aia_logscale_import.json")
OUT_SUBDIRS = ("terraform", "falcon_api", "logscale_package")

# [ASSUMPTION] Falcon API rule type ids and the Detect disposition id. falcon_loader.py checks both against the
# tenant's own rule-type entities (GET /ioarules/entities/rule-types/v1) before it creates anything.
RULETYPE_ID = {"Process Creation": "1", "File Creation": "2", "Network Connection": "9", "Domain Name": "10"}
DETECT_DISPOSITION_ID = 20
DETECT_ACTION = "Detect"
SEVERITIES = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Informational": "informational"}
FIELD_LIMIT = 256          # md: exclusion regexes capped at 256 characters ([ASSUMPTION] for include fields)

# (spec key, Terraform attribute [ASSUMPTION], API field name [ASSUMPTION], API label [ASSUMPTION])
FIELDS = [
    ("grandparent_image", "grandparent_image_filename", "GrandparentImageFilename", "Grandparent Image Filename"),
    ("grandparent_command_line", "grandparent_command_line", "GrandparentCommandLine", "Grandparent Command Line"),
    ("parent_image", "parent_image_filename", "ParentImageFilename", "Parent Image Filename"),
    ("parent_command_line", "parent_command_line", "ParentCommandLine", "Parent Command Line"),
    ("image", "image_filename", "ImageFilename", "Image Filename"),
    ("command_line", "command_line", "CommandLine", "Command Line"),
    ("file_path", "file_path", "FilePath", "File Path"),
    ("remote_ip", "remote_ip_address", "RemoteIPAddress", "Remote IP Address"),
    ("remote_port", "remote_port", "RemotePort", "Remote TCP/UDP Port"),
    ("domain_name", "domain_name", "DomainName", "Domain Name"),
]
FIELD = {f[0]: f for f in FIELDS}
_BASE6 = [f[0] for f in FIELDS[:6]]
TYPE_FIELDS = {
    "Process Creation": _BASE6,
    "File Creation": _BASE6 + ["file_path"],
    "Network Connection": _BASE6 + ["remote_ip", "remote_port"],
    "Domain Name": _BASE6 + ["domain_name"],
}
ASSUMPTIONS = [
    "Terraform: provider source CrowdStrike/crowdstrike, resource crowdstrike_ioa_rule_group with attributes name, "
    "platform, description, comment, enabled and a rules list (name, description, comment, pattern_severity, type, "
    "action, enabled, and one {include, exclude} object per field: %s)" % ", ".join(f[1] for f in FIELDS),
    "Terraform: action name 'Detect' (the md confirms only 'Monitor' and 'Kill Process' from the provider example)",
    "API: POST /ioarules/entities/rule-groups/v1 {name, platform, description, comment} creates a DISABLED group",
    "API: POST /ioarules/entities/rules/v1 {rulegroup_id, name, description, comment, pattern_severity, ruletype_id, "
    "disposition_id, field_values[{name, label, type='excludable', values[{label=include|exclude, value}]}]} "
    "creates a disabled rule",
    "API: ruletype_id %s; Detect disposition_id %d (falcon_loader.py verifies both against the tenant's rule types)"
    % (", ".join("%s=%s" % kv for kv in sorted(RULETYPE_ID.items())), DETECT_DISPOSITION_ID),
    "API: an exclude value may be omitted when empty; Network Connection rules need no ConnectionType value",
    "Field length: the console accepts include / exclude regexes over %d characters (see length_warnings)" % FIELD_LIMIT,
]

HELD_RX = re.compile(r"l[i]nux|php-f[p]m", re.I)    # exporter: held-content words never in generated / shipped import files
PLACEHOLDER_RX = re.compile(r"<[A-Z][A-Z_]+>")
HEADING_RX = re.compile(r"^#{1,6} ")
ROW_RX = re.compile(r"^\| `(AIA-\d\d[a-z0-9]*) ([A-Za-z]+): ([^`]+)` \|(.*)$")


class GenError(Exception):
    pass


# ---------------------------------------------------------------------------------------------------------------------
# markdown helpers
# ---------------------------------------------------------------------------------------------------------------------
def fence_map(lines):
    """[(in_fence, line)] with fence lines themselves marked None."""
    out, inside = [], False
    for ln in lines:
        if ln.startswith("```"):
            inside = not inside
            out.append(None)
        else:
            out.append(inside)
    return out


def extract_block(lines, fm, locate, name):
    if "line_prefix" in locate:
        pre = locate["line_prefix"]
        hits = [ln for ln, f in zip(lines, fm) if f and ln.startswith(pre) and ln[len(pre):len(pre) + 1] in (" ", "\t")]
        if len(hits) != 1:
            raise GenError("block %s: %d fenced lines start with %r (need exactly 1)" % (name, len(hits), pre))
        val = re.split(r"\s{2,}", hits[0][len(pre):].strip())[0]
    else:
        pre = locate["fence_after"]
        idx = [i for i, (ln, f) in enumerate(zip(lines, fm)) if f is False and ln.startswith(pre)]
        if len(idx) != 1:
            raise GenError("block %s: %d prose lines start with %r (need exactly 1)" % (name, len(idx), pre))
        i = idx[0] + 1
        while i < len(lines) and fm[i] is not None:
            i += 1
        body = []
        i += 1
        while i < len(lines) and fm[i]:
            if lines[i].strip():
                body.append(lines[i].strip())
            i += 1
        if len(body) != 1:
            raise GenError("block %s: the fence after %r holds %d lines (need 1)" % (name, pre, len(body)))
        val = body[0]
    if not val:
        raise GenError("block %s: empty" % name)
    return val


def parse_ioa_rows(md):
    rows = {}
    for ln in md.splitlines():
        m = ROW_RX.match(ln)
        if m:
            rid = m.group(1)
            if rid in rows:
                raise GenError("md: rule %s appears twice" % rid)
            cells = [c.strip() for c in ln.strip().strip("|").split(" | ")]
            a = cells[-2] if len(cells) >= 3 else ""
            if a.startswith("Kill Process"):
                act = "Kill Process"
            elif re.match(r"\**Block", a):
                act = "Block"
            elif a.startswith("Detect"):
                act = "Detect"
            else:
                act = "Detect (supporting rule)"
            rows[rid] = {"severity": m.group(2), "name": "%s %s: %s" % (rid, m.group(2), m.group(3)),
                         "row": ln, "type_cell": cells[1] if len(cells) > 1 else "", "md_action": act}
    return rows


# ---------------------------------------------------------------------------------------------------------------------
# custom IOA
# ---------------------------------------------------------------------------------------------------------------------
def load_ioa(md_text, spec):
    lines = md_text.splitlines()
    fm = fence_map(lines)
    blocks = {k: extract_block(lines, fm, v["locate"], k) for k, v in spec["blocks"].items()}
    rows = parse_ioa_rows(md_text)
    spec_ids = [r["id"] for r in spec["rules"]]
    held = set(spec["held_rule_ids"])
    probs = []
    if len(set(spec_ids)) != len(spec_ids):
        probs.append("spec: duplicate rule id")
    for rid in sorted(set(rows) - set(spec_ids) - held):
        probs.append("SYNC: md rule %s is not in aia_falcon_ioa_rules.json (add it, or hold it)" % rid)
    for rid in sorted((set(spec_ids) | held) - set(rows)):
        probs.append("SYNC: rule %s is in aia_falcon_ioa_rules.json but not in falcon_custom_ioa.md" % rid)
    if set(spec_ids) & held:
        probs.append("spec: a rule is both generated and held")
    groups = {g["key"]: g for g in spec["rule_groups"]}

    def resolve(ref, rid, rowtext):
        if ref.startswith("re:"):
            lit = ref[3:]
            if lit not in rowtext:
                probs.append("SYNC: %s: literal %s is not in the md row" % (rid, lit))
            return lit
        if ref not in blocks:
            raise GenError("%s: unknown block %s" % (rid, ref))
        if spec["blocks"][ref]["md_label"] not in rowtext:
            probs.append("SYNC: %s: md row does not name %s" % (rid, spec["blocks"][ref]["md_label"]))
        return blocks[ref]

    rules = []
    for r in spec["rules"]:
        rid = r["id"]
        if rid not in rows:
            continue
        row = rows[rid]
        rowtext = row["row"] + "".join(rows[x]["row"] for x in r.get("label_rows", []) if x in rows)
        if r["type"] not in TYPE_FIELDS:
            raise GenError("%s: unknown rule type %s" % (rid, r["type"]))
        if not row["type_cell"].startswith(r["type"]) and not (r["type"] in row["row"]):
            probs.append("SYNC: %s: md type is %r, spec says %r" % (rid, row["type_cell"], r["type"]))
        if r["group"] not in groups:
            raise GenError("%s: unknown group %s" % (rid, r["group"]))
        if row["severity"] not in SEVERITIES:
            raise GenError("%s: unknown severity %s" % (rid, row["severity"]))
        fields = {}
        for fk in TYPE_FIELDS[r["type"]]:
            fields[fk] = {"include": ".*", "exclude": ""}
        for fk, fv in r["fields"].items():
            if fk not in TYPE_FIELDS[r["type"]]:
                raise GenError("%s: field %s is not valid for %s" % (rid, fk, r["type"]))
            if "include" in fv:
                fields[fk]["include"] = resolve(fv["include"], rid, rowtext)
            exc = [resolve(x, rid, rowtext) for x in fv.get("exclude", [])]
            fields[fk]["exclude"] = exc[0] if len(exc) == 1 else "|".join("(%s)" % x for x in exc)
        rules.append({"id": rid, "name": row["name"], "severity": row["severity"], "type": r["type"],
                      "group": r["group"], "md_action": row["md_action"], "fields": fields, "note": r.get("note", "")})
    return blocks, rules, probs


def length_warnings(rules):
    out = []
    for r in rules:
        for fk, fv in r["fields"].items():
            for kind in ("include", "exclude"):
                if len(fv[kind]) > FIELD_LIMIT:
                    out.append({"rule": r["id"], "field": fk, "kind": kind, "length": len(fv[kind])})
    return out


AIA_DEFINITION = "(AIA = AI-agent attack: an intrusion run by an AI agent rather than a person)"


def opening(rule_id):
    """The first sentence of every generated description: names the toolkit and defines AIA."""
    return "AgenticDetect-Toolkit rule %s %s." % (rule_id, AIA_DEFINITION)


def rule_description(r, marker):
    rest = r["name"][len(r["id"]):].strip()           # "Medium: <what>"
    s = "%s %s. AIA import copy: Detect only (md action: %s)." % (opening(r["id"]), rest, r["md_action"])
    if r["note"]:
        s += " " + r["note"]
    return s + " " + marker


def build_api(spec, rules):
    marker = spec["marker"]
    out = {}
    lw = length_warnings(rules)
    for g in spec["rule_groups"]:
        grules = []
        for r in (x for x in rules if x["group"] == g["key"]):
            fvs = []
            for fk in TYPE_FIELDS[r["type"]]:
                fv = r["fields"][fk]
                vals = [{"label": "include", "value": fv["include"]}]
                if fv["exclude"]:
                    vals.append({"label": "exclude", "value": fv["exclude"]})
                fvs.append({"name": FIELD[fk][2], "label": FIELD[fk][3], "type": "excludable", "values": vals})
            grules.append({"name": r["name"], "description": rule_description(r, marker),
                           "comment": "created by the AIA import tooling " + marker,
                           "pattern_severity": SEVERITIES[r["severity"]], "ruletype_id": RULETYPE_ID[r["type"]],
                           "disposition_id": DETECT_DISPOSITION_ID, "field_values": fvs})
        doc = {
            "_aia": {"generated_by": "gen_falcon_import.py (do not edit; regenerate)", "marker": marker,
                     "action": DETECT_ACTION, "rule_types": {k: RULETYPE_ID[k] for k in sorted(RULETYPE_ID)},
                     "detect_disposition_id": DETECT_DISPOSITION_ID, "assumptions": ASSUMPTIONS,
                     "length_warnings": [w for w in lw if any(x["name"].startswith(w["rule"] + " ") for x in grules)],
                     "never": ["enable the group or a rule", "attach to a prevention policy", "Kill / Block actions"]},
            "rule_group": {"name": g["name"], "platform": g["platform"],
                           "description": opening(g["name"]) + " " + g["description"] + " " + marker,
                           "comment": "created by the AIA import tooling " + marker},
            "rules": grules,
        }
        out["falcon_api/%s.json" % g["name"]] = jdump(doc)
    return out


def tf_escape(s):
    return s.replace("${", "$${").replace("%{", "%%{")


TF_TOP_KEYS = {"//", "terraform", "resource"}
TF_GROUP_KEYS = {"name", "platform", "description", "comment", "enabled", "rules"}
TF_RULE_KEYS = {"name", "description", "comment", "pattern_severity", "type", "action", "enabled"} | {f[1] for f in FIELDS}
TF_FIELD_KEYS = {"include", "exclude"}
TF_UNESCAPED = re.compile(r"(?<![$])[$][{]|(?<![%])[%][{]")      # a template sequence not written as $${ / %%{


def tf_problems(d):
    """Allowlist validation of the generated Terraform JSON (keys, types, escaping, Detect / disabled)."""
    out = []
    if not isinstance(d, dict) or set(d) != TF_TOP_KEYS:
        return ["top-level keys must be exactly %s" % sorted(TF_TOP_KEYS)]
    if d["terraform"] != {"required_providers": {"crowdstrike": {"source": "CrowdStrike/crowdstrike"}}}:
        out.append("terraform block is not the expected provider pin")
    if not isinstance(d["resource"], dict) or set(d["resource"]) != {"crowdstrike_ioa_rule_group"}:
        return out + ["only crowdstrike_ioa_rule_group resources may be generated"]

    def strings(o):
        if isinstance(o, str):
            yield o
        elif isinstance(o, dict):
            for v in o.values():
                yield from strings(v)
        elif isinstance(o, list):
            for v in o:
                yield from strings(v)
    for rname, g in d["resource"]["crowdstrike_ioa_rule_group"].items():
        if not re.match(r"^[a-z0-9_]+$", rname) or not isinstance(g, dict):
            out.append("resource name %r malformed" % rname)
            continue
        if set(g) - TF_GROUP_KEYS or "rules" not in g or not isinstance(g["rules"], list):
            out.append("group %s: unexpected or missing keys %s" % (rname, sorted(set(g) - TF_GROUP_KEYS)))
            continue
        if g.get("enabled") is not False:
            out.append("group %s not disabled" % rname)
        for r in g["rules"]:
            if not isinstance(r, dict) or set(r) - TF_RULE_KEYS:
                out.append("group %s: rule with unexpected keys %s" % (rname, sorted(set(r) - TF_RULE_KEYS)
                                                                       if isinstance(r, dict) else "?"))
                continue
            if r.get("action") != DETECT_ACTION or r.get("enabled") is not False:
                out.append("%s must be Detect and disabled" % r.get("name"))
            for k in set(r) & {f[1] for f in FIELDS}:
                if not isinstance(r[k], dict) or set(r[k]) - TF_FIELD_KEYS or "include" not in r[k]:
                    out.append("%s: field %s malformed" % (r.get("name"), k))
    for s_ in strings(d["resource"]):
        if TF_UNESCAPED.search(s_):
            out.append("unescaped Terraform template sequence in %r" % s_[:60])
            break
    return out


def build_tf(spec, rules):
    marker = spec["marker"]
    res = {}
    for g in spec["rule_groups"]:
        trules = []
        for r in (x for x in rules if x["group"] == g["key"]):
            tr = {"name": tf_escape(r["name"]), "description": tf_escape(rule_description(r, marker)),
                  "comment": tf_escape("created by the AIA import tooling " + marker),
                  "pattern_severity": SEVERITIES[r["severity"]], "type": r["type"], "action": DETECT_ACTION,
                  "enabled": False}
            for fk in TYPE_FIELDS[r["type"]]:
                fv = r["fields"][fk]
                o = {"include": tf_escape(fv["include"])}
                if fv["exclude"]:
                    o["exclude"] = tf_escape(fv["exclude"])
                tr[FIELD[fk][1]] = o
            trules.append(tr)
        tfname = re.sub(r"[^a-z0-9_]", "_", g["name"].lower())
        res[tfname] = {"name": tf_escape(g["name"]), "platform": g["platform"].capitalize(),
                       "description": tf_escape(opening(g["name"]) + " " + g["description"] + " " + marker),
                       "comment": tf_escape("created by the AIA import tooling " + marker),
                       "enabled": False, "rules": trules}
    doc = {
        "//": ["Generated by gen_falcon_import.py from falcon_custom_ioa.md - do not edit, regenerate.",
               "Detect-only, disabled, attached to NO prevention policy. Never add a prevention-policy resource here:",
               "assign the group by hand after Audit planning (falcon_custom_ioa.md, Rollout modes).",
               "[ASSUMPTION] every attribute name below: verify against the provider docs before the first plan."],
        "terraform": {"required_providers": {"crowdstrike": {"source": "CrowdStrike/crowdstrike"}}},
        "resource": {"crowdstrike_ioa_rule_group": res},
    }
    return {"terraform/aia_ioa_rule_groups.tf.json": jdump(doc)}


# ---------------------------------------------------------------------------------------------------------------------
# LogScale
# ---------------------------------------------------------------------------------------------------------------------
def md_section(lines, heading):
    starts = [i for i, ln in enumerate(lines) if ln.startswith(heading) and HEADING_RX.match(ln)]
    if len(starts) != 1:
        raise GenError("aia_logscale.md: %d headings start with %r (need 1)" % (len(starts), heading))
    i = starts[0] + 1
    j = i
    inside = False
    while j < len(lines):
        if lines[j].startswith("```"):
            inside = not inside
        elif not inside and HEADING_RX.match(lines[j]):
            break
        j += 1
    return lines[i:j]


def extract_query(md_text, loc):
    sec = md_section(md_text.splitlines(), loc["heading"])
    fm = fence_map(sec)
    if "label" in loc:
        lab = re.compile(r"^// %s[:\s(]" % re.escape(loc["label"]))
        idx = [i for i, (ln, f) in enumerate(zip(sec, fm)) if f and lab.match(ln)]
        if len(idx) != 1:
            raise GenError("query %s: %d fenced lines start with %r" % (loc, len(idx), lab))
        out, i = [], idx[0]
        while i < len(sec) and fm[i] and sec[i].strip():
            out.append(sec[i].rstrip())
            i += 1
        last = [x for x in out if not x.lstrip().startswith("//")][-1]
        if not re.match(r"\| (table|groupBy)\(", last):
            raise GenError("query %s: does not end with a table() / groupBy() line" % loc["label"])
    else:
        idx = [i for i, (ln, f) in enumerate(zip(sec, fm)) if f is False and ln.startswith(loc["fence_after"])]
        if len(idx) != 1:
            raise GenError("query %s: %d prose lines start with %r" % (loc, len(idx), loc["fence_after"]))
        i = idx[0] + 1
        while i < len(sec) and fm[i] is not None:
            i += 1
        i += 1
        out = []
        while i < len(sec) and fm[i]:
            out.append(sec[i].rstrip())
            i += 1
    while out and not out[-1].strip():
        out.pop()
    if not out:
        raise GenError("query %s: empty" % loc)
    return out


def insert_final_filter(qlines, flt):
    tabs = [i for i, ln in enumerate(qlines) if ln.startswith("| table(")]
    if tabs:
        return qlines[:tabs[-1]] + [flt] + qlines[tabs[-1]:]
    return qlines + [flt]


def slug(name):
    return re.sub(r"_+", "_", re.sub(r"[^A-Za-z0-9-]", "_", name)).strip("_")


def yaml_scalar(s, ind):
    if isinstance(s, bool):
        return "true" if s else "false"
    if isinstance(s, int):
        return str(s)
    if "\n" in s and all(not ln.endswith((" ", "\t")) and "\t" not in ln for ln in s.split("\n")) \
            and not s.startswith((" ", "\n")) and not s.endswith("\n"):
        return "|-\n" + "\n".join((" " * ind + ln) if ln else "" for ln in s.split("\n"))
    if re.match(r"^[A-Za-z][A-Za-z0-9_.@/-]*$", s) and s.lower() not in ("true", "false", "null", "yes", "no", "on",
                                                                          "off", "y", "n"):
        return s
    return json.dumps(s, ensure_ascii=False)


def to_yaml(obj, ind=0):
    pad = " " * ind
    out = []
    for k, v in obj.items():
        key = k if re.match(r"^[A-Za-z$][A-Za-z0-9_$.-]*$", k) else json.dumps(k)
        if isinstance(v, dict):
            out.append("%s%s:" % (pad, key))
            out.append(to_yaml(v, ind + 2))
        elif isinstance(v, list):
            if not v:
                out.append("%s%s: []" % (pad, key))
            else:
                out.append("%s%s:" % (pad, key))
                out.extend("%s  - %s" % (pad, yaml_scalar(x, ind + 4)) for x in v)
        else:
            out.append("%s%s: %s" % (pad, key, yaml_scalar(v, ind + 2)))
    return "\n".join(out)


def ydoc(obj):
    return "# Generated by gen_falcon_import.py from aia_logscale.md - do not edit, regenerate.\n" \
           "# [ASSUMPTION] LogScale package schema and field names: verify on the first import.\n" + to_yaml(obj) + "\n"


def build_logscale(md_text, spec, values=None):
    """values: None (shipped template, placeholders kept) or a dict from --placeholders."""
    q = {k: extract_query(md_text, v) for k, v in spec["queries"].items()}
    if values is not None and values.get("HDR_CMD", "") is None:
        before = q["webshell"]
        pref = spec["header_lines_dropped_without_hdr_cmd"]
        q["webshell"] = [ln for ln in before if not ln.lstrip().startswith(tuple(pref))]
        if len(before) - len(q["webshell"]) != len(pref):
            raise GenError("HDR_CMD=null: expected to drop %d header lines, dropped %d"
                           % (len(pref), len(before) - len(q["webshell"])))

    def fill(text):
        if values is None:
            return text
        for k, v in values.items():
            if v is not None:
                text = text.replace("<%s>" % k, v)
        return text

    files = {}
    act = spec["email_action"]
    files["logscale_package/manifest.yaml"] = ydoc({
        "$schema": "https://schemas.humio.com/package/v0.1.0", "name": spec["package"]["name"],
        "version": spec["package"]["version"], "type": "application",
        "description": "AgenticDetect-Toolkit " + AIA_DEFINITION + ": starter alerts (disabled, email only, pilot-filtered) and hunting "
                       "searches. No correlation rules, no Fusion workflows."})
    files["logscale_package/actions/%s.yaml" % slug(act)] = ydoc({
        "$schema": "https://schemas.humio.com/action/v0.1.0", "name": act, "type": "email",
        "emailAddresses": [fill("<PILOT_MAILBOX>")],
        "subjectTemplate": "[{alert_name}] {event_count} hit(s)", "bodyTemplate": "{events_str}\n{url}",
        "useProxy": False})
    for a in spec["alerts"]:
        ql = q[a["query"]] + list(a["append"])
        ql = insert_final_filter(ql, spec["pilot_filters"][a["pilot_filter"]]) if a["pilot_filter"] == "falcon" \
            else ql + [spec["pilot_filters"][a["pilot_filter"]]]
        qs = fill("\n".join(ql))
        desc = opening(a["name"].split(" ")[0]) + " " + a["description"] + " Watch-only pilot alert: email to %s only, pilot hosts only, created DISABLED." % act
        files["logscale_package/alerts/%s.yaml" % slug(a["name"])] = ydoc({
            "$schema": "https://schemas.humio.com/alert/v0.3.0", "name": a["name"], "description": desc,
            "query": {"queryString": qs, "start": a["window"], "isLive": True},
            "throttleTimeMillis": a["throttle_minutes"] * 60000, "throttleField": a["throttle_field"],
            "actions": [act], "labels": list(a["labels"]), "enabled": False})
        files["logscale_package/savedQueries/%s.yaml" % slug(a["name"])] = ydoc({
            "$schema": "https://schemas.humio.com/query/v0.1.0", "name": a["name"],
            "description": opening(a["name"].split(" ")[0]) + " Search form of the alert (run it by hand first, "
                           "QUICKSTART step 4).",
            "queryString": qs, "start": a["window"], "isLive": False})
    for h in spec["hunting"]:
        files["logscale_package/savedQueries/%s.yaml" % slug(h["name"])] = ydoc({
            "$schema": "https://schemas.humio.com/query/v0.1.0", "name": h["name"],
            "description": opening(h["name"].split(" ")[0]) + " HUNTING ONLY: review by hand, never an alert.",
            "queryString": fill("\n".join(q[h["query"]])), "start": "7d", "isLive": False})
    return files


def validate_placeholder_values(v):
    allowed = {"IIS", "HDR_CMD", "PILOT_FALCON_HOSTS", "PILOT_IIS_HOSTS", "PILOT_MAILBOX"}
    bad = set(v) - allowed
    if bad:
        raise GenError("placeholders: unknown key(s) %s" % ", ".join(sorted(bad)))
    for k in sorted(allowed - {"HDR_CMD"}):
        if not isinstance(v.get(k), str) or not v[k].strip():
            raise GenError("placeholders: %s is required (a non-empty string)" % k)
    if "\n" in v["IIS"] or "|" in v["IIS"] or "<" in v["IIS"]:
        raise GenError("placeholders: IIS must be one source filter without newline, '|' or '<'")
    for k in ("PILOT_FALCON_HOSTS", "PILOT_IIS_HOSTS"):
        if not re.match(r"^[A-Za-z0-9_-]+(\\\.[A-Za-z0-9_-]+)*(\|[A-Za-z0-9_-]+(\\\.[A-Za-z0-9_-]+)*)*$", v[k]):
            raise GenError("placeholders: %s must be host names joined by '|', dots written '\\.' "
                           "(e.g. web-pilot01|web-pilot02\\.corp\\.example)" % k)
    if not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", v["PILOT_MAILBOX"]):
        raise GenError("placeholders: PILOT_MAILBOX must be one e-mail address")
    if "HDR_CMD" not in v:
        raise GenError("placeholders: HDR_CMD is required (a field name, or null to drop the header lines)")
    if v["HDR_CMD"] is not None and not re.match(r"^[A-Za-z0-9_.@:\[\]-]+$", v["HDR_CMD"]):
        raise GenError("placeholders: HDR_CMD must be a field name or null")


# ---------------------------------------------------------------------------------------------------------------------
# build + validate
# ---------------------------------------------------------------------------------------------------------------------
def jdump(o):
    return json.dumps(o, indent=2, ensure_ascii=False) + "\n"


def build_all(ioa_md, ls_md, ioa_spec, ls_spec, values=None):
    _blocks, rules, probs = load_ioa(ioa_md, ioa_spec)
    if probs:
        raise GenError("\n".join(probs))
    files = {}
    files.update(build_tf(ioa_spec, rules))
    files.update(build_api(ioa_spec, rules))
    files.update(build_logscale(ls_md, ls_spec, values))
    validate_outputs(files, ioa_spec, ls_spec, filled=values is not None)
    return files, rules


API_GROUP_KEYS = {"name", "platform", "description", "comment"}
API_RULE_KEYS = {"name", "description", "comment", "pattern_severity", "ruletype_id", "disposition_id", "field_values"}


def validate_outputs(files, ioa_spec, ls_spec, filled=False):
    """The safety model as code. Raises GenError on any violation."""
    errs = []
    held = set(ioa_spec["held_rule_ids"])
    for path, text in files.items():
        if HELD_RX.search(text):
            errs.append("%s: held-content word (exporter budget)" % path)
        for hid in held:
            if re.search(re.escape(hid) + r"\b", text):
                errs.append("%s: held rule %s present" % (path, hid))
        if path.startswith("logscale_package/") and re.search(r"prevention[_ ]?polic", text, re.I):
            errs.append("%s: mentions a prevention policy" % path)
        if re.search(r"correlation[_ ]?rule|fusion|workflow", path, re.I):
            errs.append("%s: correlation rules / Fusion workflows are never generated" % path)
        if filled and PLACEHOLDER_RX.search(text):
            errs.append("%s: unfilled placeholder %s" % (path, PLACEHOLDER_RX.search(text).group(0)))
    for path, text in files.items():
        if path.startswith("falcon_api/"):
            d = json.loads(text)
            g = d["rule_group"]
            if "enabled" in g or not g["name"].startswith("AIA-") or ioa_spec["marker"] not in g["description"]:
                errs.append("%s: group must be AIA-, marked, and carry no enabled flag" % path)
            for r in d["rules"]:
                if r.get("disposition_id") != DETECT_DISPOSITION_ID:
                    errs.append("%s: %s is not Detect" % (path, r.get("name")))
                if "enabled" in r or not r["name"].startswith("AIA-"):
                    errs.append("%s: %s must be AIA- and carry no enabled flag" % (path, r.get("name")))
            if set(k for k in d if not k.startswith("_")) != {"rule_group", "rules"}:
                errs.append("%s: unexpected top-level keys" % path)
            if set(g) != API_GROUP_KEYS or not all(isinstance(v, str) for v in g.values()):
                errs.append("%s: rule_group keys / types outside the allowlist" % path)
            for r in d["rules"]:
                fvs = r.get("field_values")
                if set(r) != API_RULE_KEYS or not isinstance(fvs, list) or not fvs or any(
                        not isinstance(fv, dict) or set(fv) != {"name", "label", "type", "values"}
                        or fv.get("type") != "excludable" or not isinstance(fv.get("values"), list)
                        or any(not isinstance(v, dict) or set(v) != {"label", "value"}
                               or v.get("label") not in ("include", "exclude") or not isinstance(v.get("value"), str)
                               for v in fv["values"]) for fv in fvs):
                    errs.append("%s: %s keys / types outside the allowlist" % (path, r.get("name")))
        elif path.startswith("terraform/"):
            d = json.loads(text)
            errs += ["%s: %s" % (path, x) for x in tf_problems(d)]
            if re.search(r"\"action\": \"(?!Detect\")", text):
                errs.append("%s: a non-Detect action" % path)
        elif path.startswith("logscale_package/alerts/"):
            if "\nenabled: false\n" not in text or re.search(r"\nenabled: true", text):
                errs.append("%s: alert not disabled" % path)
            acts = re.findall(r"^actions:\n((?:  - .*\n)+)", text, re.M)
            if not acts or acts[0].strip() != "- " + ls_spec["email_action"]:
                errs.append("%s: actions must be exactly [%s]" % (path, ls_spec["email_action"]))
            if not filled and not re.search(r"<PILOT_(FALCON|IIS)_HOSTS>", text):
                errs.append("%s: no pilot host filter" % path)
        elif path.startswith("logscale_package/actions/"):
            if not re.search(r"^type: email$", text, re.M):
                errs.append("%s: only the built-in email action" % path)
    if errs:
        raise GenError("SAFETY:\n  " + "\n  ".join(errs))


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def inputs():
    return read(IOA_MD), read(LS_MD), json.loads(read(IOA_SPEC)), json.loads(read(LS_SPEC))


def on_disk(base):
    have = {}
    for sd in OUT_SUBDIRS:
        root = os.path.join(base, sd)
        for dp, _dn, fns in os.walk(root):
            for fn in fns:
                p = os.path.join(dp, fn)
                have[os.path.relpath(p, base).replace(os.sep, "/")] = read(p)
    return have


def write_files(base, files):
    for sd in OUT_SUBDIRS:      # remove stale generated files (only inside our own generated sub-folders)
        root = os.path.join(base, sd)
        for dp, _dn, fns in os.walk(root):
            for fn in fns:
                rel = os.path.relpath(os.path.join(dp, fn), base).replace(os.sep, "/")
                if rel not in files:
                    os.remove(os.path.join(dp, fn))
    for rel, text in sorted(files.items()):
        p = os.path.join(base, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def check():
    files, rules = build_all(*inputs())
    have = on_disk(HERE)
    drift = sorted(set(files) ^ set(have)) + sorted(k for k in files if k in have and files[k] != have[k])
    for d in drift:
        print("DRIFT: %s" % d)
    lw = length_warnings(rules)
    print("custom IOA: %d rules (Detect, disabled), %d held; LogScale: %d files; %d field(s) over %d chars "
          "(first-run check)" % (len(rules), len(json.loads(read(IOA_SPEC))["held_rule_ids"]),
                                 sum(1 for k in files if k.startswith("logscale_package/")), len(lw), FIELD_LIMIT))
    print("check: %s" % ("DRIFT (run gen_falcon_import.py and review the diff)" if drift else "OK"))
    return 1 if drift else 0


# ---------------------------------------------------------------------------------------------------------------------
# self-test
# ---------------------------------------------------------------------------------------------------------------------
def _yaml_loader():
    d = HERE
    for _ in range(6):
        p = os.path.join(d, "testlab", "miniyaml.py")
        if os.path.isfile(p):
            import importlib.util
            spec = importlib.util.spec_from_file_location("miniyaml", p)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m.loads
        d = os.path.dirname(d)
    try:
        import yaml
        return yaml.safe_load
    except ImportError:
        return None


def selftest():
    ioa_md, ls_md, ioa_spec, ls_spec = inputs()
    results = []

    def ok(label, cond):
        results.append((label, bool(cond)))

    def raises(fn):
        try:
            fn()
        except GenError:
            return True
        return False

    files, rules = build_all(ioa_md, ls_md, ioa_spec, ls_spec)
    api = json.loads(files["falcon_api/AIA-IOA-Windows-Detect.json"])
    tf = json.loads(files["terraform/aia_ioa_rule_groups.tf.json"])
    ok("every md rule row is generated or held", len(rules) + len(ioa_spec["held_rule_ids"]) == len(parse_ioa_rows(ioa_md)))
    ok("every API rule = Detect disposition", all(r["disposition_id"] == DETECT_DISPOSITION_ID for r in api["rules"]))
    ok("md Kill / Block rules still imported as Detect",
       any(r["md_action"] == "Kill Process" for r in rules) and any(r["md_action"] == "Block" for r in rules))
    ok("no enabled flag in API payloads", "\"enabled\"" not in json.dumps(api["rule_group"]) + json.dumps(api["rules"]))
    ok("terraform group + rules disabled", all(g["enabled"] is False and all(r["enabled"] is False for r in g["rules"])
                                              for g in tf["resource"]["crowdstrike_ioa_rule_group"].values()))
    ok("terraform: one resource type only", list(tf["resource"]) == ["crowdstrike_ioa_rule_group"])
    descs = [api["rule_group"]["description"]] + [r["description"] for r in api["rules"]] + \
        re.findall(r'^description: "([^"]*)"', "".join(v for k, v in files.items() if k.startswith("logscale_package/")),
                   re.M)
    ok("every rule / group / LogScale description opens with the toolkit name + AIA definition (%d)" % len(descs),
       len(descs) == 1 + len(api["rules"]) + 16 and all(
           re.match(r"^AgenticDetect-Toolkit (rule AIA-[A-Za-z0-9-]+ )?\(AIA = AI-agent attack: an intrusion run by an AI "
                    r"agent rather than a person\)", d) for d in descs))
    ok("no 'TLP' marking in any generated Terraform / API payload / LogScale package file (%d files)" % len(files),
       not any("TLP" in t for t in files.values()))
    ok("names AIA- and marker carried", all(r["name"].startswith("AIA-") and ioa_spec["marker"] in r["description"]
                                           for r in api["rules"]))
    ok("held rules absent", not any(h in t for h in ioa_spec["held_rule_ids"] for t in files.values()))
    shipped = [n for n in os.listdir(HERE) if n.endswith((".py", ".md", ".json"))]
    ok("no held-content word in the shipped import sources (%d files)" % len(shipped),
       shipped and not any(HELD_RX.search(read(os.path.join(HERE, n))) for n in shipped))
    ok("03r1 regexes resolved from md (aspnet_regiis + KEY_PROVEN_SW)",
       any(r["id"] == "AIA-03r1" and r["fields"]["command_line"]["include"] == r".*\s[-/]p(d|df|x)\b.*" for r in rules))
    # mutations: the sync and safety checks must bite
    ok("SYNC: an extra md rule row is caught",
       raises(lambda: build_all(ioa_md + "\n| `AIA-99z Medium: injected` | Process Creation (Win) | x | Detect | A-D |\n",
                                ls_md, ioa_spec, ls_spec)))
    ok("SYNC: a removed md rule row is caught",
       raises(lambda: build_all("\n".join(l for l in ioa_md.splitlines() if not l.startswith("| `AIA-04a Medium")),
                                ls_md, ioa_spec, ls_spec)))
    m = copy.deepcopy(ioa_spec)
    next(r for r in m["rules"] if r["id"] == "AIA-03a")["fields"]["parent_image"]["include"] = "WEBWORKER_WIN"
    ok("SYNC: a block the md row does not name is caught", raises(lambda: build_all(ioa_md, ls_md, m, ls_spec)))
    ok("SYNC: a changed md building block changes the output",
       build_all(ioa_md.replace(r"KEY_PROVEN_SW (Codex", r"KEY_PROVEN_SW (Codex").replace(
           "\n.*\\s[-/]p(d|df|x)\\b.*\n", "\n.*\\s[-/]p(d|df)\\b.*\n"), ls_md, ioa_spec, ls_spec)[0] != files)
    bad = dict(files)
    d = json.loads(bad["falcon_api/AIA-IOA-Windows-Detect.json"])
    d["rules"][0]["disposition_id"] = 30
    bad["falcon_api/AIA-IOA-Windows-Detect.json"] = jdump(d)
    ok("SAFETY: a non-Detect disposition is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    for label, mut in (("extra rule key 'action'", lambda d: d["rules"][0].update(action="Kill Process")),
                       ("extra group key 'prevention_policy_ids'",
                        lambda d: d["rule_group"].update(prevention_policy_ids=["x"])),
                       ("unknown nested field_values key", lambda d: d["rules"][0]["field_values"][0].update(op="x"))):
        bad = dict(files)
        d = json.loads(bad["falcon_api/AIA-IOA-Windows-Detect.json"])
        mut(d)
        bad["falcon_api/AIA-IOA-Windows-Detect.json"] = jdump(d)
        ok("SAFETY: API payload %s is refused" % label, raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    bad = dict(files)
    d = json.loads(bad["falcon_api/AIA-IOA-Windows-Detect.json"])
    d["rule_group"]["enabled"] = True
    bad["falcon_api/AIA-IOA-Windows-Detect.json"] = jdump(d)
    ok("SAFETY: an enabled group is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    bad = dict(files)
    d = json.loads(bad["terraform/aia_ioa_rule_groups.tf.json"])
    d["resource"]["crowdstrike_prevention_policy_attachment"] = {"x": {}}
    bad["terraform/aia_ioa_rule_groups.tf.json"] = jdump(d)
    ok("SAFETY: a prevention-policy resource is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    bad = dict(files)
    d = json.loads(bad["terraform/aia_ioa_rule_groups.tf.json"])
    list(d["resource"]["crowdstrike_ioa_rule_group"].values())[0]["rules"][0]["action"] = "Kill Process"
    bad["terraform/aia_ioa_rule_groups.tf.json"] = jdump(d)
    ok("SAFETY: a Kill Process action in Terraform is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    bad = dict(files)
    d = json.loads(bad["terraform/aia_ioa_rule_groups.tf.json"])
    list(d["resource"]["crowdstrike_ioa_rule_group"].values())[0]["name"] = "AIA-${var.x}"
    bad["terraform/aia_ioa_rule_groups.tf.json"] = jdump(d)
    ok("SAFETY: an unescaped ${ in Terraform is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    bad = dict(files)
    d = json.loads(bad["terraform/aia_ioa_rule_groups.tf.json"])
    list(d["resource"]["crowdstrike_ioa_rule_group"].values())[0]["rules"][0]["image_filename"]["include"] = "x%{y}"
    bad["terraform/aia_ioa_rule_groups.tf.json"] = jdump(d)
    ok("SAFETY: an unescaped %{ in Terraform is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    for label, where in (("group", lambda g: g.update(prevention_policy_ids=["x"])),
                         ("rule", lambda g: g["rules"][0].update(provisioner="x")),
                         ("field", lambda g: g["rules"][0]["image_filename"].update(when="x"))):
        bad = dict(files)
        d = json.loads(bad["terraform/aia_ioa_rule_groups.tf.json"])
        where(list(d["resource"]["crowdstrike_ioa_rule_group"].values())[0])
        bad["terraform/aia_ioa_rule_groups.tf.json"] = jdump(d)
        ok("SAFETY: an unexpected Terraform %s key is refused" % label,
           raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    m = copy.deepcopy(ioa_spec)
    m["rule_groups"][0]["name"] = "AIA-${x}-%{y}"
    tfm = json.loads(build_tf(m, rules)["terraform/aia_ioa_rule_groups.tf.json"])
    ok("Terraform group name is escaped ($${ / %%{) and passes the allowlist",
       list(tfm["resource"]["crowdstrike_ioa_rule_group"].values())[0]["name"] == "AIA-$${x}-%%{y}"
       and not tf_problems(tfm))
    # LogScale
    alerts = {k: v for k, v in files.items() if k.startswith("logscale_package/alerts/")}
    ok("5 starter alerts, all disabled", len(alerts) == 5 and all("\nenabled: false\n" in v for v in alerts.values()))
    ok("every alert has the pilot filter", all(re.search(r"<PILOT_(FALCON|IIS)_HOSTS>", v) for v in alerts.values()))
    a03 = files["logscale_package/alerts/AIA-03_High_KEY_PROVEN.yaml"]
    ok("falcon pilot filter sits right before the final table()",
       re.search(r"ComputerName=/\^\(<PILOT_FALCON_HOSTS>\)\$/i\n\s+\| table\(", a03) is not None)
    ok("no correlation rule / workflow files", not any(re.search(r"correlation|fusion|workflow", k, re.I) for k in files))
    bad = dict(files)
    k = sorted(alerts)[0]
    bad[k] = bad[k].replace("\nenabled: false\n", "\nenabled: true\n")
    ok("SAFETY: an enabled alert is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    bad = dict(files)
    bad[k] = bad[k].replace("  - AIA-Email-SOC\n", "  - AIA-Webhook\n")
    ok("SAFETY: a non-email action on an alert is refused", raises(lambda: validate_outputs(bad, ioa_spec, ls_spec)))
    vals = {"IIS": "#repo=iis", "HDR_CMD": None, "PILOT_FALCON_HOSTS": "WEB-PILOT01|WEB-PILOT02",
            "PILOT_IIS_HOSTS": "web-pilot01\\.corp\\.example", "PILOT_MAILBOX": "aia-pilot@example.org"}
    filled, _ = build_all(ioa_md, ls_md, ioa_spec, ls_spec, vals)
    w = filled["logscale_package/alerts/AIA-05_High_web_shell.yaml"]
    ok("placeholders filled; HDR_CMD=null drops the 3 header lines",
       not PLACEHOLDER_RX.search("".join(filled.values())) and "b64h_dec=" not in w and "(?<b64h>" not in w
       and "#repo=iis" in w)
    vals2 = dict(vals, HDR_CMD="x_cmd")
    filled2, _ = build_all(ioa_md, ls_md, ioa_spec, ls_spec, vals2)
    ok("HDR_CMD=field keeps the header lines", "x_cmd=/" in filled2["logscale_package/alerts/AIA-05_High_web_shell.yaml"])
    for label, v in (("bad host list", dict(vals, PILOT_FALCON_HOSTS=".*")), ("bad mailbox", dict(vals, PILOT_MAILBOX="a")),
                     ("IIS with a pipe", dict(vals, IIS="#repo=iis | x")), ("unknown key", dict(vals, STEPCASE="x"))):
        ok("placeholders refused: %s" % label, raises(lambda v=v: validate_placeholder_values(v)))
    load = _yaml_loader()
    if load:
        try:
            parsed = [load(t) for kk, t in files.items() if kk.endswith(".yaml")]
            q = load(files["logscale_package/alerts/AIA-03_High_KEY_PROVEN.yaml"])
            ok("YAML parses back; queryString round-trips",
               all(isinstance(p, dict) for p in parsed) and q["enabled"] is False
               and q["query"]["queryString"].splitlines()[0].startswith("// 03p:"))
        except Exception as e:      # noqa: BLE001
            ok("YAML parses back (%s)" % e, False)
    else:
        print("note: no YAML loader found (testlab/miniyaml.py or PyYAML): YAML round-trip skipped")
    bad_n = [l for l, c in results if not c]
    for l, c in results:
        print("%s  %s" % ("ok  " if c else "FAIL", l))
    print("selftest: %d/%d passed" % (len(results) - len(bad_n), len(results)))
    return 1 if bad_n else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--placeholders", help="JSON file: IIS, HDR_CMD (or null), PILOT_FALCON_HOSTS, PILOT_IIS_HOSTS, "
                                           "PILOT_MAILBOX")
    ap.add_argument("--out", help="output folder (required with --placeholders; never this folder)")
    o = ap.parse_args(argv)
    try:
        if o.check:
            return check()
        if o.selftest:
            return selftest()
        values = None
        out = HERE
        if o.placeholders:
            if not o.out or os.path.abspath(o.out) == HERE:
                print("--placeholders needs --out DIR outside this folder (the shipped files stay generic)")
                return 2
            values = json.loads(read(o.placeholders))
            validate_placeholder_values(values)
            out = os.path.abspath(o.out)
        elif o.out:
            out = os.path.abspath(o.out)
        files, rules = build_all(*inputs(), values=values)
        write_files(out, files)
        print("wrote %d files to %s (%d IOA rules, Detect, disabled)" % (len(files), out, len(rules)))
        for w in length_warnings(rules):
            print("  length: %(rule)s %(field)s %(kind)s = %(length)d chars" % w)
        return 0
    except GenError as e:
        print("error: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
