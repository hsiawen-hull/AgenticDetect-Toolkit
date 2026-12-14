#!/usr/bin/env python3
"""AIA pack v0.1.2-test "easy import", part C (SentinelOne): generate STAR custom-rule API JSON from aia_star_rules.md.

Stdlib only, no network. Reads ../aia_star_rules.md (the single source of the rule text), writes one
request body per rule to generated/<RULE>.json and generated/manifest.json. `--check` regenerates in memory and compares
byte for byte with the files on disk (exit 1 on any drift, missing or extra file).

Every generated rule, whatever the rules file says about Full mode:
  status Draft, treatAsThreat UNDEFINED (Treat as Threat off), networkQuarantine false, no other response field,
  queryLang "2.0" set explicitly, expirationMode Permanent, and a PLACEHOLDER scope ("__AIA_SITE_ID__") that the
  loader replaces with a site id or an EXISTING group id the user supplies (a manual POST of the file as is fails on
  the placeholder instead of landing at account scope). Groups are never created.
Size limits (a rule that does not fit is skipped and reported in the manifest, never truncated):
  correlation sub-query <= 8,192 characters (documented, README section 9 / rules file); every regex literal <= 1,000
  bytes as written; scheduled PowerQuery <= SCHEDULED_MAX characters [ASSUMPTION: no length limit is documented for a
  scheduled PowerQuery; the pack's join form is about 30,500 characters and README section 9 row 13 assumes it is
  accepted - 32,768 is our guard, not a vendor figure].
Field shapes marked [ASSUMPTION] in API_ASSUMPTIONS below are copied from the rules file's request templates, which
are themselves unverified against a console (no network here to check the vendor documentation).
"""
import argparse
import hashlib
import json
import os
import re
import sys

VERSION = "v0.1.2-test"
HERE = os.path.dirname(os.path.abspath(__file__))
S1_DIR = os.path.dirname(HERE)
RULES_MD = os.path.join(S1_DIR, "aia_star_rules.md")
OUT_DIR = os.path.join(HERE, "generated")

SUBQUERY_MAX = 8192        # documented: a correlation sub-query <= 8,192 characters
REGEX_MAX = 1000           # documented in the pack: every regex <= 1,000 bytes (as written, escaped)
SCHEDULED_MAX = 32768      # [ASSUMPTION] our guard for a scheduled PowerQuery (no documented limit)
SCOPE_PLACEHOLDER = "__AIA_SITE_ID__"
STARTER = ("AIA-03", "AIA-03e", "AIA-02k", "AIA-04a")     # the public QUICKSTART's four watch-only rules

API_ASSUMPTIONS = [
    "POST /web/api/v2.1/cloud-detection/rules with body {data: {...}, filter: {siteIds|groupIds: [id]}} (rules file "
    "request templates; not checked against vendor docs)",
    "queryLang \"2.0\" is accepted on create for events, correlation and scheduled rules (rules file section 9 row 1: "
    "a third party says newer consoles reject the field)",
    "status \"Draft\" is accepted on create and keeps the rule inactive until a person activates it",
    "treatAsThreat \"UNDEFINED\" = Treat as Threat off; networkQuarantine false = Network Quarantine off",
    "a free-text \"description\" field exists on a STAR rule (the loader's ownership marker lives there)",
    "correlationParams {entity, customEntity, matchInOrder, timeWindow.windowMinutes, subQueries[{matchesRequired, "
    "subQuery}]}; customEntity key name (rules file section 9 row 3)",
    "scheduledParams {query, runIntervalMinutes, lookbackWindowMinutes, entityMappings} and a site scope for scheduled "
    "rules (rules file section 9 rows 7, 10, 13); runIntervalMinutes 1 for AIA-14i/p/l",
    "coolOffSettings.renotifyMinutes on events / correlation rules",
    "a scheduled PowerQuery of about 30,500 characters (join form) is accepted; guard %d" % SCHEDULED_MAX,
]

# Per-rule settings. The rule text and names come from aia_star_rules.md; these settings are cross-checked against the
# text of the rule's own section (DRIFT strings) so a change in the rules file fails --check instead of silently diverging.
EVENTS = ("AIA-01", "AIA-02v", "AIA-02r", "AIA-02d", "AIA-02x", "AIA-02p", "AIA-02i", "AIA-02k", "AIA-03", "AIA-03e",
          "AIA-04a", "AIA-04b", "AIA-14c")
CORR = {
    "AIA-06a": {"parent": "AIA-06", "entity": "custom", "customEntity": [["agent.uuid"]], "matchInOrder": True,
                "window": 30, "subs": 2},
    "AIA-06b": {"parent": "AIA-06", "entity": "custom", "customEntity": [["agent.uuid"]], "matchInOrder": True,
                "window": 30, "subs": 2},
    "AIA-SEQ-c1": {"parent": "AIA-SEQ", "entity": "storyline", "matchInOrder": False, "window": 60, "subs": 3},
    "AIA-SEQ-c2": {"parent": "AIA-SEQ", "entity": "storyline", "matchInOrder": False, "window": 60, "subs": 3},
    "AIA-SEQ-c3": {"parent": "AIA-SEQ", "entity": "storyline", "matchInOrder": False, "window": 60, "subs": 3},
}
SCHED = {
    "AIA-14i": {"settings_from": "AIA-14i", "interval": 1, "lookback": 5},
    "AIA-14p": {"settings_from": "AIA-14i", "interval": 1, "lookback": 5},
    "AIA-14l": {"settings_from": "AIA-14i", "interval": 1, "lookback": 5},
    "AIA-SEQ-ep": {"settings_from": "AIA-SEQ", "interval": 5, "lookback": 75},
    "AIA-SEQ-sl": {"settings_from": "AIA-SEQ", "interval": 5, "lookback": 75},
    "AIA-SEQ-cap": {"settings_from": "AIA-SEQ", "interval": 5, "lookback": 75, "parts": ("1a", "1b", "2")},
}
DRIFT = {
    "AIA-06": ['"entity": "custom", "customEntity": [["agent.uuid"]]', '"matchInOrder": true',
               '"timeWindow": {"windowMinutes": 30}'],
    "AIA-SEQ": ['"entity": "storyline"', '"matchInOrder": false', '"timeWindow": {"windowMinutes": 60}',
                '"runIntervalMinutes": 5', '"lookbackWindowMinutes": 75', 'Cool-off | 0 (off)'],
    "AIA-14i": ['"runIntervalMinutes": 1', '"lookbackWindowMinutes": 5'],
    "_conventions": ['"queryLang": "2.0"', '"treatAsThreat": "UNDEFINED"', '"status": "Draft"',
                     '"expirationMode": "Permanent"', 'POST /web/api/v2.1/cloud-detection/rules',
                     '"entityMappings": ["agent.uuid"]', '"filter": {"siteIds": ["<site id>"]}'],
}
RULE_ID_RE = re.compile(r"AIA-(?:SEQ-[a-z0-9]+|SEQ\b|[0-9]{2}[a-z]?)")
NAME_RE = re.compile(r"Name / alert title\s*(?:\|\s*|:\s*)`([^`]+)`")
S1_10_TOKENS = re.compile(r"\b(ContainsCIS|In Contains|In Anycase|RegExp)\b")


class GenError(Exception):
    pass


# ------------------------------------------------------------------------------------------------ S1QL text helpers
def string_literals(text):
    """[(start, end, content_as_written)] for every single-quoted S1QL string ('\\' escapes the next character)."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == "'":
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise GenError("unterminated string literal at offset %d" % i)
            out.append((i, j + 1, text[i + 1:j]))
            i = j + 1
        else:
            i += 1
    return out


def regex_literals(text):
    """Every regex literal of a `matches` operator (single or list form), as written."""
    lits = string_literals(text)
    res = []
    for k, (s, e, c) in enumerate(lits):
        before = text[:s].rstrip()
        if before.endswith("("):
            before = before[:-1].rstrip()
        # list form: matches ('a', 'b'): walk back over earlier list members
        m = k
        while before.endswith(",") and m > 0:
            ps, pe, _ = lits[m - 1]
            if text[pe:s].strip(" ,") != "":
                break
            before = text[:ps].rstrip()
            if before.endswith("("):
                before = before[:-1].rstrip()
            m -= 1
        if re.search(r"\bmatches(:matchcase)?$", before):
            res.append(c)
    return res


def balanced(expr):
    """True when parentheses outside string literals balance and never go negative."""
    depth, last = 0, 0
    for s, e, _c in string_literals(expr):
        for ch in expr[last:s]:
            depth += ch == "("
            depth -= ch == ")"
            if depth < 0:
                return False
        last = e
    for ch in expr[last:]:
        depth += ch == "("
        depth -= ch == ")"
        if depth < 0:
            return False
    return depth == 0


def lint_query(text, sub_max=None, total_max=None):
    """Problems that make a rule unfit to generate (skip + report, never truncate)."""
    probs = []
    try:
        regs = regex_literals(text)
    except GenError as e:
        return [str(e)]
    for r in regs:
        b = len(r.encode("utf-8"))
        if b > REGEX_MAX:
            probs.append("regex of %d bytes > %d" % (b, REGEX_MAX))
    if S1_10_TOKENS.search(text):
        probs.append("S1QL 1.0 token in a 2.0 body")
    if sub_max is not None and len(text) > sub_max:
        probs.append("correlation sub-query of %d chars > %d" % (len(text), sub_max))
    if total_max is not None and len(text) > total_max:
        probs.append("scheduled query of %d chars > %d [ASSUMPTION limit]" % (len(text), total_max))
    return probs


# ------------------------------------------------------------------------------------------------ rules-file parser
def parse_md(text):
    """{rule_id: {"name", "blocks": [(lang, label, body)], "section": text}} plus {"_conventions": text, parent ids}."""
    lines = text.split("\n")
    heads = []                               # (line index, level, rule id or None)
    for i, ln in enumerate(lines):
        m = re.match(r"^(#{1,6}) (.*)$", ln)
        if m:
            rid = RULE_ID_RE.search(m.group(2))
            heads.append((i, len(m.group(1)), rid.group(0) if rid else None, m.group(2)))
    rules = {}
    for k, (i, lvl, rid, title) in enumerate(heads):
        end = len(lines)
        for j, lvl2, _r, _t in heads[k + 1:]:
            if lvl2 <= lvl:
                end = j
                break
        nxt = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
        if title.startswith("Conventions"):
            rules["_conventions"] = {"section": "\n".join(lines[i:end])}
        if not rid or lvl < 3:
            continue
        if rid in rules:
            raise GenError("rule id %s has two headings" % rid)
        own = lines[i:nxt]                   # the heading's own text up to the next heading of any level
        blocks, n, label = [], 1, ""
        while n < len(own):
            fm = re.match(r"^```(s1ql|powerquery|json)?\s*$", own[n])
            if fm:
                lang = fm.group(1) or ""
                body = []
                n += 1
                while n < len(own) and own[n] != "```":
                    body.append(own[n])
                    n += 1
                if n >= len(own):
                    raise GenError("%s: unterminated code block" % rid)
                if lang in ("s1ql", "powerquery"):
                    blocks.append((lang, label, "\n".join(body)))
                label = ""
            elif own[n].strip():
                label = own[n].strip()
            n += 1
        nm = NAME_RE.search("\n".join(own))
        rules[rid] = {"name": nm.group(1) if nm else None, "blocks": blocks,
                      "section": "\n".join(lines[i:end]), "level": lvl}
    if "_conventions" not in rules:
        raise GenError("no 'Conventions' section in the rules file")
    return rules


# ------------------------------------------------------------------------------------------------ payload builders
def severity_of(name, rid):
    m = re.match(r"^%s (High|Medium|Low|Critical|Info):" % re.escape(rid), name or "")
    if not m:
        raise GenError("%s: name %r does not start with '<rule id> <severity>:'" % (rid, name))
    return m.group(1)


DESCRIPTION_PREFIX = ("AgenticDetect-Toolkit rule %s (AIA = AI-agent attack: an intrusion run by an AI agent rather "
                      "than a person).")


def base_data(rid, name, qtype, severity):
    """The description starts with the definition line; s1_loader.py appends its alert-only text and the
    [aia-import:v1 ...] ownership marker after it. No description length limit is known for STAR rules (none in the
    rules file or the vendor material it cites), so none is enforced here."""
    return {"name": name, "description": DESCRIPTION_PREFIX % rid, "queryType": qtype, "queryLang": "2.0", "severity": severity,
            "status": "Draft", "expirationMode": "Permanent", "treatAsThreat": "UNDEFINED",
            "networkQuarantine": False}


def body(data):
    return {"data": data, "filter": {"siteIds": [SCOPE_PLACEHOLDER]}}


def build(md_text):
    """Returns (objects {rule_key: request body}, manifest rows, skipped [(key, reason)], drift problems)."""
    rules = parse_md(md_text)
    drift = []
    for sec, needles in DRIFT.items():
        txt = rules.get(sec, {}).get("section", "")
        for nd in needles:
            if nd not in txt:
                drift.append("rules file section %s no longer contains %r (settings drift: update gen_s1_import.py)"
                             % (sec, nd))
    known = set(EVENTS) | set(CORR) | set(SCHED) | {"AIA-02", "AIA-04", "AIA-06", "AIA-14", "AIA-SEQ"}
    for rid, r in rules.items():
        if rid.startswith("_"):
            continue
        if rid not in known:
            drift.append("rules file has a rule heading %s the generator does not know (add it)" % rid)
        elif rid not in set(EVENTS) | set(CORR) | set(SCHED) and r["blocks"]:
            drift.append("parent section %s now carries a query block (the generator ignores it)" % rid)
    objs, rows, skipped = {}, [], []

    def need(rid):
        if rid not in rules:
            raise GenError("rule %s not found in the rules file" % rid)
        r = rules[rid]
        if not r["name"] or not r["name"].startswith(rid + " "):
            raise GenError("%s: no 'Name / alert title' starting with the rule id" % rid)
        return r

    for rid in EVENTS:
        r = need(rid)
        if len(r["blocks"]) != 1 or r["blocks"][0][0] != "s1ql" or "\n" in r["blocks"][0][2]:
            raise GenError("%s: expected exactly one single-line s1ql block, found %d" % (rid, len(r["blocks"])))
        q = r["blocks"][0][2]
        sev = severity_of(r["name"], rid)
        cool = 0 if sev == "High" else 60
        if sev == "High" and "| Cool-off | 0 (off) |" not in r["section"]:
            drift.append("%s: High rule without 'Cool-off | 0 (off)' in its settings table" % rid)
        probs = lint_query(q)
        if probs:
            skipped.append((rid, "; ".join(probs)))
            continue
        d = base_data(rid, r["name"], "events", sev)
        d["s1ql"] = q
        d["coolOffSettings"] = {"renotifyMinutes": cool}
        objs[rid] = body(d)
        rows.append({"rule": rid, "type": "events", "severity": sev, "chars": len(q)})

    for rid, cfg in CORR.items():
        r = need(rid)
        subs = [b for b in r["blocks"]]
        if len(subs) != cfg["subs"] or any(b[0] != "s1ql" for b in subs):
            raise GenError("%s: expected %d s1ql sub-query blocks, found %d" % (rid, cfg["subs"], len(subs)))
        for n, (_l, label, _q) in enumerate(subs, 1):
            if not label.startswith("Sub-query %d" % n):
                raise GenError("%s: block %d is labelled %r, expected 'Sub-query %d'" % (rid, n, label, n))
        sev = severity_of(r["name"], rid)
        probs = []
        for n, (_l, _lab, q) in enumerate(subs, 1):
            probs += ["sub-query %d: %s" % (n, p) for p in lint_query(q, sub_max=SUBQUERY_MAX)]
        if probs:
            skipped.append((rid, "; ".join(probs)))
            continue
        d = base_data(rid, r["name"], "correlation", sev)
        d["s1ql"] = ""
        d["coolOffSettings"] = {"renotifyMinutes": 0 if sev == "High" else 60}
        cp = {"entity": cfg["entity"]}
        if "customEntity" in cfg:
            cp["customEntity"] = cfg["customEntity"]
        cp.update({"matchInOrder": cfg["matchInOrder"], "timeWindow": {"windowMinutes": cfg["window"]},
                   "subQueries": [{"matchesRequired": 1, "subQuery": q} for _l, _lab, q in subs]})
        d["correlationParams"] = cp
        objs[rid] = body(d)
        rows.append({"rule": rid, "type": "correlation", "severity": sev,
                     "chars": [len(q) for _l, _lab, q in subs]})

    for rid, cfg in SCHED.items():
        r = need(rid)
        sev = severity_of(r["name"], rid)
        parts = cfg.get("parts")
        if parts:
            if len(r["blocks"]) != len(parts):
                raise GenError("%s: expected %d powerquery parts, found %d" % (rid, len(parts), len(r["blocks"])))
            items = []
            for p, (lang, label, q) in zip(parts, r["blocks"]):
                if lang != "powerquery" or not label.startswith("Part %s " % p):
                    raise GenError("%s: part %s block is %s / %r" % (rid, p, lang, label))
                items.append(("%s-%s" % (rid, p), "%s [part %s]" % (r["name"], p), q))
        else:
            if len(r["blocks"]) != 1 or r["blocks"][0][0] != "powerquery":
                raise GenError("%s: expected one powerquery block" % rid)
            items = [(rid, r["name"], r["blocks"][0][2])]
        for key, name, q in items:
            probs = lint_query(q, total_max=SCHEDULED_MAX)
            if probs:
                skipped.append((key, "; ".join(probs)))
                continue
            d = base_data(key, name, "scheduled", sev)
            d["scheduledParams"] = {"query": q, "runIntervalMinutes": cfg["interval"],
                                    "lookbackWindowMinutes": cfg["lookback"], "entityMappings": ["agent.uuid"]}
            objs[key] = body(d)
            rows.append({"rule": key, "type": "scheduled", "severity": sev, "chars": len(q),
                         "scope": "site only"})
    return objs, rows, skipped, drift


def dump(obj):
    return json.dumps(obj, indent=1, ensure_ascii=False) + "\n"


def render(md_text):
    """{relative file name: text} for everything under generated/ plus the drift problems."""
    objs, rows, skipped, drift = build(md_text)
    files = {}
    for key, ob in objs.items():
        files[key + ".json"] = dump(ob)
    for row in rows:
        row["file"] = row["rule"] + ".json"
        row["sha256"] = hashlib.sha256(files[row["file"]].encode("utf-8")).hexdigest()
    manifest = {
        "pack": "AgenticDetect-Toolkit %s" % VERSION,
        "version": VERSION,
        "generator": "sentinelone/import/gen_s1_import.py",
        "source": "sentinelone/aia_star_rules.md",
        "source_sha256": hashlib.sha256(md_text.encode("utf-8")).hexdigest(),
        "scope_placeholder": SCOPE_PLACEHOLDER,
        "every_rule": {"status": "Draft", "treatAsThreat": "UNDEFINED", "networkQuarantine": False,
                       "queryLang": "2.0", "response_actions": "none"},
        "limits": {"correlation_subquery_chars": SUBQUERY_MAX, "regex_bytes": REGEX_MAX,
                   "scheduled_query_chars_ASSUMPTION": SCHEDULED_MAX},
        "starter": list(STARTER),
        "rules": rows,
        "skipped": [{"rule": k, "reason": v} for k, v in skipped],
        "assumptions": API_ASSUMPTIONS,
    }
    files["manifest.json"] = dump(manifest)
    return files, drift


def check(md_path=RULES_MD, out_dir=OUT_DIR):
    """Regenerate in memory and compare with out_dir. Returns a list of problems (empty = in sync)."""
    with open(md_path, encoding="utf-8") as fh:
        md_text = fh.read()
    try:
        files, drift = render(md_text)
    except GenError as e:
        return ["generator error: %s" % e]
    probs = list(drift)
    on_disk = set(f for f in os.listdir(out_dir) if f.endswith(".json")) if os.path.isdir(out_dir) else set()
    for f in sorted(set(files) | on_disk):
        if f not in files:
            probs.append("generated/%s is not produced by the generator any more (stale file)" % f)
        elif f not in on_disk:
            probs.append("generated/%s missing (run gen_s1_import.py)" % f)
        else:
            with open(os.path.join(out_dir, f), encoding="utf-8") as fh:
                if fh.read() != files[f]:
                    probs.append("generated/%s differs from a fresh generation (edited by hand or rules file "
                                 "changed: re-run gen_s1_import.py)" % f)
    return probs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rules-md", default=RULES_MD)
    ap.add_argument("--out", default=OUT_DIR)
    ap.add_argument("--check", action="store_true", help="regenerate in memory and compare; write nothing")
    o = ap.parse_args(argv)
    if o.check:
        probs = check(o.rules_md, o.out)
        for p in probs:
            print("DRIFT: " + p)
        print("gen_s1_import --check: %s" % ("OK (generated/ matches aia_star_rules.md)" if not probs
                                             else "FAIL (%d problem(s))" % len(probs)))
        return 1 if probs else 0
    with open(o.rules_md, encoding="utf-8") as fh:
        md_text = fh.read()
    try:
        files, drift = render(md_text)
    except GenError as e:
        print("ERROR: %s" % e)
        return 1
    if drift:
        for p in drift:
            print("DRIFT: " + p)
        print("refusing to write: settings drift between the rules file and the generator")
        return 1
    os.makedirs(o.out, exist_ok=True)
    for f in os.listdir(o.out):
        if f.endswith(".json") and f not in files:
            os.remove(os.path.join(o.out, f))
            print("removed stale generated/%s" % f)
    for f, t in sorted(files.items()):
        with open(os.path.join(o.out, f), "w", encoding="utf-8") as fh:
            fh.write(t)
    man = json.loads(files["manifest.json"])
    print("wrote %d rule file(s) + manifest.json to %s" % (len(man["rules"]), o.out))
    for s in man["skipped"]:
        print("SKIPPED %s: %s" % (s["rule"], s["reason"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
