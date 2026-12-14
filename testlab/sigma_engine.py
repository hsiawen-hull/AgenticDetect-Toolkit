#!/usr/bin/env python3
"""sigma_engine.py - run the pack's Sigma rules (real pySigma + sqlite backend) over one generated test-lab scenario.

Run ONLY with the Sigma venv's interpreter (default ~/.local/venvs/aia-sigma, lock: requirements-sigma.lock), always
with -I. run_tests.py calls it as a subprocess, so the lab itself stays standard-library only:

  ~/.local/venvs/aia-sigma/bin/python -I sigma_engine.py --rules ../sigma --list
  ~/.local/venvs/aia-sigma/bin/python -I sigma_engine.py --rules ../sigma --outdir out/<scenario>

What it does (nothing leaves this machine, nothing is installed):
  1. Loads ../sigma/*.yml as ONE collection (correlations resolve their referenced rules by name).
  2. Builds a placeholder pipeline from the scenario fixtures (value_placeholders: aia_ti_ips <- fixtures/ioc.txt,
     aia_server_ips / aia_server_hosts <- fixtures/assets.csv classes A-D), the same mechanism as
     ../sigma/pipelines/aia_placeholders_example.yaml. No field-mapping pipeline: the data below is loaded under the
     Sigma field names the rules use.
  3. Loads the generated data into one in-memory SQLite DB per Sigma logsource category, each with a table `logs`
     (the backend's default) and a `timestamp` column (ISO, UTC) for correlations; registers REGEXP (RE2 when the
     google-re2 module is present, as in the lock file, else Python re; case-sensitive like Sigma |re).
  4. Converts each emitted rule / correlation with sqliteBackend and runs it against the DB of its category.
  5. 2026-12-13 (SPEC "High = sequence"): a correlation whose referenced rules span MORE than one logsource category
     (aia_seq_host_sequence: process_creation + file_event step inputs) runs over ONE combined DB holding every
     category's rows. Every row carries the lab-only column `aia_category`, and the lab pipeline adds the condition
     aia_category = <the rule's logsource category> to every rule (what a real backend pipeline does with EventID /
     the table per category), so a process rule never matches a file row in the combined table. Single-category rules
     and correlations keep their per-category DB.

Field mapping (generated file -> Sigma field):
  process_creation  sysmon.jsonl EventID 1   Image, CommandLine, ParentImage, OriginalFileName, User, Computer; UtcTime -> timestamp
  file_event        sysmon.jsonl EventID 11  Image, TargetFilename, Computer; UtcTime -> timestamp
  dns_query         sysmon.jsonl EventID 22  Image, QueryName, QueryResults, Computer; UtcTime -> timestamp
  network_connection sysmon.jsonl EventID 3  Image, SourceIp, DestinationIp, DestinationPort, Initiated, Computer;
                                             UtcTime -> timestamp (2026-12-13: AIA-14 NETRECON burst correlations)
  security          windows_security.jsonl   2026-12-13 (AIA-14 auth spray): Windows Security 4625 / 4771 logged on the DC
                    (lab category for       (EventID, TargetUserName, IpAddress, WorkstationName, Computer); UtcTime ->
                     product windows /       timestamp. Sigma has no category for it: a rule with logsource service
                     service security)       security is run as category "security", evidence source "auth"
  ps_script         powershell.jsonl EventID 4104  ScriptBlockText, Path, Computer; UtcTime -> timestamp (review 2:
                                             script_block events; before, the ps_script rule never ran in the lab)
  webserver         iis/<host>/u_ex*.log     W3C names as logged, lower-cased: c-ip, s-ip, cs-method, cs-uri-stem,
                                             cs-uri-query, sc-status, cs-host; cs(User-Agent) -> cs-user-agent,
                                             cs(X-C) -> cs-x-c, cs(<Header>) -> cs-<header>; date+time -> timestamp
  firewall          fw/fortigate_traffic.csv srcip -> src_ip, dstip -> dst_ip, dstport -> dst_port, action, app,
                                             hostname -> dst_host; eventtime (ns epoch) -> timestamp
  proxy             fw/fortigate_traffic.csv rows with a hostname: srcip -> c-ip, hostname -> cs-host, url -> c-uri
Output (stdout): JSON {"engine": ..., "rules": [...], "hits": [{file, name, title, level, category, kind, aia, rows,
sources, first_utc, last_utc, alert_utc (ISO Z: a correlation's first completion time), hosts (Computer values)}], "errors": [...], "executed": [emitted rules run over >= 1 input row], "no_input": [emitted
rules whose category had no rows in this scenario], "unsupported": [emitted rules whose category the lab cannot load
at all]}. review 2: run_tests.py fails the run on "unsupported" and on a rule that never ran with input in any
scenario; a malformed IIS line is an error, not silently dropped.
"""
import argparse
import csv
import datetime as dt
import glob
import json
import os
import re
import sqlite3
import sys

try:
    import re2 as _rx  # google-re2 (in the lock file): RE2 semantics, like most SIEM regex engines
    _RX_NAME = "re2"
except Exception:  # pragma: no cover
    _rx = re
    _RX_NAME = "python-re"

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.processing.pipeline import ProcessingPipeline

EDR = {"process_creation", "file_event", "dns_query", "ps_script", "network_connection", "registry_set",
       "image_load", "driver_load", "create_remote_thread", "process_access"}
WEB = {"webserver"}
FW = {"firewall", "proxy"}
AUTH = {"security"}       # 2026-12-13: Windows Security (service security) -> evidence source "auth"


# review 9: backend throttle the sigma README requires for the sequence correlation (rolling, per Computer)
THROTTLE = {"aia_seq_host_sequence": 3600}


def via_of(cat):
    return "edr" if cat in EDR else "web" if cat in WEB else "fw" if cat in FW else "auth" if cat in AUTH else "other"


def lcat(ls):
    """A rule's lab category: its logsource category, or "security" for product windows / service security."""
    return ls.category or ("security" if (ls.service or "") == "security" else None)


def aia_of(path, name=None):
    """AIA ID from the file name (aia05_... -> AIA-05); a rule NAME aia03w_ / aia08w_ / aia11o_ gives the behaviour
    variant (AIA-03w / AIA-08w / AIA-11o keep their own ID: review 1)."""
    b = os.path.basename(path)
    if "score" in b:
        return "AIA-SCORE"
    if b.startswith("aia_seq"):          # 2026-12-13: the host sequence correlation and its step inputs
        return "AIA-SEQ"
    m2 = re.match(r"aia(\d\d)([wo])_", name or "")
    if m2:
        return "AIA-%s%s" % m2.groups()
    m = re.match(r"aia(\d\d)", b)
    return "AIA-" + m.group(1) if m else "AIA-??"


_cache = {}


def regexp(pattern, value):
    if value is None:
        return 0
    rx = _cache.get(pattern)
    if rx is None:
        rx = _cache[pattern] = _rx.compile(pattern)
    return 1 if rx.search(str(value)) else 0


def iso(t):
    return t.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


# ---------------------------------------------------------------------------------------------------- data loading
def load_rows(outdir):
    rows = {k: [] for k in ("process_creation", "file_event", "dns_query", "network_connection", "ps_script",
                            "webserver", "firewall", "proxy", "security")}
    problems = []
    pp = os.path.join(outdir, "powershell.jsonl")
    if os.path.isfile(pp):
        for ln in open(pp, encoding="utf-8"):
            if not ln.strip():
                continue
            x = json.loads(ln)
            if int(x.get("EventID", 0)) == 4104:
                rows["ps_script"].append({"timestamp": x.get("UtcTime"), "ScriptBlockText": x.get("ScriptBlockText"),
                                          "Path": x.get("Path"), "Computer": x.get("Computer"),
                                          "EventID": "4104"})
    sp = os.path.join(outdir, "sysmon.jsonl")
    if os.path.isfile(sp):
        cat = {1: "process_creation", 11: "file_event", 22: "dns_query", 3: "network_connection"}
        for ln in open(sp, encoding="utf-8"):
            if not ln.strip():
                continue
            x = json.loads(ln)
            c = cat.get(int(x.get("EventID", 0)))
            if c:
                x = dict(x)
                x["timestamp"] = x.get("UtcTime")
                rows[c].append(x)
    wp = os.path.join(outdir, "windows_security.jsonl")     # 2026-12-13: 4625 / 4771 on the DC (AIA-14 spray)
    if os.path.isfile(wp):
        for ln in open(wp, encoding="utf-8"):
            if not ln.strip():
                continue
            x = json.loads(ln)
            rows["security"].append({"timestamp": x.get("UtcTime"), "EventID": str(x.get("EventID")),
                                     "TargetUserName": x.get("TargetUserName"), "IpAddress": x.get("IpAddress"),
                                     "WorkstationName": x.get("WorkstationName"), "Computer": x.get("Computer")})
    for f in sorted(glob.glob(os.path.join(outdir, "iis", "*", "*.log"))):
        fields = []
        for ln in open(f, encoding="utf-8"):
            ln = ln.rstrip("\r\n")
            if ln.startswith("#Fields:"):
                fields = ln.split()[1:]
                continue
            if not ln or ln.startswith("#"):
                continue
            vals = ln.split(" ")
            if len(vals) != len(fields):
                problems.append("malformed IIS line in %s (%d fields, #Fields has %d)" % (
                    os.path.relpath(f, outdir), len(vals), len(fields)))
                continue
            rec = {}
            for k, v in zip(fields, vals):
                k2 = k.lower()
                m = re.fullmatch(r"cs\((.+)\)", k2)
                if m:
                    k2 = "cs-" + m.group(1)
                rec[k2] = v
            rec["timestamp"] = rec.get("date", "") + " " + rec.get("time", "")
            rows["webserver"].append(rec)
    fg = os.path.join(outdir, "fw", "fortigate_traffic.csv")
    if os.path.isfile(fg):
        for x in csv.DictReader(open(fg, encoding="utf-8", newline="")):
            try:
                ts = iso(dt.datetime.fromtimestamp(int(x["eventtime"]) / 1e9, dt.timezone.utc))
            except (KeyError, ValueError):
                continue
            rows["firewall"].append({"timestamp": ts, "src_ip": x.get("srcip"), "dst_ip": x.get("dstip"),
                                     "dst_port": x.get("dstport"), "action": x.get("action"), "app": x.get("app"),
                                     "dst_host": x.get("hostname")})
            if x.get("hostname"):
                rows["proxy"].append({"timestamp": ts, "c-ip": x.get("srcip"), "cs-host": x.get("hostname"),
                                      "c-uri": x.get("url"), "r-dns": x.get("hostname")})
    for cat, recs in rows.items():       # 2026-12-13: lab-only category column (combined DB, category condition)
        for r_ in recs:
            r_["aia_category"] = cat
    return rows, problems


def rule_fields(coll):
    """Every field any rule tests or groups by: created as (NULL) columns so a rule whose field the scenario does not
    log (e.g. a custom request header) simply does not match instead of failing with 'no such column'."""
    out = {"timestamp"}

    def walk(d):
        for x in getattr(d, "detection_items", []):
            if hasattr(x, "detection_items"):
                walk(x)
            elif getattr(x, "field", None):
                out.add(x.field)
    for r in coll.rules:
        if isinstance(r, SigmaCorrelationRule):
            out.update(r.group_by or [])
        else:
            for d in r.detection.detections.values():
                walk(d)
    return out


def make_db(recs, extra_cols=()):
    db = sqlite3.connect(":memory:")
    db.create_function("regexp", 2, regexp, deterministic=True)
    cols = sorted({k for r in recs for k in r} | {"timestamp"} | set(extra_cols))
    # TEXT COLLATE NOCASE, as Zircolite builds its table: TEXT affinity lets `sc-status`=200 match the logged '200',
    # NOCASE gives Sigma's case-insensitive plain equality (LIKE is ASCII-case-insensitive anyway; REGEXP stays
    # case-sensitive like Sigma |re).
    db.execute("CREATE TABLE logs (%s)" % ", ".join('"%s" TEXT COLLATE NOCASE' % c.replace('"', '""') for c in cols))
    db.executemany("INSERT INTO logs VALUES (%s)" % ",".join("?" * len(cols)),
                   [[None if r.get(c) is None else str(r.get(c)) for c in cols] for r in recs])
    return db


# ---------------------------------------------------------------------------------------------------- pipeline
def placeholder_pipeline(outdir):
    fx = os.path.join(outdir, "fixtures") if outdir else ""
    ti, srv_ip, srv_host = [], [], []
    if fx and os.path.isfile(os.path.join(fx, "ioc.txt")):
        ti = [l.split("#")[0].strip() for l in open(os.path.join(fx, "ioc.txt"), encoding="utf-8")]
        ti = [x for x in ti if x]
    if fx and os.path.isfile(os.path.join(fx, "assets.csv")):
        for a in csv.DictReader(open(os.path.join(fx, "assets.csv"), encoding="utf-8")):
            if (a.get("Class") or "B").strip().upper() in "ABCD":
                if a.get("IP"):
                    srv_ip.append(a["IP"].strip())
                if a.get("Host"):
                    srv_host.append(a["Host"].strip())
    # 2026-12-13 (AIA-14): internal prefixes (RFC 1918 + the lab's internal 192.0.2.0/24) and the NETRECON exclusions =
    # allowlist entries + inventory Role scanner / management / dc (hosts by name, sources by address)
    excl_ip, excl_host = [], []
    if fx and os.path.isfile(os.path.join(fx, "allowlist.txt")):
        for l in open(os.path.join(fx, "allowlist.txt"), encoding="utf-8"):
            v = l.split("#")[0].strip()
            if v:
                (excl_ip if re.match(r"^[\d.:a-fA-F/]+$", v) else excl_host).append(v)
    if fx and os.path.isfile(os.path.join(fx, "assets.csv")):
        for a in csv.DictReader(open(os.path.join(fx, "assets.csv"), encoding="utf-8")):
            if {x.strip().lower() for x in (a.get("Role") or "").split(";")} & {"scanner", "management", "dc"}:
                if a.get("IP"):
                    excl_ip.append(a["IP"].strip())
                if a.get("Host"):
                    excl_host.append(a["Host"].strip())
    internal = ["10.", "192.168."] + ["172.%d." % n for n in range(16, 32)] + ["192.0.2."]
    jvm = []
    if fx and os.path.isfile(os.path.join(fx, "java_appservers.txt")):
        jvm = [l.split("#")[0].strip() for l in open(os.path.join(fx, "java_appservers.txt"), encoding="utf-8")]
        jvm = [x for x in jvm if x]
    # An empty list would leave the placeholder unresolved: use a never-matching documentation value instead.
    none = ["192.0.2.255"]
    doc = {"name": "AIA placeholders (test lab, from scenario fixtures)", "priority": 10,
           "vars": {"aia_ti_ips": ti or none, "aia_server_ips": srv_ip or none,
                    "aia_server_hosts": srv_host or ["no-such-host.invalid"],
                    # review 4: verified app-server JVMs (scenario java_appserver_images); deploy paths: none
                    "aia_java_appserver_images": jvm or ["C:\\no-such-jvm.invalid\\java.exe"],
                    "aia_deploy_paths": ["C:\\no-such-deploy-path.invalid\\"],
                    "aia_internal_prefixes": internal,
                    "aia_netrecon_excluded_hosts": excl_host or ["no-such-host.invalid"],
                    "aia_netrecon_excluded_ips": excl_ip or none},
           "transformations": [{"id": "aia_value_placeholders", "type": "value_placeholders",
                                "include": ["aia_ti_ips", "aia_server_ips", "aia_server_hosts",
                                            "aia_java_appserver_images", "aia_deploy_paths", "aia_internal_prefixes",
                                            "aia_netrecon_excluded_hosts", "aia_netrecon_excluded_ips"]}] + [
               # 2026-12-13: the logsource category as a condition (lab-only column), like a backend's EventID / table
               {"id": "aia_category_" + c, "type": "add_condition", "conditions": {"aia_category": c},
                "rule_conditions": [{"type": "logsource", "category": c} if c != "security" else
                                    {"type": "logsource", "product": "windows", "service": "security"}]}
               for c in CATEGORIES]}
    return ProcessingPipeline.from_dict(doc)


CATEGORIES = ("process_creation", "file_event", "dns_query", "network_connection", "ps_script", "webserver", "firewall",
              "proxy", "security")


def categories_of(rule, by_name):
    """Every logsource category a rule / correlation reads (a correlation: the union over its referenced rules)."""
    if isinstance(rule, SigmaCorrelationRule):
        out = set()
        for ref in rule.rules:
            r = getattr(ref, "rule", None) or by_name.get(str(getattr(ref, "reference", ref)))
            if r is not None:
                out |= categories_of(r, by_name)
        return out
    return {lcat(rule.logsource)}


def load_collection(rules_dir):
    files = sorted(glob.glob(os.path.join(rules_dir, "*.yml")))
    return SigmaCollection.load_ruleset(files), files


def category_of(rule, by_name):
    if isinstance(rule, SigmaCorrelationRule):
        for ref in rule.rules:
            r = getattr(ref, "rule", None) or by_name.get(str(getattr(ref, "reference", ref)))
            if r is not None:
                return category_of(r, by_name)
        return None
    return lcat(rule.logsource)


def describe(coll):
    by_name = {r.name: r for r in coll.rules if getattr(r, "name", None)}
    out = []
    for r in coll.rules:
        corr = isinstance(r, SigmaCorrelationRule)
        out.append({"file": os.path.basename(str(r.source.path)) if r.source else "?", "name": r.name,
                    "title": r.title, "level": str(r.level.name).lower() if r.level else None,
                    "kind": "correlation" if corr else "rule", "category": category_of(r, by_name),
                    "output": bool(getattr(r, "_output", True)), "aia": aia_of(str(r.source.path) if r.source else "", r.name),
                    "categories": sorted(c for c in categories_of(r, by_name) if c)})
    for d in out:
        d["via"] = via_of(d["category"])
    return out, by_name


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", required=True)
    ap.add_argument("--outdir")
    ap.add_argument("--list", action="store_true")
    o = ap.parse_args(argv)
    import importlib.metadata as md
    eng = "pySigma %s + pysigma-backend-sqlite %s, regex %s" % (md.version("pySigma"),
                                                               md.version("pysigma-backend-sqlite"), _RX_NAME)
    coll, files = load_collection(o.rules)
    meta, by_name = describe(coll)
    if o.list:
        json.dump({"engine": eng, "files": [os.path.basename(f) for f in files], "rules": meta}, sys.stdout)
        return 0
    backend = sqliteBackend(processing_pipeline=placeholder_pipeline(o.outdir))
    rows, problems = load_rows(o.outdir)
    fields = rule_fields(coll)
    dbs = {}
    hits, errors = [], list(problems)
    executed, no_input, unsupported = [], [], []
    # Plain rules first (also the non-emitted base rules: a correlation needs their compiled predicates), then the
    # correlations - the order sigma-cli uses when it converts a whole folder.
    order = [k for k, m in enumerate(meta) if m["kind"] == "rule"] + \
            [k for k, m in enumerate(meta) if m["kind"] == "correlation"]
    for k in order:
        r, m = coll.rules[k], meta[k]
        try:
            qs = (backend.convert_correlation_rule(r) if m["kind"] == "correlation" else backend.convert_rule(r))
        except Exception as e:
            errors.append("%s/%s convert: %s: %s" % (m["file"], m["name"] or m["title"], type(e).__name__, e))
            continue
        cat = m["category"]
        if not m["output"]:
            continue  # base rule of a correlation (runs inside the correlation's query)
        label = "%s/%s" % (m["file"], m["name"] or m["title"])
        cats = m.get("categories") or [cat]
        if any(c not in rows for c in cats):
            unsupported.append(label)   # the lab cannot load this category at all: run_tests.py fails the run
            continue
        if not any(rows[c] for c in cats):
            no_input.append(label)      # no rows of this category in this scenario (recorded, not an error here)
            continue
        executed.append(label)
        if len(cats) > 1:               # 2026-12-13: cross-category correlation -> one combined DB
            cat = "_combined"
            if cat not in dbs:
                dbs[cat] = make_db([x for c in CATEGORIES for x in rows[c]], fields)
        elif cat not in dbs:
            dbs[cat] = make_db(rows[cat], fields)
        for q in qs:
            try:
                cur = dbs[cat].execute(q)
                cols = [d[0] for d in cur.description]
                res = [dict(zip(cols, x)) for x in cur.fetchall()]
            except sqlite3.Error as e:
                errors.append("%s/%s sql: %s" % (m["file"], m["name"] or m["title"], e))
                continue
            if not res:
                continue
            srcs, times, hosts_ = set(), [], set()
            for x in res:
                if x.get("Computer"):
                    hosts_.add(str(x["Computer"]))
                if "group_keys" in x:
                    try:
                        gk = json.loads(x["group_keys"] or "{}")
                    except ValueError:
                        gk = {}
                    for k in ("c-ip", "src_ip", "Computer"):
                        if gk.get(k):
                            srcs.add(str(gk[k]))
                    if gk.get("Computer"):
                        hosts_.add(str(gk["Computer"]))
                    if x.get("occurrence_time") is not None:
                        times.append(float(x["occurrence_time"]))
                else:
                    for k in ("c-ip", "src_ip", "Computer"):
                        if x.get(k):
                            srcs.add(str(x[k]))
                            break
                    if x.get("timestamp"):
                        times.append(x["timestamp"])
            # review 9: the documented backend throttle of the sequence correlation (aia_seq_host_sequence description):
            # once per Computer per ROLLING window after each alert; the first alert of a period is the one that acts
            thr = THROTTLE.get(m.get("name") or "")
            throttled = None
            if thr and any("group_keys" in x for x in res):
                last_by, kept = {}, 0
                for x in sorted(res, key=lambda r: float(r.get("occurrence_time") or 0)):
                    try:
                        hk = (json.loads(x.get("group_keys") or "{}") or {}).get("Computer")
                    except ValueError:
                        hk = None
                    t = float(x.get("occurrence_time") or 0)
                    if hk in last_by and t - last_by[hk] < thr:
                        continue
                    last_by[hk] = t
                    kept += 1
                throttled = {"window_s": thr, "rows": len(res), "alerts": kept}
            first = min(times) if times else None
            last = max(times) if times else None
            if isinstance(first, float):
                first = iso(dt.datetime.fromtimestamp(first, dt.timezone.utc))
            if isinstance(last, float):
                last = iso(dt.datetime.fromtimestamp(last, dt.timezone.utc))
            # alert_utc (2026-12-13): ISO-8601 Z time of the first alert = for a correlation its first occurrence_time
            # (the event that completed it: aia_seq_host_sequence = the third distinct step), for a rule the first event
            alert = None
            if first:
                alert = str(first).replace(" ", "T")[:23].rstrip(".") + "Z"
            hits.append(dict(m, rows=len(res), sources=sorted(srcs)[:20], first_utc=first, last_utc=last,
                             alert_utc=alert, hosts=sorted(hosts_)[:20], throttle=throttled))
    json.dump({"engine": eng, "hits": hits, "errors": errors, "executed": executed, "no_input": no_input,
               "unsupported": unsupported}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
