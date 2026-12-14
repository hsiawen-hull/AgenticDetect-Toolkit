"""Emulation plug-in framework for the AIA test lab.

An emulation is a small Python re-implementation of ONE platform rule's logic, run over the rows generate.py wrote.
It is NOT the real engine: KQL / LogScale / FortiSIEM semantics (case rules, has vs contains tokenisation, regex
dialect, time windows, joins, watchlist lookups) are approximated. A pass here means "the rule's logic as we read it
matches this synthetic data", not "the deployed rule fires". Level 2 (README) runs the real queries.

File naming:  emulations/<platform>_<AIA-ID>[<suffix>].py     e.g. defender_AIA-01.py, logscale_AIA-04.py
              platform in: defender, sentinel, logscale, falcon, fortisiem, sigma, sentinelone, fortiedr (2026-12-13)

Module contract:
  PLATFORM   = "defender"                  must match the file name prefix
  AIA        = "AIA-01"                    behaviour ID from docs/SPEC.md; the web / outbound VARIANTS keep their own ID
                                           (AIA-03w, AIA-08w, AIA-11o: review 1) - file name AIA-NN + suffix
  CONFIDENCE = "High" | "Medium" | "Low" | "Booster"
  VIA        = ["edr"]                     data the rule reads: any of edr, web, fw, dns
  TABLES     = ["DeviceProcessEvents"]     table names from load_tables() the rule needs
  RULE_REF   = "../sentinel/rules/AIA-01_....yaml"   the rule file being emulated (relative to the pack root)
  def detect(tables, ctx) -> list[dict]    each alert dict SHOULD carry: Timestamp, host, summary; MAY carry src_ip
                                           (used for allowlist suppression) and evidence (row excerpt)
Optional:
  RULE_TEXT  = ["literal", ...]            substrings copied verbatim from RULE_REF (regexes, thresholds). discover()
                                           reports a problem when one is no longer in the rule file (rule drift).
                                           review 6: SCOPED to the emulated rule's own body (Defender "// ---- RULE
                                           <id>" block, the Sentinel rule file, the Markdown section of the RULE_REF scope
                                           "(AIA-04)") - a literal that survives only in another rule no longer passes
  SHARED_TEXT = [literal, ...]             RULE_TEXT literals that live in the file's shared DEFINITIONS section
                                           (building blocks / paste-in regexes / conventions) and are referenced from the
                                           body by name; checked there, not in the body
  RULE_ALSO  = ["AIA-03w"]                 further sections of the same file that are part of this rule's body (e.g.
                                           LogScale AIA-05 = the WEBSHELL rows block under AIA-03w)
  EMU_ONLY   = {"NAME": "reason", ...}     review 6 binding check: every module-level predicate (compiled regex,
                                           regex-like / path / image / placeholder string, collection of such strings)
                                           and every predicate-like string literal compared inside detect() must be tied
                                           to a RULE_TEXT literal (verbatim, or the source of kql_regex()/ls_regex()), or
                                           be named here with the reason it is emulation-only (an approximation the
                                           platform performs elsewhere). Inline literals are named by their value.
  EMITS      = ["AIA-11", "AIA-11o"]       one rule that raises a behaviour AND its variant (title starts with the
                                           variant ID): the detector covers both IDs
  RULES      = ["AIA-06a", "AIA-06b"]     review 3: the PRODUCTION rule IDs (as named in RULE_REF) this emulation
                                           implements; checked against testlab/emulations/INVENTORY.yaml (every
                                           production rule must have an emulation or a documented exemption)
  alert "rule"                             the production rule ID that raised the alert (e.g. "AIA-06c"); default =
                                           the first AIA-NNx token of the title, else AIA. The per-platform action
                                           model (testlab/action_model/<platform>.yaml) keys on it
  alert "block_ok"                         the rule's own block eligibility (one validated public attacker IP); a
                                           rule that blocks must set it (missing = False for the action model)
  SUPPORTING = True                        a supporting / booster rule that is not a matrix behaviour (e.g. Falcon
                                           AIA-02s): alerts are reported as info, never as PASS for the AIA ID
  AIA-SEQ    file <platform>_AIA-SEQ.py (2026-12-13, SPEC "High = sequence"): the platform's sequence rule. Alerts follow
                                           the _seq.py contract (rule AIA-SEQ, High, via edr, host, Timestamp = the
                                           completing step event, steps = [{step, t, via, ev}] one per distinct step);
                                           run_tests.py S11 checks the list and the scenario's ground-truth steps
  alert "steps"                            2026-12-13: AIA-03 (KEY) alerts may carry [{step: KEY, ...}]; step signals may
                                           carry {"step": <STEP>} for reporting
  AIA-SCORE  file <platform>_AIA-SCORE.py: the platform's agent-score query. Alerts carry "band" and "score"; only
                                           scores >= 30 are alerts (as the rules do). run_tests.py shows the band.

Tables available. review 2: load_tables() validates the scenario's inputs against the generator manifest first
(every listed file present, SHA-256 and record count as generated, every always-generated file listed, no malformed
IIS line) and raises InputError otherwise - a missing benign fixture can no longer pass as "nothing fired":
  IIS raw      : iis (every iis/<host>/u_ex*.log line as a dict of its #Fields, plus _host, _raw, _ts)
  Defender XDR : DeviceProcessEvents DeviceFileEvents DeviceNetworkEvents DeviceEvents AlertEvidence DeviceInfo
                 IdentityLogonEvents (2026-12-13: Defender for Identity failed logons, DeviceName = the SOURCE host)
  Sentinel     : W3CIISLog CommonSecurityLog SecurityEvent (2026-12-13: 4625 / 4771 on the DC) (+ the Defender tables)
  Falcon       : falcon (all events) and falcon:<event_simpleName> (e.g. falcon:ProcessRollup2)
  Windows      : sysmon, sysmon:<EventID> (e.g. sysmon:1), windows_defender, windows_system, powershell (4104),
                 windows_security (2026-12-13: 4625 / 4771 logged on the DC)
  Firewall     : fw_pan, fw_fortigate (CSV rows as dicts)
"""
import csv
import ipaddress
import importlib.util
import json
import os
import re

PLATFORMS = ("defender", "sentinel", "logscale", "falcon", "fortisiem", "sigma", "sentinelone", "fortiedr")
NAME_RE = re.compile(r"^(?P<platform>[a-z]+)_(?P<aia>AIA-(\d\d|SCORE|SEQ))(?P<suffix>[a-z0-9]*)\.py$")
VARIANTS = ("AIA-03w", "AIA-08w", "AIA-11o")   # behaviour variants with their own ID and confidence (SPEC catalogue)
REQUIRED = ("PLATFORM", "AIA", "CONFIDENCE", "VIA", "TABLES", "RULE_REF", "detect")

# review 3 (IP validity). Production rules accept a block candidate only when it is a PUBLIC UNICAST address
# (loopback, link-local, multicast, reserved, documentation, CGNAT, private, unspecified and missing are rejected).
# The lab's synthetic attackers live in the documentation ranges (RFC 5737 / RFC 3849), so the lab - and only the
# lab - declares these ranges "public" (LAB_PUBLIC; analyzer: --lab-public-nets, a test-only switch). 192.0.2.0/24
# stays the lab's internal server range. Anything else non-global is rejected exactly as in production.
LAB_PUBLIC = ("198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
LAB_INTERNAL = ("192.0.2.0/24",)


def public_unicast(ip, lab_public=LAB_PUBLIC):
    """True when ip is ONE syntactically valid, globally routable unicast address (IPv4-mapped IPv6 unwrapped).
    lab_public: documentation ranges the lab treats as public (never in production)."""
    import ipaddress
    v = (ip or "").strip()
    if not v or "," in v or " " in v:
        return False
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if ip_in(str(a), LAB_INTERNAL):
        return False
    if lab_public and ip_in(str(a), lab_public):
        return True
    if a.is_multicast or a.is_loopback or a.is_link_local or a.is_reserved or a.is_unspecified or a.is_private:
        return False
    if a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return bool(a.is_global)

# Shared helpers the rules all use (kept in step with the pack's worker list)
WEB_WORKERS = {"w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe",
               "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe"}
JAVA_HOSTS = ("catalina", "tomcat", "jboss", "wildfly", "weblogic", "websphere")


def is_worker(name, cmdline=""):
    n = (name or "").lower()
    if n in WEB_WORKERS or n.startswith("php-fpm"):
        return True
    if n in ("java.exe", "javaw.exe", "java"):
        c = (cmdline or "").lower()
        return any(h in c for h in JAVA_HOSTS)
    return False


def worker_context(row):
    """KQL: InitiatingProcessFileName is a worker, or InitiatingProcessParentFileName is a worker."""
    return is_worker(row.get("InitiatingProcessFileName"), row.get("InitiatingProcessCommandLine")) or \
        is_worker(row.get("InitiatingProcessParentFileName"))


def host_key(device_name):
    return (device_name or "").split(".")[0].lower()


def _jsonl(path):
    out = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


def _csv(path):
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


class InputError(Exception):
    """Generated input missing, changed or malformed (fails the scenario for that detector)."""


ALWAYS_GENERATED = ["sysmon.jsonl", "powershell.jsonl", "windows_defender.jsonl", "windows_system.jsonl",
                    "windows_security.jsonl", "falcon.jsonl", "timeline.json", "fw/pan_traffic.csv",
                    "fw/fortigate_traffic.csv", "sentinel/W3CIISLog.jsonl", "sentinel/CommonSecurityLog.jsonl",
                    "sentinel/SecurityEvent.jsonl", "fixtures/assets.csv",
                    "fixtures/ioc.txt", "fixtures/allowlist.txt", "fixtures/java_appservers.txt",
                    "fixtures/placeholders.txt", "fixtures/config.csv"] + \
    ["defender/%s.jsonl" % n for n in ("DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents",
                                       "DeviceEvents", "AlertEvidence", "DeviceInfo", "IdentityLogonEvents")]


def validate_inputs(outdir):
    """Check outdir against manifest.json (generate.py): returns a list of problems (empty = OK)."""
    import hashlib
    sys_path = os.path.join(outdir, "manifest.json")
    if not os.path.isfile(sys_path):
        return ["manifest.json missing in %s" % outdir]
    man = json.load(open(sys_path, encoding="utf-8"))
    files, recs = man.get("files") or {}, man.get("records")
    probs = []
    if recs is None:
        probs.append("manifest has no record counts (regenerate with the current generate.py)")
        recs = {}
    for f in ALWAYS_GENERATED:
        if f not in files:
            probs.append("manifest does not list %s" % f)
    for f, sha in sorted(files.items()):
        p = os.path.join(outdir, f)
        if not os.path.isfile(p):
            probs.append("missing input %s" % f)
            continue
        if hashlib.sha256(open(p, "rb").read()).hexdigest() != sha:
            probs.append("input %s changed since generation (SHA-256 mismatch)" % f)
        if f in recs:
            n = _count_records(p)
            if n != recs[f]:
                probs.append("input %s has %d records, manifest says %d" % (f, n, recs[f]))
    iis_dir = os.path.join(outdir, "iis")
    if os.path.isdir(iis_dir):
        for host in sorted(os.listdir(iis_dir)):
            for fn in sorted(os.listdir(os.path.join(iis_dir, host))):
                rel = "iis/%s/%s" % (host, fn)
                if fn.endswith(".log") and rel not in files:
                    probs.append("IIS file %s not in the manifest" % rel)
    return probs


def _count_records(path):
    """Same counting as generate.count_records."""
    if path.endswith(".jsonl"):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.strip())
    if path.endswith(".csv"):
        with open(path, encoding="utf-8", newline="") as fh:
            return max(0, sum(1 for _ in csv.reader(fh)) - 1)
    if path.endswith(".log"):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.strip() and not l.startswith("#"))
    if path.endswith(".txt"):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.split("#")[0].strip())
    return 1


def load_tables(outdir, validate=True):
    if validate:
        probs = validate_inputs(outdir)
        if probs:
            raise InputError("; ".join(probs[:5]) + (" (+%d more)" % (len(probs) - 5) if len(probs) > 5 else ""))
    t = {}
    for name in ("DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceEvents", "AlertEvidence",
                 "DeviceInfo", "IdentityLogonEvents"):
        t[name] = _jsonl(os.path.join(outdir, "defender", name + ".jsonl"))
    for name in ("W3CIISLog", "CommonSecurityLog", "SecurityEvent"):
        t[name] = _jsonl(os.path.join(outdir, "sentinel", name + ".jsonl"))
    t["falcon"] = _jsonl(os.path.join(outdir, "falcon.jsonl"))
    for e in t["falcon"]:
        t.setdefault("falcon:" + e.get("event_simpleName", ""), []).append(e)
    t["sysmon"] = _jsonl(os.path.join(outdir, "sysmon.jsonl"))
    for e in t["sysmon"]:
        t.setdefault("sysmon:%s" % e.get("EventID"), []).append(e)
    t["windows_defender"] = _jsonl(os.path.join(outdir, "windows_defender.jsonl"))
    t["windows_system"] = _jsonl(os.path.join(outdir, "windows_system.jsonl"))
    t["windows_security"] = _jsonl(os.path.join(outdir, "windows_security.jsonl"))   # 2026-12-13: 4625 / 4771 on the DC
    t["powershell"] = _jsonl(os.path.join(outdir, "powershell.jsonl"))       # 4104 script blocks (review 2)
    t["iis"] = load_iis(os.path.join(outdir, "iis"))
    t["fw_pan"] = _csv(os.path.join(outdir, "fw", "pan_traffic.csv"))
    t["fw_fortigate"] = _csv(os.path.join(outdir, "fw", "fortigate_traffic.csv"))
    return t


def load_iis(iis_dir):
    """Raw W3C lines from <iis_dir>/<host>/*.log, one dict per request keyed by the #Fields names (custom header
    fields included, e.g. cs(X-C)), plus _host (folder name), _raw (the line) and _ts (epoch seconds)."""
    rows = []
    if not os.path.isdir(iis_dir):
        return rows
    for host in sorted(os.listdir(iis_dir)):
        hdir = os.path.join(iis_dir, host)
        if not os.path.isdir(hdir):
            continue
        for fn in sorted(os.listdir(hdir)):
            if not fn.endswith(".log"):
                continue
            fields = []
            with open(os.path.join(hdir, fn), encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\r\n")
                    if line.startswith("#Fields:"):
                        fields = line.split()[1:]
                        continue
                    if not line or line.startswith("#") or not fields:
                        continue
                    vals = line.split(" ")
                    if len(vals) != len(fields):   # review 2: malformed input fails, never silently dropped
                        raise InputError("malformed IIS line in %s/%s: %d fields, #Fields has %d" % (
                            host, fn, len(vals), len(fields)))
                    r = dict(zip(fields, vals))
                    r["_host"], r["_raw"] = host, line
                    r["_ts"] = ts("%s %s" % (r.get("date"), r.get("time")))
                    rows.append(r)
    rows.sort(key=lambda r: r["_ts"])
    return rows


# ---- time and statistics helpers shared by the emulations ----------------------------------------------------------
def ts(v):
    """Epoch seconds from the timestamp shapes in the lab and in real exports: ISO with/without Z / fraction,
    'YYYY-MM-DD HH:MM:SS[.fff]', or epoch milliseconds (Falcon 'timestamp')."""
    import datetime as _dt
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return float(v) / (1000.0 if v > 1e11 else 1.0)
    s = str(v).strip()
    if re.match(r"^\d{11,}$", s):
        return int(s) / 1000.0
    s = s.replace("T", " ").rstrip("Z")
    m = re.match(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(\.\d+)?", s)
    if not m:
        return None
    base = _dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=_dt.timezone.utc).timestamp()
    return base + (float(m.group(2)) if m.group(2) else 0.0)


def iso(t):
    import datetime as _dt
    return _dt.datetime.fromtimestamp(t, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z" if t else ""


def gaps(times):
    """Consecutive gaps (s) of a time list, sorted first (KQL: order by t | prev(t); LogScale: sort | neighbor)."""
    t = sorted(times)
    return [b - a for a, b in zip(t, t[1:])]


def percentile(vals, p):
    """Nearest-rank percentile. KQL percentile() / LogScale percentile() are estimates (T-Digest); on the small
    samples the rules see, nearest rank is what they return to within one sample."""
    import math
    v = sorted(vals)
    if not v:
        return None
    k = max(1, int(math.ceil(p / 100.0 * len(v))))
    return v[k - 1]


def stdev(vals):
    """Sample standard deviation (KQL stdev(), LogScale stdDev())."""
    n = len(vals)
    if n < 2:
        return 0.0
    m = sum(vals) / n
    return (sum((x - m) ** 2 for x in vals) / (n - 1)) ** 0.5


def ip_in(ip, nets):
    """ipv4_is_in_any_range / cidr(): ip in any of nets (single IPs or CIDRs)."""
    import ipaddress
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    for n in nets:
        try:
            if a in ipaddress.ip_network(n.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


_DISCOVERED = {}


_SOURCES = {}     # compiled pattern -> the production literals it was converted from (binding check, review 6;
                  # 2026-12-13: a SET - re.compile caches, so a KQL and a LogScale literal with the same text share one pattern)


def kql_regex(src, flags=0):
    r"""A KQL verbatim regex string (as written between @"..." in the rule) -> Python pattern. KQL is RE2: "" is a
    quote inside @"", \x{HHHH} is a code point. Everything else used by the pack means the same in Python re."""
    orig = src
    src = src.replace('""', '"')
    src = re.sub(r"\\x\{([0-9A-Fa-f]{4})\}", lambda m: chr(int(m.group(1), 16)), src)
    rx = re.compile(src, flags)
    _SOURCES.setdefault(rx, set()).add(orig)
    return rx


def ls_regex(src, flags=0):
    r"""A LogScale /.../flags literal body -> Python pattern (LogScale regex is Java-like; \/ is a plain slash)."""
    rx = re.compile(src.replace("\\/", "/"), flags)
    _SOURCES.setdefault(rx, set()).add(src)
    return rx


def bind(src, flags=0):
    """Compile a production literal verbatim (the binding check ties the pattern to the literal it came from)."""
    rx = re.compile(src, flags)
    _SOURCES.setdefault(rx, set()).add(src)
    return rx


def run_platform(platform, tables, ctx, only=None):
    """Alerts of the other emulations of one platform (cached per table set), for rules that read alerts:
    Defender AIA-06 / score read AlertEvidence, Sentinel AIA-06 / AIA-SCORE read SecurityAlert, the LogScale host
    score reads detections, FortiSIEM score rules read incident events. `only` = AIA IDs to include. Score
    emulations are never included (they read alerts, they do not raise behaviour alerts)."""
    key = ("_alerts", platform, tuple(sorted(only)) if only else None)
    cache = tables.setdefault("_cache", {})
    if key in cache:
        return cache[key]
    if "emus" not in _DISCOVERED:
        _DISCOVERED["emus"] = discover(os.path.dirname(os.path.abspath(__file__)))[0]
    emus = _DISCOVERED["emus"]
    out = []
    for e in emus:
        if e.platform != platform or e.aia == "AIA-SCORE" or getattr(e.mod, "SUPPORTING", False):
            continue
        if only and e.aia not in only and e.aia[:6] not in only:   # a variant (AIA-03w) counts as its parent
            continue
        out.extend(e.run(tables, ctx))
    cache[key] = out
    return out


DEF_SECTION = re.compile(r"(?i)building blocks|paste-in regexes|conventions|data and field|attribute and event-type")


def _md_sections(text):
    """(level, heading, section text) for every Markdown heading outside code fences; a section runs to the next
    heading of the same or a higher level."""
    lines = text.split("\n")
    fence, heads = False, []
    for i, l in enumerate(lines):
        if l.startswith("```"):
            fence = not fence
            continue
        if fence:
            continue
        m = re.match(r"^(#{1,4}) (.*)$", l)
        if m:
            heads.append((i, len(m.group(1)), m.group(2)))
    out = []
    for k, (i, lv, h) in enumerate(heads):
        end = next((j for j, lv2, _ in heads[k + 1:] if lv2 <= lv), len(lines))
        out.append((lv, h, "\n".join(lines[i:end])))
    return out


def rule_body(path, text, scope):
    """review 6: the text of ONE production rule. Defender: its "// ---- RULE <id>" block (HUNTING: the hunting
    block); Sentinel: the rule file; Markdown: the section whose heading carries the longest AIA ID that prefixes the
    scope's first ID (else the smallest section naming "`<id> "), or the section whose heading contains the scope words
    ("Agent score"). None = not found (a drift problem)."""
    if path.endswith(".yaml") and re.search(r"(?m)^query:\s*\|", text):
        # 2026-12-13 (Sentinel 10,000-character limit): a Sentinel rule / saved-function YAML's body is its `query:` block
        # only (was the whole file) - explanatory comments moved to the header must never bind a predicate
        return yaml_query_block(text)
    if path.endswith(".kql"):
        if scope.startswith("HUNTING"):
            m = re.search(r"^// ---- HUNTING.*?(?=^// ---- |\Z)", text, re.S | re.M)
        else:
            m = re.search(r"^// ---- " + re.escape(scope) + r" \|.*?(?=^// ---- |\Z)", text, re.S | re.M)
        return m.group(0) if m else None
    if not path.endswith(".md"):
        return text
    secs = _md_sections(text)
    ids = re.findall(r"AIA-\d\d[a-z0-9]*|AIA-SCORE|AIA-SEQ", scope)
    if not ids:
        c = [x for x in secs if scope and scope.lower() in x[1].lower()]
        return min(c, key=lambda x: len(x[2]))[2] if c else None
    rid, best = ids[0], None
    for lv, h, b in secs:
        hm = re.match(r"(AIA-\d\d[a-z0-9]*|AIA-SEQ)", h)
        if hm and lv >= 2 and rid.startswith(hm.group(1)):
            key = (len(hm.group(1)), -len(b))
            if best is None or key > best[0]:
                best = (key, b)
    if best:
        return best[1]
    c = [x for x in secs if x[0] >= 2 and ("`" + rid + " ") in x[2]]
    return min(c, key=lambda x: len(x[2]))[2] if c else None


def yaml_query_block(text, dedent=False):
    """2026-12-13: the raw lines of a YAML file's top-level `query: |-` block scalar (as written, indentation kept, so
    RULE_TEXT literals with their leading spaces still match); dedent=True = the query text as shipped (YAML-loaded: the
    block indentation of its first line removed, trailing blank lines dropped) - what the Sentinel 10,000-character
    analytics-rule limit counts."""
    lines = text.split("\n")
    qi = next((i for i, l in enumerate(lines) if re.match(r"^query:\s*\|[-+]?\s*$", l)), None)
    if qi is None:
        return None
    qe = next((i for i in range(qi + 1, len(lines)) if lines[i] and not lines[i][0].isspace()), len(lines))
    body = lines[qi + 1:qe]
    if not dedent:
        return "\n".join(body)
    while body and not body[-1].strip():
        body.pop()
    first = next((l for l in body if l.strip()), "")
    ind = len(first) - len(first.lstrip(" "))
    return "\n".join(l[ind:] for l in body)


def def_sections(path, text):
    if not path.endswith(".md"):
        return ""
    return "\n".join(b for _lv, h, b in _md_sections(text) if DEF_SECTION.search(h))


def _ref_parts(mod):
    out = []
    for ref in re.split(r"\s*\+\s*", mod.RULE_REF):
        m = re.match(r"(\S+)(?:\s+\((.*)\))?", ref.strip())
        out.append((m.group(1), (m.group(2) or "").strip()))
    return out


def _read_ref(pack_root, mod, path, override):
    if override and path in override:
        return override[path]
    p = os.path.join(pack_root, path)
    if not os.path.isfile(p):
        p = os.path.join(pack_root, os.path.dirname(_ref_parts(mod)[0][0]), os.path.basename(path))
    return open(p, encoding="utf-8").read() if os.path.isfile(p) else None


def scoped_text(mod, pack_root, override=None):
    """(bodies, definitions, whole files, problems) for the emulation's RULE_REF scope(s) + RULE_ALSO."""
    bodies, defs, whole, probs = [], [], [], []
    for path, scope in _ref_parts(mod):
        text = _read_ref(pack_root, mod, path, override)
        if text is None:
            probs.append("RULE_REF file not found: %s" % path)
            continue
        whole.append(text)
        b = rule_body(path, text, scope)
        if b is None:
            probs.append("rule body for scope %r not found in %s (scoped drift)" % (scope, path))
        else:
            bodies.append(b)
        for extra in getattr(mod, "RULE_ALSO", []) or []:
            b2 = rule_body(path, text, extra)
            if b2 is None:
                probs.append("RULE_ALSO section %r not found in %s" % (extra, path))
            else:
                bodies.append(b2)
        defs.append(def_sections(path, text))
    return "\n".join(bodies), "\n".join(defs), "\n".join(whole), probs


def check_rule_text(mod, pack_root, override=None):
    """RULE_TEXT drift check, SCOPED (review 6): every literal must be inside the emulated rule's own body (or,
    for SHARED_TEXT literals, in the file's definitions section). A literal that is still somewhere in the file but no
    longer in this rule is drift ("outside the rule body"). Then the binding check (check_bindings)."""
    lits = getattr(mod, "RULE_TEXT", None) or []
    shared = getattr(mod, "SHARED_TEXT", None) or []
    if not lits:
        return check_bindings(mod)
    body, defs, whole, probs = scoped_text(mod, pack_root, override)
    if not whole:
        return probs or ["RULE_REF file not found: %s" % mod.RULE_REF]
    for l in lits:
        if l in body or (l in shared and l in defs):
            continue
        if l in whole:
            probs.append("rule text outside the rule body %s (scoped drift): %s" % (mod.RULE_REF, l[:70]))
        else:
            probs.append("rule text no longer in %s: %s" % (mod.RULE_REF, l[:70]))
    for l in shared:
        if l not in lits:
            probs.append("SHARED_TEXT literal not in RULE_TEXT: %s" % l[:70])
    return probs + check_bindings(mod)


_SKIP_ATTRS = {"RULE_TEXT", "SHARED_TEXT", "RULE_REF", "RULES", "PLATFORM", "AIA", "CONFIDENCE", "VIA", "TABLES", "EMITS",
               "EMU_ONLY", "RULE_ALSO", "SUPPORTING"}
_PRED_STR = re.compile(r"[|\\()\[\]^$]|\.exe\b|__aia|__AIA")


def _bound(value, blob, blob_l):
    if isinstance(value, re.Pattern):
        srcs = _SOURCES.get(value) or {value.pattern}
        return any(x in blob for x in tuple(srcs) + (value.pattern, value.pattern.replace('"', '""')))
    return value in blob or value.lower() in blob_l or value.replace('"', '""') in blob


def _predicates(mod):
    """[(name, value)] of module-level predicates: compiled regexes, predicate-like strings, collections of strings."""
    out = []
    for name, v in vars(mod).items():
        if not name.isupper() or name in _SKIP_ATTRS:
            continue
        if isinstance(v, re.Pattern):
            out.append((name, v))
        elif isinstance(v, str) and len(v) >= 4 and _PRED_STR.search(v):
            out.append((name, v))
        elif isinstance(v, (tuple, list, set, frozenset)) and v and all(isinstance(x, str) for x in v):
            out.append((name, tuple(sorted(v))))
    return out


def _inline_literals(mod):
    """Predicate-like string literals compared / matched inside the module's functions (AST): paths, images,
    placeholders and regexes - not field names."""
    import ast
    try:
        tree = ast.parse(open(mod.__file__, encoding="utf-8").read())
    except (OSError, SyntaxError, TypeError):
        return set()
    rx_calls = {"compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "kql_regex", "ls_regex", "m",
                "bind"}
    found = set()
    for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
        for n in ast.walk(fn):
            cands = []
            if isinstance(n, ast.Compare):
                for x in [n.left] + n.comparators:
                    cands += [c.value for c in ast.walk(x) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            elif isinstance(n, ast.Call):
                f = n.func
                nm = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
                if nm in rx_calls and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                    cands.append(n.args[0].value)
                if nm in ("startswith", "endswith"):
                    for a in n.args:
                        cands += [c.value for c in ast.walk(a) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            found.update(c for c in cands if len(c) >= 4 and _PRED_STR.search(c))
    return found


def check_bindings(mod, lits=None):
    """review 6: every predicate the emulation implements is tied to a drift-checked production literal (see
    EMU_ONLY in the module contract). Unbound = a predicate production can change or drop without the lab noticing."""
    if lits is None:
        lits = getattr(mod, "RULE_TEXT", None) or []
    blob = "\n".join(lits)
    blob_l = blob.lower()
    emu_only = getattr(mod, "EMU_ONLY", None) or {}
    probs = []
    for k, why in emu_only.items():
        if not str(why).strip():
            probs.append("EMU_ONLY %s needs a reason" % k)
    for name, v in _predicates(mod):
        if name in emu_only:
            continue
        if isinstance(v, tuple):
            miss = [x for x in v if not _bound(x, blob, blob_l)]
            if miss:
                probs.append("unbound predicate %s (members %s not in any RULE_TEXT literal; add the production literal "
                             "or EMU_ONLY with a reason)" % (name, ", ".join(miss)[:80]))
        elif not _bound(v, blob, blob_l):
            probs.append("unbound predicate %s (not tied to a RULE_TEXT literal; add the production literal or EMU_ONLY "
                         "with a reason): %s" % (name, (v.pattern if isinstance(v, re.Pattern) else v)[:60]))
    for lit in sorted(_inline_literals(mod)):
        if lit in emu_only or _bound(lit, blob, blob_l):
            continue
        probs.append("unbound inline predicate %r in detect code (add the production literal or EMU_ONLY)" % lit[:60])
    return probs


def broaden(lit):
    r"""A broadened variant of a production literal (mutation test): the last group gains a '|.*' alternative (matches
    anything) - e.g. the extension filter \.(aspx|...|jspf)$ becomes \.(aspx|...|jspf|.*)$ - else a '.*' wildcard is
    inserted mid-literal. The insertion is interior, so the original literal is no longer a substring."""
    i = lit.rfind(")")
    if 0 < i:
        return lit[:i] + "|.*" + lit[i:]
    k = max(1, len(lit) // 2)
    return lit[:k] + ".*" + lit[k:]


def mutation_selftest(emus, pack_root):
    """review 6: prove the scoped drift and binding checks bite, for EVERY emulation. For each RULE_TEXT literal
    inside the rule body: (1) remove it from the body only (the same text may survive elsewhere in the file), (2)
    replace it in the body with a broadened variant - both must fail check_rule_text. For each bound predicate: drop
    the RULE_TEXT literals that bind it - check_bindings must fail. Returns (counts, problems)."""
    n = {"removal": 0, "broadening": 0, "binding": 0}
    probs = []
    for e in emus:
        mod = e.mod
        if check_rule_text(mod, pack_root):
            continue                     # already reported by discover()
        lits = getattr(mod, "RULE_TEXT", None) or []
        shared = getattr(mod, "SHARED_TEXT", None) or []
        # 2026-12-13: a rule may span several files (a Sentinel rule + the saved workspace functions it calls, RULE_REF
        # "a.yaml + b.yaml"). Each literal is mutated in EVERY accepted section of EVERY file of the rule at once - the
        # same strength as the former one-file rule, where every occurrence in the file was mutated together.
        texts, secs = {}, {}
        for path, scope in _ref_parts(mod):
            text = _read_ref(pack_root, mod, path, None)
            if text is None:
                continue
            texts[path] = text
            bodies = [b for b in [rule_body(path, text, scope)] + [rule_body(path, text, x) for x in
                                                                    getattr(mod, "RULE_ALSO", []) or []] if b]
            defs = [b for _lv, h, b in (_md_sections(text) if path.endswith(".md") else []) if DEF_SECTION.search(h)]
            b0, d0 = secs.get(path, ([], []))
            secs[path] = (b0 + bodies, d0 + defs)
        for l in lits:
            # the sections the check accepts the literal from: the body (+ RULE_ALSO), and for SHARED_TEXT also the
            # definitions; the mutation hits every one of them (and nothing else in the file)
            where = {p: [b for b in bs + (ds if l in shared else []) if l in b] for p, (bs, ds) in secs.items()}
            where = {p: w for p, w in where.items() if w}
            if not where:
                continue
            for kind, repl in (("removal", ""), ("broadening", broaden(l))):
                over = {}
                for path, w0 in where.items():
                    mut = texts[path]
                    for w in sorted(set(w0), key=len, reverse=True):
                        mut = mut.replace(w, w.replace(l, repl))
                    over[path] = mut
                n[kind] += 1
                if not check_rule_text(mod, pack_root, override=over):
                    probs.append("MUTATION SURVIVED %s: %s of %r in %s" % (e.name, kind, l[:50], " + ".join(sorted(over))))
        blob = "\n".join(lits)
        for name, v in _predicates(mod):
            if name in (getattr(mod, "EMU_ONLY", None) or {}):
                continue
            vals = v if isinstance(v, tuple) else (v,)
            keep = [l for l in lits if not any(_bound(x, l, l.lower()) for x in vals)]
            if len(keep) == len(lits):
                continue
            n["binding"] += 1
            if not check_bindings(mod, keep):
                probs.append("MUTATION SURVIVED %s: binding of %s" % (e.name, name))
    return n, probs


def canon_ip(v):
    """review 10: the canonical text of an address (lower case, IPv6 compressed, IPv4-mapped -> IPv4); '' if not one."""
    try:
        a = ipaddress.ip_address(str(v or "").strip())
    except ValueError:
        return ""
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


def role_values(v):
    """review 8 2026-12-13: the Role cell as its set of whole values (split on ';', trimmed, lower case)."""
    return {x.strip().lower() for x in str(v or "").split(";") if x.strip()}


def role_is_hosting(v):
    """review 2026-12-13: the Role cell is split on ';', each role trimmed and compared WHOLE, case-insensitive,
    to `hosting` (` Hosting ;iis` = hosting; `non-hosting`, `webhosting` = not)."""
    return any(x.strip().lower() == "hosting" for x in str(v or "").split(";"))


class Ctx:
    """What a rule would get from watchlists / config: asset class (untagged = B), allowlist, rollout mode.

    review 2 (class conflicts): every membership row is kept. `memberships[key]` is the SET of classes for a
    host key / IP / site, and a host and its IP are aliases (resolved together: a class on either applies to both).
    `asset_class()` returns the single class, "B" when untagged, or "X" when the host is in more than one class
    (a conflict: fail closed - no automated action, notify only). `classes[key]` mirrors asset_class() per key (a
    single letter or "X") for code that reads the dict directly."""

    memberships = {}     # class-level defaults: subclasses that skip __init__ (external replay harnesses)
    _alias = {}          # still get "untagged = B" behaviour
    direct = {}
    inventory_names = ()  # review 9: the inventory's host names as written (full names = the identity map)
    roles = {}           # 2026-12-13: inventory roles (class default for subclasses that skip __init__)
    inv_rows = ()        # review 2026-12-13: raw inventory rows (platform resolution models)
    hosting = frozenset()  # 2026-12-13 (design decision): keys (host / IP, aliases resolved) whose inventory Role has the word hosting
    placeholders = {}    # 2026-12-13: district placeholder values (fixtures/placeholders.txt); unset = the placeholder text
    config = {}          # v0.1.2-test: Sentinel AIA_Config rows (fixtures/config.csv): key (lower-case) -> [values]
    pilot_keys = set()   # v0.1.2-test: AIA_AssetClass Pilot rows (host keys + IPs); empty = no pilot scoping
    host_ip = {}
    allow = set()

    def __init__(self, outdir, mode="Full"):
        self.mode = mode
        self.memberships = {}
        self.inventory_names = []
        self.allow = set()
        self.host_ip = {}
        self._alias = {}
        self.roles = {}      # 2026-12-13: inventory Role (scanner / management / dc) per host key and IP
        # v0.1.2-test: AIA_AssetClass optional column Pilot (Sentinel only: has "yes" = a pilot row). pilot_keys = the
        # HostKey (short, lower-case) and IPKey of every pilot row (the rules' PilotSet: no alias expansion)
        self.pilot_keys = set()
        for row in _csv(os.path.join(outdir, "fixtures", "assets.csv")):
            cls = (row.get("Class") or "B").strip().upper()[:1]
            host = (row.get("Host") or "").strip()
            ip = (row.get("IP") or "").strip()
            hk = self._key(host) if host else ""
            # a pilot row without a Host is invalid (host-keyed rules could never match it); an IP-only pilot set is empty
            if host and re.search(r"(?i)(^|[^0-9a-z])yes([^0-9a-z]|$)", row.get("Pilot") or ""):
                self.pilot_keys.update(k for k in (host_key(host), ip) if k)
            role = (row.get("Role") or "").strip().lower()
            if role:
                for k in (hk, ip):
                    if k:
                        # review 12: union the whole values of every row of the key (never last-row-wins)
                        self.roles[k] = ";".join(sorted(role_values(self.roles.get(k)) | role_values(role)))
            if host:
                self.inventory_names.append(host)
            if hk and ip:
                self.host_ip[hk] = ip
                self._alias.setdefault(hk, set()).add(ip)
                self._alias.setdefault(ip, set()).add(hk)
            for k in (hk, ip):
                if k:
                    self.memberships.setdefault(k, set()).add(cls)
        # review 7: the DIRECT memberships per key (before alias resolution) - what a platform that resolves one
        # attribute at a time (FortiSIEM CMDB group membership of hostName / destIpAddr) sees for that attribute
        self.direct = {k: set(v) for k, v in self.memberships.items()}
        # resolve aliases together: host <-> IP (transitively)
        resolved = {}
        for k in self.memberships:
            seen, todo = set(), [k]
            while todo:
                x = todo.pop()
                if x in seen:
                    continue
                seen.add(x)
                todo.extend(self._alias.get(x, ()))
            resolved[k] = set().union(*(self.memberships.get(x, set()) for x in seen))
        self.memberships = resolved
        # 2026-12-13 (design decision): inventory Role `hosting` (shared / student web hosting) = alert only on every platform.
        # whole ;-separated role, any case ("iis; Hosting" counts, "non-hosting" / "webhosting" do not); a hosting row's Host and IP, and every alias
        # of them, are hosting (a Role on the IP row reaches the name, and the reverse)
        hk_ = set()
        # review 2026-12-13: the raw inventory rows (host key, short key, IP, class, hosting) so the test lab can model
        # each platform's OWN target resolution (run_tests.platform_hosting) against this ground truth
        self.inv_rows = []
        for row in _csv(os.path.join(outdir, "fixtures", "assets.csv")):
            h_ = (row.get("Host") or "").strip()
            self.inv_rows.append({"host": h_.lower(), "short": self._key(h_) if h_ else "", "ip": (row.get("IP") or "").strip(),
                                  "cls": (row.get("Class") or "").strip().upper()[:1],
                                  "hosting": role_is_hosting(row.get("Role")), "role": row.get("Role") or "",
                                  "ipc": canon_ip((row.get("IP") or "").strip()), "hc": canon_ip(h_)})
        for row in _csv(os.path.join(outdir, "fixtures", "assets.csv")):
            if role_is_hosting(row.get("Role")):
                hk_.update(k for k in (self._key((row.get("Host") or "").strip()) if (row.get("Host") or "").strip() else "",
                                       (row.get("IP") or "").strip()) if k)
        seen_ = set()
        todo_ = list(hk_)
        while todo_:
            x = todo_.pop()
            if x in seen_:
                continue
            seen_.add(x)
            todo_.extend(self._alias.get(x, ()))
        self.hosting = frozenset(seen_ | {canon_ip(x) for x in seen_ if canon_ip(x)})   # review 10: + canonical spellings
        self.classes = {k: (next(iter(v)) if len(v) == 1 else "X") for k, v in self.memberships.items()}
        p = os.path.join(outdir, "fixtures", "allowlist.txt")
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                self.allow = {l.split("#")[0].strip() for l in fh if l.split("#")[0].strip()}
        # TI list (Sentinel AIA_TI / ARTEX_AI / NemesIIS_IOC watchlists, LogScale aia_agentic_infra.csv, FortiSIEM
        # AIA-Agentic-Infrastructure group, Defender indicators): fixtures/ioc.txt
        self.ti = set()
        p = os.path.join(outdir, "fixtures", "ioc.txt")
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                self.ti = {l.split("#")[0].strip() for l in fh if l.split("#")[0].strip()}
        # 2026-12-13: the district's placeholder values for this scenario (scenario key `placeholders`, generate.py writes
        # fixtures/placeholders.txt as NAME<TAB>value lines); an unset placeholder keeps its own text (matches nothing)
        self.placeholders = {}
        p = os.path.join(outdir, "fixtures", "placeholders.txt")
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                for l in fh:
                    if l.strip() and not l.startswith("#") and "\t" in l:
                        k, v = l.rstrip("\n").split("\t", 1)
                        self.placeholders[k.strip()] = v
        # v0.1.2-test: the Sentinel AIA_Config watchlist rows of this scenario (fixtures/config.csv, Key,Value; a key may
        # repeat): config[key.lower()] = [Value, ...] in file order, values as written (the rules trim / normalise them)
        self.config = {}
        for row in _csv(os.path.join(outdir, "fixtures", "config.csv")):
            self.config.setdefault((row.get("Key") or "").strip().lower(), []).append(row.get("Value") or "")
        self.outdir = outdir
        self.lab_public = LAB_PUBLIC

    def public_ip(self, ip):
        """review 3: one public unicast address (lab documentation ranges count as public in the lab only)."""
        return public_unicast(ip, self.lab_public)

    @staticmethod
    def _key(k):
        k = (k or "").strip()
        # review 3 2026-12-13: an address only when it PARSES as one (a hex-only DNS name such as dead.beef.cafe is a name)
        try:
            ipaddress.ip_address(k)
            return k
        except ValueError:
            return host_key(k.rstrip("."))

    def is_ti(self, ip):
        return bool(ip) and (ip in self.ti or ip_in(ip, [n for n in self.ti if "/" in n]))

    def asset_classes(self, host_or_ip):
        """Every class the host / IP is a member of (aliases resolved); empty set = untagged."""
        return set(self.memberships.get(self._key(host_or_ip), set()))

    def class_conflict(self, host_or_ip):
        return len(self.asset_classes(host_or_ip)) > 1

    def is_classified_server(self, host_or_ip):
        """Positive A-D classification (AIA-11o): any membership in A-D, conflicts included (it IS a server)."""
        return bool(self.asset_classes(host_or_ip) & set("ABCD"))

    def server_ips(self):
        """IPs of class A-D assets (FortiSIEM AIA-Servers group, LogScale 11o class lookup, Sentinel ServerIPs)."""
        return {k for k, c in self.memberships.items() if re.match(r"^[\d.:a-fA-F]+$", k) and c & set("ABCD")}

    def asset_class(self, host_or_ip):
        """Single class; "B" when untagged (SPEC); "X" when the host is in more than one class (conflict = fail
        closed: no automated host action or block, notification only)."""
        cs = self.asset_classes(host_or_ip)
        if not cs:
            return "B"
        if len(cs) > 1:
            return "X"
        c = next(iter(cs))
        return c if c in "ABCDE" else "B"

    def host_ip_of(self, host):
        return self.host_ip.get(self._key(host), "")

    def host_of_ip(self, ip):
        """2026-12-13: the single inventory host carrying this IP (None when none or several): firewall-sourced NETRECON
        attributes the SOURCE address to a host only through the inventory."""
        hs = {h for h, i in self.host_ip.items() if i == ip}
        return next(iter(hs)) if len(hs) == 1 else None

    def netrecon_excluded(self, host_or_ip):
        """2026-12-13 (design decision): a NETRECON source never counted - allowlisted (district scanners, monitoring / backup /
        management servers, SCCM / Intune) or an inventory role scanner / management / dc (DC replication)."""
        v = host_or_ip or ""
        if self.allowlisted(v):
            return True
        ip = self.host_ip.get(self._key(v), "")
        if ip and self.allowlisted(ip):
            return True
        # review 8 2026-12-13: whole ;-separated role values (`dc;hosting` is still dc)
        return bool(role_values(self.roles.get(self._key(v)) or self.roles.get(ip)) & {"scanner", "management", "dc"})

    def is_hosting(self, host_or_ip):
        """2026-12-13 (design decision): the host / IP carries inventory Role hosting (alert only: no automated action of any kind)."""
        v = (host_or_ip or "").strip()
        return bool(v) and (self._key(v) in self.hosting or v in self.hosting or (canon_ip(v) or "-") in self.hosting)

    def allowlisted(self, ip_or_host):
        v = ip_or_host or ""
        return v in self.allow or host_key(v) in self.allow or ip_in(v, [n for n in self.allow if "/" in n])


def placeholder(ctx, name):
    """The district's value of a placeholder (ctx.placeholders), else the placeholder text itself (an unset placeholder)."""
    return (getattr(ctx, "placeholders", None) or {}).get(name, name)


def cms_folder_excluded(path, names, ctx):
    """2026-12-13: the BOUNDED CMS-folder exclusion of AIA-04a (Defender / Sentinel KQL, was has_any = a term match): the
    written path, '/' normalised to '\\' plus a trailing separator, starts with the configured folder ('/' normalised,
    trailing separators trimmed, plus one '\\'), case-insensitively (KQL startswith). A neighbouring folder (uploads2
    next to uploads) and a mere folder-name term elsewhere in the path never match; an unset placeholder never matches."""
    key = (path or "").replace("/", "\\").lower() + "\\"
    for n in names:
        pre = re.sub(r"[\\\\/]+$", "", placeholder(ctx, n).replace("/", "\\")).lower() + "\\"
        if key.startswith(pre):
            return True
    return False


class Emulation:
    def __init__(self, path, mod, platform, aia):
        self.path, self.mod, self.platform, self.aia = path, mod, platform, aia
        self.confidence = mod.CONFIDENCE
        self.via = set(mod.VIA)
        self.tables = list(mod.TABLES)
        self.rule_ref = mod.RULE_REF
        self.name = os.path.splitext(os.path.basename(path))[0]

    def run(self, tables, ctx):
        alerts = self.mod.detect(tables, ctx) or []
        # v0.1.2-test: an emulation may declare ALERT_FILTER(ctx, alert) -> bool, applied to its final alerts (Sentinel:
        # the AIA_AssetClass Pilot scope, _sentinel.pilot_ok, after all correlation). Alerts read by other emulations
        # (run_platform: SecurityAlert / AlertEvidence) are the filtered ones, as in production.
        flt = getattr(self.mod, "ALERT_FILTER", None)
        if flt is not None:
            alerts = [a for a in alerts if flt(ctx, a)]
        for a in alerts:
            a.setdefault("AIA", self.aia)
            a.setdefault("confidence", self.confidence)
            a.setdefault("emulation", self.name)
            if not a.get("rule"):
                m = re.search(r"\bAIA-(\d\d[a-z0-9]*|SEQ)", a.get("title") or "")
                a["rule"] = m.group(0) if m else self.aia
        return alerts


def discover(emu_dir):
    """Load every emulations/<platform>_<AIA>.py. Returns (emulations, problems)."""
    emus, problems = [], []
    for fn in sorted(os.listdir(emu_dir)):
        if fn.startswith("_") or not fn.endswith(".py"):
            continue
        m = NAME_RE.match(fn)
        if not m or m.group("platform") not in PLATFORMS:
            problems.append("%s: name must be <platform>_<AIA-NN>.py with platform in %s" % (fn, PLATFORMS))
            continue
        path = os.path.join(emu_dir, fn)
        spec = importlib.util.spec_from_file_location("aia_emu_" + re.sub(r"\W", "_", fn[:-3]), path)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as e:  # a broken plug-in must not stop the run
            problems.append("%s: import failed: %s: %s" % (fn, type(e).__name__, e))
            continue
        missing = [a for a in REQUIRED if not hasattr(mod, a)]
        if missing:
            problems.append("%s: missing %s" % (fn, ", ".join(missing)))
            continue
        if mod.PLATFORM != m.group("platform") or not (mod.AIA == m.group("aia") or (
                mod.AIA in VARIANTS and mod.AIA[:6] == m.group("aia"))):
            problems.append("%s: PLATFORM/AIA attributes (%s/%s) do not match the file name" % (fn, mod.PLATFORM,
                                                                                               mod.AIA))
            continue
        for prob in check_rule_text(mod, os.path.dirname(os.path.dirname(emu_dir.rstrip(os.sep)))):
            problems.append("%s: %s" % (fn, prob))
        emus.append(Emulation(path, mod, m.group("platform"), mod.AIA))   # mod.AIA keeps a variant (AIA-03w)
    return emus, problems
