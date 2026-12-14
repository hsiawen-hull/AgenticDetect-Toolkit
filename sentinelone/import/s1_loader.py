#!/usr/bin/env python3
"""AIA pack v0.1.2-test: load the generated SentinelOne STAR rules - SAFELY (dry-run by default).

Stdlib only (urllib). Reads generated/*.json (gen_s1_import.py) and, only with --apply, creates
them through the SentinelOne management API. Safety model (README.md in this folder):
  * Dry-run by default: no token, no network, prints the plan. --apply is the only way anything is created or deleted.
  * Token from an environment variable only (S1_API_TOKEN, or the variable named by --token-env); never an argument,
    never printed; every output line goes through one redaction function (token and Authorization values).
  * Console URL must be https://host[:port] (no path, query, user info); redirects are refused outright, so there is
    no http downgrade; TLS is verified (default context); every request has a timeout; env proxies off unless
    --use-env-proxy.
  * Every create body is re-validated here, whatever the file says: an exact allowlist of fields, status Draft,
    treatAsThreat UNDEFINED, networkQuarantine false, queryLang 2.0, name prefix AIA-, scope = exactly one site id or
    one EXISTING group id (checked by a read before any create; groups are never created). No enable call exists.
  * Never overwrites: if a rule with the same name exists, the run aborts before creating anything (unless it is our
    recorded, verified identical rule from an earlier run: reported "already present" and left alone).
  * Ownership = the local append-only CREATION RECORD (--record, default ~/.aia-s1-loader/created.jsonl, 0600, never
    in a git repo): an id is recorded only after a create whose id was READ BACK and matched name, description
    (marker), scope and body hash. Disable / delete need a record entry for this console AND a live re-verification
    of the same fields; the description marker is a secondary check only. Anything unverifiable = refused.
  * After each create the safety fields must be explicitly safe (status Draft/Disabled, treatAsThreat "UNDEFINED",
    networkQuarantine false) in the response or the read-back; unsafe = disable that verified rule and stop;
    absent / null / wrong type = stop.
  * Delete sends exactly one verified id per call ({"filter": {"ids": [id]}}, never a broader filter).
  * Only a fixed set of (method, path) pairs can be sent; anything else raises before reaching the transport.
API field shapes are [ASSUMPTION]s copied from the rules file's request templates (README "Assumptions").
"""
import argparse
import hashlib
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

VERSION = "v0.1.2-test"
HERE = os.path.dirname(os.path.abspath(__file__))
GEN_DIR = os.path.join(HERE, "generated")
STARTER = ("AIA-03", "AIA-03e", "AIA-02k", "AIA-04a")
NAME_PREFIX = "AIA-"
MARKER_TOKEN = "aia-import:v1"
MARKER_RE = re.compile(r"\[aia-import:v1 rule=(AIA-[A-Za-z0-9-]+) h=([0-9a-f]{16})\]")
API = "/web/api/v2.1"
RULES = API + "/cloud-detection/rules"
ALLOWED_CALLS = {                                  # the only requests this loader can ever send
    ("GET", RULES), ("GET", API + "/sites"), ("GET", API + "/groups"),
    ("POST", RULES),                               # create (body validated by assert_safe_create)
    ("DELETE", RULES),                             # delete ONE verified own rule (ids filter only)
    ("PUT", RULES + "/disable"),                   # emergency: only a rule this run created that came back active
}
DEFAULT_TIMEOUT = 30
MIN_SECRET = 16                                    # shorter env values are refused as tokens and not redacted
TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")      # a token is used only if every character is in this set
MAX_PAGES = 200
SUBQUERY_MAX = 8192
SCHEDULED_MAX = 32768                              # [ASSUMPTION] same guard as gen_s1_import.py
ID_RE = re.compile(r"^[0-9]{1,24}$")               # [ASSUMPTION] S1 object ids are numeric strings
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
COPIES = ("A", "R", "B", "C", "D", "E")

DATA_KEYS = {"name", "description", "queryType", "queryLang", "severity", "status", "expirationMode", "s1ql",
             "treatAsThreat", "networkQuarantine", "coolOffSettings", "correlationParams", "scheduledParams"}
REQUIRED = {"events": {"s1ql", "coolOffSettings"}, "correlation": {"s1ql", "coolOffSettings", "correlationParams"},
            "scheduled": {"scheduledParams"}}
CORR_KEYS = {"entity", "customEntity", "matchInOrder", "timeWindow", "subQueries"}
SCHED_KEYS = {"query", "runIntervalMinutes", "lookbackWindowMinutes", "entityMappings"}


class Refused(Exception):
    """A safety rule refused the action. Nothing further is sent."""


# ------------------------------------------------------------------------------------------------ validation
def assert_safe_create(body):
    """Raise Refused unless `body` is an alert-only Draft STAR rule with one validated scope id."""
    if not isinstance(body, dict) or set(body) != {"data", "filter"}:
        raise Refused("create body must be exactly {data, filter}")
    d, f = body["data"], body["filter"]
    if not isinstance(d, dict) or not isinstance(f, dict):
        raise Refused("data / filter must be objects")
    extra = set(d) - DATA_KEYS
    if extra:
        raise Refused("unexpected field(s) %s (only alert-only fields are allowed)" % sorted(extra))
    if d.get("treatAsThreat") != "UNDEFINED":
        raise Refused("treatAsThreat must be UNDEFINED (Treat as Threat off)")
    if d.get("networkQuarantine") is not False:
        raise Refused("networkQuarantine must be false")
    if d.get("status") != "Draft":
        raise Refused("status must be Draft (the loader never enables a rule)")
    if d.get("queryLang") != "2.0":
        raise Refused("queryLang must be \"2.0\"")
    if d.get("expirationMode") != "Permanent":
        raise Refused("expirationMode must be Permanent")
    name = d.get("name")
    if not isinstance(name, str) or not name.startswith(NAME_PREFIX) or len(name) > 255 or "\n" in name:
        raise Refused("name must start with %r" % NAME_PREFIX)
    qt = d.get("queryType")
    if qt not in REQUIRED:
        raise Refused("queryType %r not allowed" % qt)
    if not REQUIRED[qt] <= set(d):
        raise Refused("%s rule lacks %s" % (qt, sorted(REQUIRED[qt] - set(d))))
    if qt != "correlation" and "correlationParams" in d or qt != "scheduled" and "scheduledParams" in d:
        raise Refused("parameters of another rule type present")
    if qt == "scheduled" and ("s1ql" in d or "coolOffSettings" in d):
        raise Refused("scheduled rule carries events fields")
    if qt == "events" and not (isinstance(d["s1ql"], str) and d["s1ql"].strip()):
        raise Refused("empty s1ql")
    if qt == "correlation":
        cp = d["correlationParams"]
        if not isinstance(cp, dict) or set(cp) - CORR_KEYS:
            raise Refused("correlationParams has unexpected fields")
        subs = cp.get("subQueries")
        if not isinstance(subs, list) or not 2 <= len(subs) <= 10:
            raise Refused("correlation needs 2..10 sub-queries")
        for s in subs:
            if not isinstance(s, dict) or set(s) != {"matchesRequired", "subQuery"} or \
                    not isinstance(s["subQuery"], str) or not s["subQuery"].strip():
                raise Refused("malformed sub-query")
            if len(s["subQuery"]) > SUBQUERY_MAX:
                raise Refused("sub-query of %d chars > %d" % (len(s["subQuery"]), SUBQUERY_MAX))
    if qt == "scheduled":
        sp = d["scheduledParams"]
        if not isinstance(sp, dict) or set(sp) - SCHED_KEYS or not isinstance(sp.get("query"), str):
            raise Refused("scheduledParams has unexpected fields")
        if len(sp["query"]) > SCHEDULED_MAX:
            raise Refused("scheduled query of %d chars > %d [ASSUMPTION]" % (len(sp["query"]), SCHEDULED_MAX))
        if "siteIds" not in f:
            raise Refused("scheduled rules are site-scoped only")
    if len(f) != 1 or next(iter(f)) not in ("siteIds", "groupIds"):
        raise Refused("filter must be exactly one of siteIds / groupIds")
    ids = next(iter(f.values()))
    if not isinstance(ids, list) or len(ids) != 1 or not isinstance(ids[0], str) or not ID_RE.match(ids[0]):
        raise Refused("scope must be exactly one numeric site / group id")
    return True


def queries(d):
    if d.get("queryType") == "correlation":
        return [s.get("subQuery", "") for s in (d.get("correlationParams") or {}).get("subQueries") or []]
    if d.get("queryType") == "scheduled":
        return [(d.get("scheduledParams") or {}).get("query", "")]
    return [d.get("s1ql", "")]


def content_hash(d):
    """Hash of what makes the rule ours: name, type and query text(s)."""
    blob = json.dumps([d.get("name"), d.get("queryType"), queries(d)], ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def marker(rule_key, d):
    return "[%s rule=%s h=%s]" % (MARKER_TOKEN, rule_key, content_hash(d))


# Safety / lifecycle fields are never part of the identity hash: status changes in normal use (Draft -> Active), and
# a rule that came back with Treat as Threat / Network Quarantine ON must still be recognised as OURS so it can be
# disabled at once. They are checked explicitly instead: safety_state() after a create, delete_safety() before a delete.
LIFECYCLE_FIELDS = {"status", "treatAsThreat", "networkQuarantine"}


def identity_fields(d):
    """Every field we send in `data`, except the lifecycle status."""
    return sorted(k for k in d if k not in LIFECYCLE_FIELDS)


def body_hash(d, fields, scope_kind, scope_id):
    """Canonical JSON (sorted keys) of every identity field we send plus the full scope. Recorded at create;
    re-computed from the live rule (the same fields) before any disable / delete."""
    doc = {"data": {k: d.get(k) for k in fields}, "scope": {scope_kind: [scope_id]}}
    return hashlib.sha256(json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def marker_ok(rule):
    """Secondary check only (a marker can be copied): name starts with AIA-, a well-formed marker matching the name,
    and the marker hash matches the rule's name + query text."""
    name, desc = rule.get("name"), rule.get("description")
    if not isinstance(name, str) or not name.startswith(NAME_PREFIX):
        return "name does not start with %s" % NAME_PREFIX
    m = MARKER_RE.search(desc) if isinstance(desc, str) else None
    if not m:
        return "no %s marker in the description" % MARKER_TOKEN
    rid = re.match(r"^(AIA-(?:SEQ-[a-z0-9]+|[0-9]{2}[a-z]?))", m.group(1))
    if not rid or not (name.startswith(rid.group(1) + " ") or name.startswith(rid.group(1) + "-")):
        return "marker rule id %s does not match the name" % m.group(1)
    if content_hash(rule) != m.group(2):
        return "marker hash does not match the name / query text"
    return None


SCOPE_LISTS = {"siteIds": "siteIds", "groupIds": "groupIds", "accountIds": "accountIds"}
SCOPE_SCALARS = {"siteId": "siteIds", "groupId": "groupIds", "accountId": "accountIds"}
SCOPE_LEVELS = {"site": "siteIds", "group": "groupIds", "account": "accountIds", "global": "global",
                "tenant": "global"}


def rule_scope(rule):
    """(kind, id) of a rule as returned by the API, or None. EVERY scope representation in the rule, its `filter`
    and its `scope` objects is read (siteIds / groupIds / accountIds lists, siteId / groupId / accountId scalars,
    scopeLevel + scopeId); all of them together must name exactly one (kind, id) and nothing else - a conflicting,
    extra, malformed or account / global scope = None = never ours. [ASSUMPTION: field names]"""
    pairs, bad = set(), False
    holders = [rule]
    for k in ("filter", "scope"):
        if k in rule:
            if isinstance(rule[k], dict):
                holders.append(rule[k])
            elif rule[k] is not None:
                bad = True
    for h in holders:
        for key, kind in SCOPE_LISTS.items():
            if key in h and h[key] is not None:
                v = h[key]
                if not isinstance(v, list) or not v:
                    bad = True
                    continue
                for x in v:
                    if not (isinstance(x, (str, int)) and not isinstance(x, bool) and ID_RE.match(str(x))):
                        bad = True
                    pairs.add((kind, str(x)))
        for key, kind in SCOPE_SCALARS.items():
            if key in h and h[key] is not None:
                x = h[key]
                if not (isinstance(x, (str, int)) and not isinstance(x, bool) and ID_RE.match(str(x))):
                    bad = True
                pairs.add((kind, str(x)))
        if h.get("scopeLevel") is not None or h.get("scopeId") is not None:
            kind = SCOPE_LEVELS.get(str(h.get("scopeLevel", "")).lower())
            x = h.get("scopeId")
            if kind is None or kind == "global" or x is None or not ID_RE.match(str(x)):
                bad = True
            else:
                pairs.add((kind, str(x)))
    if bad or len(pairs) != 1:
        return None
    kind, sid = next(iter(pairs))
    return (kind, sid) if kind in ("siteIds", "groupIds") else None


def verify_identity(rule, rid, expect, sent=None):
    """Problems (empty = verified) comparing a live rule read back BY ID with what we sent / recorded: id, exact name,
    exact description (marker), scope, and EVERY identity field we sent (present, non-null, hash-equal; with `sent`
    the differing fields are named). Fail closed: an old record entry without its field list is never ours."""
    if not isinstance(rule, dict):
        return ["rule %s could not be read back" % rid]
    fields = expect.get("fields")
    if not isinstance(fields, list) or not fields or not isinstance(expect.get("body_hash"), str):
        return ["record entry has no identity field list / hash (older loader?): cannot verify"]
    probs = []
    if str(rule.get("id")) != rid:
        probs.append("read-back id differs")
    if rule.get("name") != expect["name"]:
        probs.append("name differs from what we sent / recorded")
    if rule.get("description") != expect["description"]:
        probs.append("description (marker) differs")
    mk = marker_ok(rule)
    if mk:
        probs.append(mk)
    if rule_scope(rule) != (expect["scope_kind"], expect["scope_id"]):
        probs.append("scope not readable or not %s:%s" % (expect["scope_kind"], expect["scope_id"]))
    missing = [f for f in fields if rule.get(f) is None]
    qs = queries(rule)
    if missing:
        probs.append("field(s) not returned by the API: %s: cannot verify" % ", ".join(missing))
    elif not qs or not all(isinstance(q, str) and q.strip() for q in qs):
        probs.append("query text not returned by the API: cannot verify")
    elif body_hash(rule, fields, expect["scope_kind"], expect["scope_id"]) != expect["body_hash"]:
        diff = [f for f in fields if sent is not None and rule.get(f) != sent.get(f)]
        probs.append("body hash differs%s (edited since creation, or not the rule we created)" % (
            " in %s" % ", ".join(diff) if diff else ""))
    return probs


SAFETY_CHECKS = (("status", str, lambda v: v.lower() in ("draft", "disabled")),
                 ("treatAsThreat", str, lambda v: v == "UNDEFINED"),
                 ("networkQuarantine", bool, lambda v: v is False))


def safety_state(readback, create_resp=None):
    """(unsafe, unknown, disagree). The READ-BACK is authoritative: each safety field must be present, non-null,
    of the right type and safe in it. Absent / null = unknown (stop). Present but of the wrong type, or an unsafe
    value = unsafe (emergency disable). A safety field the create response reports differently from the read-back =
    disagree (stop)."""
    unsafe, unknown, disagree = [], [], []
    rb = readback if isinstance(readback, dict) else {}
    cr = create_resp if isinstance(create_resp, dict) else {}
    for field, typ, ok in SAFETY_CHECKS:
        v = rb.get(field)
        if v is None:
            unknown.append("%s absent / null in the read-back" % field)
        elif not isinstance(v, typ) or (typ is str and isinstance(v, bool)) or not ok(v):
            unsafe.append("%s=%s" % (field, v))
        if cr.get(field) is not None and cr.get(field) != v:
            disagree.append("%s: create response %s, read-back %s" % (field, cr.get(field), v))
    return unsafe, unknown, disagree


def _in_git_repo(path):
    d = os.path.dirname(path)
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return True
        nd = os.path.dirname(d)
        if nd == d:
            return False
        d = nd


class Record:
    """Local, append-only creation record (JSON lines, 0600, owner only, never in a git repository). The only source
    of ownership: a rule may be disabled / deleted only when it has a 'created' entry for this console that no later
    'deleted' entry closed, and the live rule still matches that entry (verify_identity)."""

    def __init__(self, path):
        self.path = os.path.abspath(os.path.expanduser(path))
        if _in_git_repo(self.path) or self.path.startswith(os.path.dirname(os.path.dirname(HERE)) + os.sep):
            raise Refused("the creation record must live outside any git repository / the pack (got %s)" % self.path)

    def _check(self, fd):
        st = os.fstat(fd)
        if st.st_mode & 0o077 or st.st_uid != os.geteuid():
            raise Refused("creation record %s must be owned by you with mode 0600" % self.path)

    def entries(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return []
        try:
            self._check(fd)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = None
                out = []
                for n, ln in enumerate(fh, 1):
                    if ln.strip():
                        try:
                            out.append(json.loads(ln))
                        except ValueError:
                            raise Refused("creation record line %d is not JSON: fix it by hand" % n)
                return out
        finally:
            if fd is not None:
                os.close(fd)

    def append(self, entry):
        d = os.path.dirname(self.path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.stat(d)
        if st.st_mode & 0o022 or st.st_uid != os.geteuid():
            raise Refused("creation record folder %s must be yours and not group / world writable" % d)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            self._check(fd)
            os.write(fd, (json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def preflight(self):
        """Fail before any create if the record cannot be written safely."""
        self.entries()
        self.append({"event": "run", "version": VERSION})

    def owned(self, console):
        """{rule_id: created entry} for this console, minus deleted ones."""
        live = {}
        for e in self.entries():
            if not isinstance(e, dict) or e.get("console") != console:
                continue
            if e.get("event") == "created" and ID_RE.match(str(e.get("rule_id", ""))):
                live[str(e["rule_id"])] = e
            elif e.get("event") == "deleted":
                live.pop(str(e.get("rule_id")), None)
        return live


DEFAULT_RECORD = os.path.join(os.path.expanduser("~"), ".aia-s1-loader", "created.jsonl")
AUTH_RE = re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?(?:apitoken|bearer)?\s*|apitoken\s+|bearer\s+)"
                     r"[^\s\"',;]+")


class Redactor:
    """The one redaction function every printed / logged string goes through (token values and Authorization
    values), then cut to a sane length."""

    def __init__(self):
        self.secrets = set()

    def add(self, s):
        """Register a secret in every form an output line could carry it: raw, JSON-escaped (both ASCII modes) and
        repr-escaped (belt and braces: get_token only accepts [A-Za-z0-9._~+/=-], which none of these alter)."""
        if not s:
            return
        self.secrets.add(s)
        for form in (json.dumps(s)[1:-1], json.dumps(s, ensure_ascii=False)[1:-1], repr(s)[1:-1],
                     json.dumps(s).replace("/", "\\/")[1:-1]):
            if form:
                self.secrets.add(form)

    def __call__(self, x, limit=2000):
        s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, default=str)
        for sec in sorted(self.secrets, key=len, reverse=True):
            s = s.replace(sec, "***")
        s = AUTH_RE.sub(lambda m: m.group(1) + "***", s)
        return s if len(s) <= limit else s[:limit] + "...(cut)"


def validate_console_url(url):
    p = urllib.parse.urlsplit(url or "")
    if p.scheme != "https":
        raise Refused("console URL must be https:// (got %r)" % p.scheme)
    if p.username or p.password or "@" in p.netloc:
        raise Refused("console URL must not carry user info")
    if p.path not in ("", "/") or p.query or p.fragment:
        raise Refused("console URL must be https://host[:port] only (no path / query)")
    host = p.hostname or ""
    if not re.match(r"^[A-Za-z0-9.-]+$", host) or "." not in host:
        raise Refused("console host %r is not a DNS name" % host)
    try:
        p.port
    except ValueError:
        raise Refused("bad port")
    return "https://%s" % p.netloc.lower()


def get_token(env, var):
    tok = env.get(var, "")
    if not tok:
        raise Refused("API token not set: export it in the environment variable %s (never on the command line)" % var)
    if not TOKEN_RE.match(tok) or len(tok) > 4096:
        raise Refused("the token in %s contains characters outside [A-Za-z0-9._~+/=-]: refused" % var)
    if len(tok) < MIN_SECRET:
        raise Refused("the value in %s is too short to be an API token" % var)
    return tok


# ------------------------------------------------------------------------------------------------ transport + client
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused("console answered with a redirect (HTTP %s); redirects are never followed" % code)


class UrllibTransport:
    """The only network code. Returns (status, parsed JSON or None)."""

    def __init__(self, base, token, timeout=DEFAULT_TIMEOUT, use_env_proxy=False):
        self.base, self._token, self.timeout = base, token, timeout
        handlers = [NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())]
        if not use_env_proxy:
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)

    def request(self, method, path, params=None, body=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "ApiToken " + self._token, "Content-Type": "application/json",
            "Accept": "application/json", "User-Agent": "aia-s1-loader/" + VERSION})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                if not r.geturl().startswith(self.base + "/"):
                    raise Refused("response URL changed (redirect)")
                raw = r.read(20 * 1024 * 1024)
                status = r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(64 * 1024), e.code
        except urllib.error.URLError as e:
            raise Refused("network error talking to the console: %s" % type(e.reason).__name__)
        except (TimeoutError, OSError) as e:
            raise Refused("network error talking to the console: %s" % type(e).__name__)
        try:
            return status, json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            # untruncated here: the redactor redacts the full text first and only then cuts it
            return status, {"_nonjson": True, "_text": raw.decode("utf-8", "replace")}


class Client:
    """Guards every call: allowlisted (method, path); create bodies validated; delete / disable limited to one id per
    call that the caller verified AND that the creation record lists for this console. Server text is redacted."""

    def __init__(self, transport, console, record, redact, log=print):
        self.t, self.console, self.record, self.redact, self.log = transport, console, record, redact, log
        self.deletable, self.disableable = set(), set()

    def call(self, method, path, params=None, body=None):
        if (method, path) not in ALLOWED_CALLS:
            raise Refused("call %s %s is not allowed by the loader" % (method, path))
        if method == "POST":
            assert_safe_create(body)
        if method in ("DELETE", "PUT"):
            ok = self.deletable if method == "DELETE" else self.disableable
            if not (isinstance(body, dict) and set(body) == {"filter"} and isinstance(body["filter"], dict)
                    and set(body["filter"]) == {"ids"} and isinstance(body["filter"]["ids"], list)
                    and len(body["filter"]["ids"]) == 1 and body["filter"]["ids"][0] in ok):
                raise Refused("%s must name exactly one verified own rule id" % method)
            if params:
                raise Refused("%s takes no query parameters" % method)
            if self.record is None or body["filter"]["ids"][0] not in self.record.owned(self.console):
                raise Refused("%s refused: rule id is not in the creation record for this console" % method)
        status, js = self.t.request(method, path, params, body)
        if not 200 <= status < 300:
            raise Refused("console returned HTTP %s for %s %s: %s" % (status, method, path,
                                                                      self.redact(js or "", 500)))
        # the single gate every transport's response passes (listings, scope lookups, create, read-back, mutations):
        # a non-empty error / errors field means the response is not usable, whatever data it also carries
        if isinstance(js, dict):
            for k in ("errors", "error"):
                if js.get(k) not in (None, "", [], {}):
                    raise Refused("console answered %s %s with HTTP %s but %s=%s: response not used" % (
                        method, path, status, k, self.redact(js.get(k), 300)))
        return js

    def list_rules(self):
        """Every STAR rule the token can see, STRICTLY: each entry needs a string numeric id and a string name; each
        page needs pagination.nextCursor (null = end, non-empty new string = next page). Anything else aborts the
        run before any change ([ASSUMPTION] cursor pagination; both isLegacy listings, see README)."""
        seen = {}
        for legacy in ("false", "true"):
            cursor, used = None, set()
            for _ in range(MAX_PAGES):
                params = {"limit": 100, "isLegacy": legacy}
                if cursor:
                    params["cursor"] = cursor
                js = self.call("GET", RULES, params)
                data = js.get("data") if isinstance(js, dict) else None
                if not isinstance(data, list):
                    raise Refused("malformed rule listing (expected data: [...]): aborting before any change")
                for r in data:
                    if not (isinstance(r, dict) and isinstance(r.get("id"), str) and ID_RE.match(r["id"])
                            and isinstance(r.get("name"), str)):
                        raise Refused("malformed rule entry in the listing (needs a string id and a string name): "
                                      "aborting before any change: %s" % self.redact(r, 200))
                    if r["id"] in seen and json.dumps(seen[r["id"]], sort_keys=True, default=str) != \
                            json.dumps(r, sort_keys=True, default=str):
                        raise Refused("rule id %s appears twice in the listing with different data: aborting before "
                                      "any change" % r["id"])
                    seen[r["id"]] = r
                pag = js.get("pagination")
                if not isinstance(pag, dict) or "nextCursor" not in pag:
                    raise Refused("rule listing has no pagination.nextCursor: cannot tell it is complete; aborting "
                                  "before any change")
                nc = pag["nextCursor"]
                if nc is None:
                    break
                if not isinstance(nc, str) or not nc or nc in used:
                    raise Refused("rule listing has an invalid / repeated nextCursor: aborting before any change")
                used.add(nc)
                cursor = nc
            else:
                raise Refused("rule listing did not end after %d pages: aborting" % MAX_PAGES)
        return list(seen.values())

    def get_rule(self, rid):
        """Read ONE rule back by id ([ASSUMPTION] `ids` filter on the rule list, both isLegacy listings). Strict: a
        dict body, a data list, pagination.nextCursor present and null (complete), every entry an object whose
        string id IS the requested id. Returns the rule, or None when both listings are validly empty (gone).
        Anything else - another id, a different duplicate, an incomplete page - raises (fail closed)."""
        found = []
        for legacy in ("false", "true"):
            js = self.call("GET", RULES, {"ids": rid, "isLegacy": legacy, "limit": 10})
            data = js.get("data") if isinstance(js, dict) else None
            pag = js.get("pagination") if isinstance(js, dict) else None
            if not isinstance(data, list) or not isinstance(pag, dict) or "nextCursor" not in pag \
                    or pag["nextCursor"] is not None:
                raise Refused("malformed / incomplete read-back of rule %s (needs data: [...] and "
                              "pagination.nextCursor null)" % rid)
            for r in data:
                if not (isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"] == rid):
                    raise Refused("read-back of rule %s returned another / malformed entry: refusing" % rid)
                found.append(r)
        uniq = {json.dumps(r, sort_keys=True, default=str) for r in found}
        if len(uniq) > 1:
            raise Refused("read-back of rule %s returned differing copies: refusing" % rid)
        return found[0] if found else None

    def confirm_mutation(self, js, what, rid):
        """A 2xx is not proof. The body must be a JSON object (an EMPTY body is allowed and left to the read-back);
        a non-empty `errors` / `error` field refuses; `data`, when present, must be an object; `data.affected`, when
        present, must be exactly 1. [ASSUMPTION: the mutation response shape] - when `affected` is absent the caller's
        read-back (rule gone / status Disabled) is the only confirmation; requiring it would break every real run."""
        if js is None:
            return
        if not isinstance(js, dict) or js.get("_nonjson"):
            raise Refused("%s of %s: response body is not a JSON object; not confirmed" % (what, rid))
        for k in ("errors", "error"):
            if js.get(k) not in (None, "", [], {}):
                raise Refused("%s of %s: console answered 2xx with %s=%s; not confirmed" % (
                    what, rid, k, self.redact(js.get(k), 300)))
        if "data" in js and js["data"] is not None and not isinstance(js["data"], dict):
            raise Refused("%s of %s: unexpected response body; not confirmed" % (what, rid))
        d = js.get("data") or {}
        if "affected" in d and (not isinstance(d["affected"], int) or isinstance(d["affected"], bool)
                                or d["affected"] != 1):
            raise Refused("%s of %s: console reports affected=%s, not 1; not confirmed" % (what, rid,
                                                                                         d.get("affected")))

    def scope_exists(self, kind, sid):
        """Read-only existence check for the user-supplied scope ([ASSUMPTION] endpoints / params / shapes)."""
        if kind == "siteIds":
            js = self.call("GET", API + "/sites", {"siteIds": sid})
            items = ((js or {}).get("data") or {}).get("sites", []) if isinstance((js or {}).get("data"), dict) \
                else (js or {}).get("data") or []
        else:
            js = self.call("GET", API + "/groups", {"groupIds": sid})
            items = (js or {}).get("data") or []
        return any(isinstance(i, dict) and str(i.get("id")) == sid for i in items)


# ------------------------------------------------------------------------------------------------ plan
def load_generated(gen_dir):
    with open(os.path.join(gen_dir, "manifest.json"), encoding="utf-8") as fh:
        man = json.load(fh)
    objs = {}
    for row in man["rules"]:
        with open(os.path.join(gen_dir, row["file"]), encoding="utf-8") as fh:
            txt = fh.read()
        if hashlib.sha256(txt.encode("utf-8")).hexdigest() != row["sha256"]:
            raise Refused("generated/%s does not match manifest.json (edited by hand? re-run gen_s1_import.py)"
                          % row["file"])
        objs[row["rule"]] = json.loads(txt)
    return man, objs


def select(man, objs, spec):
    types = {r["rule"]: r["type"] for r in man["rules"]}
    out = []
    for part in [p.strip() for p in (spec or "starter").split(",") if p.strip()]:
        if part == "starter":
            keys = list(STARTER)
        elif part == "all":
            keys = list(types)
        elif part in ("events", "correlation", "scheduled"):
            keys = [k for k, t in types.items() if t == part]
        elif part in types:
            keys = [part]
        elif part + "-1a" in types:                       # AIA-SEQ-cap = its three parts
            keys = [k for k in types if k.startswith(part + "-")]
        else:
            raise Refused("unknown rule or preset %r (presets: starter, events, correlation, scheduled, all)" % part)
        out += [k for k in keys if k not in out]
    for k in out:
        if k not in objs:
            raise Refused("%s was not generated (see manifest 'skipped')" % k)
    return out


def pilot_filter(hosts):
    for h in hosts:
        if not HOST_RE.match(h):
            raise Refused("pilot host %r: only letters, digits, '.', '_' and '-' are allowed" % h)
    return "endpoint.name in:anycase (%s)" % ", ".join("'%s'" % h for h in hosts)


def balanced(expr):
    """True when parentheses outside single-quoted S1QL strings ('\\' escapes) balance and never go negative."""
    depth, i, n = 0, 0, len(expr)
    while i < n:
        c = expr[i]
        if c == "'":
            i += 1
            while i < n and expr[i] != "'":
                i += 2 if expr[i] == "\\" else 1
            if i >= n:
                return False
        elif c in "()":
            depth += 1 if c == "(" else -1
            if depth < 0:
                return False
        i += 1
    return depth == 0


def wrap_scheduled(q, flt):
    """Add the pilot filter to every base filter line (a line starting with dataSource.name) of a PowerQuery."""
    lines, n = q.split("\n"), 0
    for i, ln in enumerate(lines):
        if ln.startswith("dataSource.name"):
            if not balanced(ln):
                return None
            lines[i] = "(%s) AND %s" % (ln, flt)
            n += 1
    return "\n".join(lines) if n else None


def materialize(key, body, scope_kind, scope_id, copy=None, pilot=None):
    """Returns (request body, None) or (None, reason to skip). Never truncates."""
    b = json.loads(json.dumps(body))
    d = b["data"]
    qt = d["queryType"]
    if qt == "scheduled" and scope_kind != "siteIds":
        return None, "scheduled rules are site-scoped (pass --site-id); skipped with a group scope"
    if copy:
        if qt == "scheduled":
            return None, "scheduled rules have no class copies (one per site)"
        rid = key.split(" ")[0]
        if not d["name"].startswith(rid + " "):
            return None, "name does not start with the rule id"
        d["name"] = d["name"].replace(rid + " ", "%s-%s " % (rid, copy), 1)
        if copy == "A" and d["severity"] == "Medium":
            d["severity"] = "High"                         # the pack's A copy: a class A Medium pages
    if pilot:
        flt = pilot_filter(pilot)
        if qt == "events":
            d["s1ql"] = "(%s) AND %s" % (d["s1ql"], flt)
        elif qt == "correlation":
            for s in d["correlationParams"]["subQueries"]:
                s["subQuery"] = "(%s) AND %s" % (s["subQuery"], flt)
                if len(s["subQuery"]) > SUBQUERY_MAX:
                    return None, "with the pilot filter a sub-query is %d chars > %d (keep it as searches)" % (
                        len(s["subQuery"]), SUBQUERY_MAX)
        else:
            q = wrap_scheduled(d["scheduledParams"]["query"], flt)
            if q is None:
                return None, "pilot filter cannot be placed in this PowerQuery"
            if len(q) > SCHEDULED_MAX:
                return None, "with the pilot filter the query is %d chars > %d [ASSUMPTION]" % (len(q), SCHEDULED_MAX)
            d["scheduledParams"]["query"] = q
    prefix = d.get("description") or ""             # the generator's definition line, kept first
    d["description"] = ((prefix + " ") if prefix else "") + (
        "AgenticDetect-Toolkit %s, created by s1_loader.py. Alert only: Draft, Treat as Threat off, Network "
        "Quarantine off. Do not edit this marker: %s" % (VERSION, marker(key, d)))
    b["filter"] = {scope_kind: [scope_id]}
    try:
        assert_safe_create(b)
    except Refused as e:
        return None, "refused: %s" % e
    return b, None


# ------------------------------------------------------------------------------------------------ actions
def expect_of(b, console):
    d = b["data"]
    kind, ids = next(iter(b["filter"].items()))
    fields = identity_fields(d)
    return {"console": console, "scope_kind": kind, "scope_id": ids[0], "name": d["name"],
            "description": d["description"], "fields": fields, "body_hash": body_hash(d, fields, kind, ids[0])}


def do_apply(client, record, plan, scope_kind, scope_id, log):
    record.preflight()                                  # a record we cannot write = no create at all
    if not client.scope_exists(scope_kind, scope_id):
        raise Refused("%s %s not found (or not visible to this token): the loader never creates sites or groups"
                      % (scope_kind[:-3], scope_id))
    owned = record.owned(client.console)
    by_name = {}
    for r in client.list_rules():
        by_name.setdefault((r.get("name") or "").casefold() if isinstance(r.get("name"), str) else "", []).append(r)
    todo, present, conflicts = [], [], []
    for key, b in plan:
        exp = expect_of(b, client.console)
        same = by_name.get(b["data"]["name"].casefold(), [])
        if not same:
            todo.append((key, b))
            continue
        rid = str(same[0].get("id"))
        ent = owned.get(rid)
        if len(same) == 1 and ent and all(ent.get(k) == exp[k] for k in ("scope_kind", "scope_id", "name",
                                                                          "fields", "body_hash")) \
                and not verify_identity(client.get_rule(rid), rid, exp):
            present.append((key, rid))
        else:
            conflicts.append((key, b["data"]["name"], [str(r.get("id")) for r in same]))
    for key, rid in present:
        log("ALREADY PRESENT (in the creation record, verified identical, left alone): %s id=%s" % (key, rid))
    if conflicts:
        for key, name, ids in conflicts:
            log("REFUSED %s: a rule named %r already exists (id %s) and is not our recorded identical rule" % (
                key, name, ",".join(ids)))
        raise Refused("name collision(s): nothing was created. Rename or remove the existing rule(s) by hand, or "
                      "delete our own recorded copies with --delete")
    created = []
    for key, b in todo:
        exp = expect_of(b, client.console)
        snapshot = {r["id"] for r in client.list_rules()}     # strict, complete: every id that existed before
        js = client.call("POST", RULES, body=b)
        r = (js or {}).get("data") if isinstance(js, dict) else None
        rid = str(r.get("id")) if isinstance(r, dict) and r.get("id") is not None else None
        if not rid or not ID_RE.match(rid):
            raise Refused("create of %s returned no usable id: check the console. Created before it: %s" % (
                key, ", ".join("%s=%s" % c for c in created) or "none"))
        if rid in snapshot:
            record.append(dict(exp, event="create_unverified", rule_id=rid, key=key,
                               problems=["returned id existed before the POST"]))
            raise Refused("create of %s returned id %s, which already existed before the POST: it is not the rule we "
                          "created. Nothing recorded, disabled or deleted; check the console by hand. Created before "
                          "it: %s" % (key, rid, ", ".join("%s=%s" % c for c in created) or "none"))
        # second strict listing right after the POST: exactly one NEW rule may carry our name or marker, and it must
        # be the returned id (S1 has no idempotency key; residual single-writer race documented in the README)
        mk = MARKER_RE.search(b["data"]["description"]).group(0)
        after = client.list_rules()
        ours_new = sorted(x["id"] for x in after if x["id"] not in snapshot and (
            x["name"].casefold() == b["data"]["name"].casefold()
            or (isinstance(x.get("description"), str) and mk in x["description"])))
        if ours_new != [rid]:
            for x in set(ours_new) | {rid}:
                record.append(dict(exp, event="create_unverified", rule_id=x, key=key,
                                   problems=["new ids with our name / marker after the POST: %s" % ours_new]))
            raise Refused("create of %s: after the POST the new rule(s) with our name / marker are %s (returned id "
                          "%s): cannot tell which one we created. Nothing recorded, disabled or deleted; resolve it "
                          "in the console by hand. Created before it: %s" % (
                              key, ours_new or "none", rid, ", ".join("%s=%s" % c for c in created) or "none"))
        rb = client.get_rule(rid)
        probs = verify_identity(rb, rid, exp, sent=b["data"])
        if probs:
            record.append(dict(exp, event="create_unverified", rule_id=rid, key=key, problems=probs))
            raise Refused("create of %s returned id %s, but reading that id back does not match what we sent (%s). "
                          "Nothing was disabled or deleted; check the console by hand. Created before it: %s" % (
                              key, rid, "; ".join(probs), ", ".join("%s=%s" % c for c in created) or "none"))
        record.append(dict(exp, event="created", rule_id=rid, key=key, version=VERSION))
        created.append((key, rid))
        unsafe, unknown, disagree = safety_state(rb, r)
        if unsafe:
            client.disableable.add(rid)
            try:
                js2 = client.call("PUT", RULES + "/disable", body={"filter": {"ids": [rid]}})
                client.confirm_mutation(js2, "disable", rid)
                after_dis = client.get_rule(rid)
                st = after_dis.get("status") if isinstance(after_dis, dict) else None
                if not (isinstance(st, str) and st.lower() == "disabled"):
                    raise Refused("read-back status after disable is %r, not Disabled" % st)
                log("!!! NEEDS A PERSON: %s id=%s was created with %s although the loader sent Draft / Treat as "
                    "Threat off / Network Quarantine off. It was DISABLED at once (verified ours, recorded, read back "
                    "Disabled). Open the rule in the console NOW, check its response settings and the endpoints in its "
                    "scope, and report the console behaviour. Stopping.%s" % (
                        key, rid, ", ".join(unsafe), " Also: %s." % "; ".join(unknown + disagree)
                        if unknown or disagree else ""))
            except Refused as e:
                log("!!! NEEDS A PERSON - URGENT: %s id=%s was created with %s and could NOT be disabled (%s): "
                    "disable it in the console NOW and check the endpoints in its scope. Stopping." % (
                        key, rid, ", ".join(unsafe), e))
            raise Refused("created rule not in the expected safe state (see NEEDS A PERSON above)")
        if unknown or disagree:
            log("!!! NEEDS A PERSON: %s id=%s (%s) was created but its safe state cannot be confirmed from the "
                "read-back (%s). Open it in the console NOW and check Draft / Treat as Threat off / Network "
                "Quarantine off before anything else. No further rules are created. Stopping." % (
                    key, rid, b["data"]["name"], "; ".join(unknown + disagree)))
            raise Refused("created %s id=%s but its safe state cannot be confirmed (see NEEDS A PERSON above)" % (
                key, rid))
        log("CREATED %s id=%s status=%s scope=%s:%s (verified by read-back, recorded)" % (
            key, rid, rb.get("status"), scope_kind, scope_id))
    log("done: %d created, %d already present, 0 enabled (activate each rule by hand after Simulate); creation "
        "record %s" % (len(created), len(present), record.path))
    return created


def do_list(client, record, log):
    owned = record.owned(client.console)
    rules = {str(r.get("id")): r for r in client.list_rules()}
    mine = []
    for rid, ent in sorted(owned.items(), key=lambda x: x[1].get("name") or ""):
        live = client.get_rule(rid) if rid in rules else None
        if live is None:
            log("RECORDED id=%s %s: not found in the console (deleted by hand?)" % (rid, ent.get("name")))
            continue
        probs = verify_identity(live, rid, ent)
        log("%s id=%s status=%s %s%s" % ("OURS" if not probs else "RECORDED BUT CHANGED", rid, live.get("status"),
                                         live.get("name"), "" if not probs else " (%s)" % "; ".join(probs)))
        if not probs:
            mine.append(rid)
    others = [r for i, r in rules.items() if i not in owned and isinstance(r.get("name"), str)
              and r["name"].startswith(NAME_PREFIX)]
    for r in others:
        log("NOT OURS (not in the creation record, never touched) id=%s %s" % (r.get("id"), r.get("name")))
    log("%d rule(s) created by this loader and verified; %d other AIA- named rule(s) not created by it" % (
        len(mine), len(others)))
    return mine


def delete_safety(rule):
    """Explicit safety check on the delete path (the identity hash leaves these fields out): status a string,
    Treat as Threat exactly "UNDEFINED", Network Quarantine exactly false - as we created it. A rule a person switched
    to a response (Full mode) is theirs to remove in the console. Returns problems."""
    probs = []
    if not isinstance(rule.get("status"), str):
        probs.append("status not readable")
    if rule.get("treatAsThreat") != "UNDEFINED":
        probs.append("treatAsThreat is %r (changed by a person: remove it in the console)" % rule.get("treatAsThreat"))
    if rule.get("networkQuarantine") is not False:
        probs.append("networkQuarantine is %r (changed by a person: remove it in the console)" % (
            rule.get("networkQuarantine"),))
    return probs


def check_deletable(client, i, entry):
    live = client.get_rule(i)
    if live is None:
        return None, ["not found in the console"]
    return live, verify_identity(live, i, entry) + delete_safety(live)


def do_delete(client, record, ids, delete_all, apply, log):
    owned = record.owned(client.console)
    if not owned:
        raise Refused("no creation record entries for this console (%s): nothing can be verified as ours, nothing "
                      "deleted" % record.path)
    targets, skipped = [], []
    for i in ids:
        if not ID_RE.match(i):
            raise Refused("bad rule id %r" % i)
        if i not in owned:
            raise Refused("rule id %s is not in the creation record for this console: not created by this loader. "
                          "Nothing deleted." % i)
        targets.append((i, True))
    if delete_all:
        targets += [(i, False) for i in owned if i not in ids]
    verified = []
    for i, explicit in targets:
        live, probs = check_deletable(client, i, owned[i])
        if probs:
            if explicit:
                raise Refused("rule id %s cannot be verified as the rule we created (%s). Nothing deleted." % (
                    i, "; ".join(probs)))
            skipped.append((i, probs))
            continue
        verified.append((i, live.get("name")))
    for i, probs in skipped:
        log("SKIPPED id=%s (recorded, but cannot be verified: %s) - not deleted" % (i, "; ".join(probs)))
    if not verified:
        log("nothing to delete")
        return []
    for i, name in verified:
        log("%s id=%s %s" % ("DELETE" if apply else "WOULD DELETE (dry-run)", i, name))
    if not apply:
        log("dry-run: nothing deleted (add --apply). Disabling in the console keeps a rule; deletion is permanent.")
        return []
    done = []
    for i, _n in verified:
        # re-read and re-verify immediately before THIS delete (S1 has no conditional delete; residual single-writer
        # race in the README)
        _live, probs = check_deletable(client, i, owned[i])
        if probs:
            raise Refused("rule id %s changed since it was verified (%s): not deleted; stopping. Deleted before it: "
                          "%s" % (i, "; ".join(probs), ", ".join(done) or "none"))
        client.deletable.add(i)
        try:
            js = client.call("DELETE", RULES, body={"filter": {"ids": [i]}})
        finally:
            client.deletable.discard(i)
        client.confirm_mutation(js, "delete", i)
        if client.get_rule(i) is not None:
            raise Refused("delete of %s answered 2xx but the rule still reads back: NOT confirmed; ownership record "
                          "kept. Deleted before it: %s" % (i, ", ".join(done) or "none"))
        record.append({"event": "deleted", "console": client.console, "rule_id": i, "version": VERSION})
        log("DELETED id=%s (confirmed gone by read-back)" % i)
        done.append(i)
    log("deleted %d rule(s)" % len(done))
    return done


# ------------------------------------------------------------------------------------------------ CLI
def main(argv=None, env=None, transport_factory=None, log=None):
    env = os.environ if env is None else env
    raw_log = log or (lambda s: print(s, flush=True))
    redact = Redactor()
    argv = list(sys.argv[1:] if argv is None else argv)
    # register the token value(s) with the redactor BEFORE anything can be printed (argument errors, plan lines,
    # exceptions): the default variable and any --token-env NAME found in argv, without parsing anything else first
    names = {"S1_API_TOKEN"}
    for n, a in enumerate(argv):                    # also any prefix of --token-env (argparse may report another
        opt = a.split("=", 1)[0]                    # error before it refuses the abbreviation): register, never use
        if len(opt) > 2 and opt.startswith("--") and "--token-env".startswith(opt):
            if "=" in a:
                names.add(a.split("=", 1)[1])
            elif n + 1 < len(argv):
                names.add(argv[n + 1])
    for nm in names:
        v = env.get(nm, "")
        if isinstance(v, str) and len(v) >= MIN_SECRET:
            redact.add(v)

    def log(s):                                     # every line goes through the one redaction function
        raw_log(redact(s))

    class Parser(argparse.ArgumentParser):          # argparse output and errors go through log() too
        def _print_message(self, message, file=None):
            if message:
                log(message.rstrip("\n"))

        def error(self, message):
            raise Refused("usage: %s" % message)

    ap = Parser(description="Load the AIA SentinelOne STAR rules (dry-run unless --apply).", allow_abbrev=False)
    ap.add_argument("--console", help="https://<your-console-host> (no path)")
    ap.add_argument("--token-env", default="S1_API_TOKEN", help="NAME of the environment variable with the API token")
    sc = ap.add_mutually_exclusive_group()
    sc.add_argument("--site-id", help="scope: an existing site id")
    sc.add_argument("--group-id", help="scope: an EXISTING group id (never created)")
    ap.add_argument("--rules", default="starter",
                    help="comma list of rule ids and/or presets starter (default), events, correlation, scheduled, all")
    ap.add_argument("--copy", choices=COPIES, help="name the rules as the pack's class copy <rule>-<copy> (A raises "
                    "Medium to High); Network Quarantine stays off")
    ap.add_argument("--pilot-host", action="append", default=[], help="limit every query to these endpoint names "
                    "(repeat); the public QUICKSTART's pilot filter")
    ap.add_argument("--apply", action="store_true", help="actually create / delete (default: dry-run)")
    ap.add_argument("--list", action="store_true", help="list the rules this loader created (read-only)")
    ap.add_argument("--delete", nargs="*", metavar="RULE_ID", help="delete these rules (only ours); dry-run unless --apply")
    ap.add_argument("--delete-all-created", action="store_true", help="delete every rule this loader created")
    ap.add_argument("--write-payloads", metavar="DIR", help="dry-run: also write the final request bodies to DIR")
    ap.add_argument("--generated", default=GEN_DIR, help=argparse.SUPPRESS)
    ap.add_argument("--record", default=DEFAULT_RECORD, help="creation record (JSON lines, 0600, outside any git "
                    "repo; default %(default)s): the only source of ownership for --list / --delete")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    ap.add_argument("--use-env-proxy", action="store_true", help="honour https_proxy (default: direct)")
    try:
        o = ap.parse_args(argv)
    except Refused as e:
        log("REFUSED: %s" % e)
        return 2
    except SystemExit as e:                         # --help
        return e.code if isinstance(e.code, int) else 0
    try:
        if not 1 <= o.timeout <= 300:
            raise Refused("--timeout must be 1..300 s")
        modes = sum(bool(x) for x in (o.list, o.delete is not None or o.delete_all_created))
        if modes > 1:
            raise Refused("--list and --delete are separate runs")

        needs_token = o.apply or o.list or o.delete is not None or o.delete_all_created
        if needs_token:                             # read + validate the token before any plan output
            redact.add(env.get(o.token_env, ""))
            get_token(env, o.token_env)
            validate_console_url(o.console)

        def client():
            base = validate_console_url(o.console)
            tok = get_token(env, o.token_env)
            record = Record(o.record)
            tf = transport_factory or (lambda b, t: UrllibTransport(b, t, o.timeout, o.use_env_proxy))
            log("console %s (token from $%s, not shown); creation record %s" % (base, o.token_env, record.path))
            return Client(tf(base, tok), base, record, redact, log=log)

        if o.list:
            c = client()
            do_list(c, c.record, log)
            return 0
        if o.delete is not None or o.delete_all_created:
            c = client()
            do_delete(c, c.record, o.delete or [], o.delete_all_created, o.apply, log)
            return 0
        if not (o.site_id or o.group_id):
            raise Refused("give the scope: --site-id <id> or --group-id <existing group id>")
        scope_kind, scope_id = ("siteIds", o.site_id) if o.site_id else ("groupIds", o.group_id)
        if not ID_RE.match(scope_id):
            raise Refused("scope id must be numeric")
        man, objs = load_generated(o.generated)
        keys = select(man, objs, o.rules)
        plan, skipped = [], []
        for k in keys:
            b, why = materialize(k, objs[k], scope_kind, scope_id, o.copy, o.pilot_host)
            if b is None:
                skipped.append((k, why))
            else:
                plan.append((k, b))
        for s in man.get("skipped", []):
            log("SKIPPED at generation %s: %s" % (s["rule"], s["reason"]))
        for k, why in skipped:
            log("SKIPPED %s: %s" % (k, why))
        for k, b in plan:
            d = b["data"]
            log("PLAN %-15s %-11s %-6s %s:%s len=%s  %s" % (
                k, d["queryType"], d["severity"], scope_kind, scope_id, "/".join(str(len(q)) for q in queries(d)),
                d["name"]))
        if any("__AIA_WEBROOT_" in q or "__AIA_INTERNAL_PREFIX_" in q for _k, b in plan for q in queries(b["data"])):
            log("note: placeholders (__AIA_WEBROOT_n__, __aia_allow_host_n__, ...) are left as shipped: they match "
                "nothing. Fill them in aia_star_rules.md and regenerate if you need them.")
        if not o.pilot_host:
            log("note: no --pilot-host: every rule fires for every matching endpoint in the scope")
        if not o.apply:
            if o.write_payloads:
                os.makedirs(o.write_payloads, exist_ok=True)
                for k, b in plan:
                    with open(os.path.join(o.write_payloads, k + ".json"), "w", encoding="utf-8") as fh:
                        json.dump(b, fh, indent=1, ensure_ascii=False)
                log("wrote %d request bodies to %s" % (len(plan), o.write_payloads))
            log("dry-run: nothing sent (token not used, no network). Re-run with --console ... --apply to create "
                "%d rule(s) as Draft." % len(plan))
            return 0
        if not plan:
            raise Refused("nothing to create")
        c = client()
        do_apply(c, c.record, plan, scope_kind, scope_id, log)
        return 0
    except Refused as e:
        log("REFUSED: %s" % e)
        return 1
    except Exception as e:                          # noqa: BLE001 - every path is redacted, never a raw traceback
        log("ERROR: %s: %s" % (type(e).__name__, redact(str(e), 300)))     # redact the full text, then cut
        return 1


if __name__ == "__main__":
    sys.exit(main())
