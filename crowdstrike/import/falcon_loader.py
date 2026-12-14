#!/usr/bin/env python3
"""falcon_loader.py - load the generated AIA custom IOA rule groups into a Falcon tenant, SAFELY. Standard library only;
run with `python3 -I`.

    python3 -I falcon_loader.py                            # DRY RUN (default): offline, prints what it would create
    python3 -I falcon_loader.py --cloud us-1 --preflight   # read-only: token, rule-type check, name collisions
    python3 -I falcon_loader.py --cloud us-1 --apply       # create the rule groups + rules (disabled, Detect)
    python3 -I falcon_loader.py --cloud us-1 --list        # groups this tool created (creation record + live check)
    python3 -I falcon_loader.py --cloud us-1 --delete      # what --delete --apply WOULD remove (read-only)
    python3 -I falcon_loader.py --cloud us-1 --delete --apply
    python3 -I falcon_loader.py --selftest                 # fake transport + temporary record, no network

Credentials: environment only - FALCON_CLIENT_ID, FALCON_CLIENT_SECRET (optional FALCON_MEMBER_CID for a child CID).
No option or file takes them. API client scope: Custom IOA rules read + write; Prevention policies read; Sensor download read (tenant CID, [ASSUMPTION]).

Safety model (README.md "Safety model"):
  * Ownership = the local append-only CREATION RECORD (--record, default ~/.aia-falcon-loader/created.jsonl, mode
    0600, owner only, never inside a git repository or the pack). A group / rule id is recorded right after a create
    returned it, bound to cloud + member CID + group name + body hash. Delete and rollback need a record entry; the
    description marker is a secondary check only. No record entry, or a record we cannot read safely = refuse.
  * Every mutation is preceded by a read-back BY ID: exact id, our name, marker, record entry, body hash, enabled is
    False (exactly), and the exact rule set (each rule recorded, Detect, enabled is False). Unknown = refuse.
  * Response schemas are validated: `resources` present and a list, pagination complete (total known and reached),
    policy attachment lists explicit per policy, group rule lists explicit. Missing / null / malformed = refuse.
  * Only a fixed (method, path) allowlist can be sent (no PATCH / PUT: nothing can be enabled, attached or edited);
    every rule body must carry the tenant-verified Detect disposition and no `enabled` field.
  * Output: only our own names, strictly validated ids and our own messages; every printed line and exception goes
    through one redaction function (client id, secret, token, Authorization values). Server text is never printed.
  * Fixed https base URL per cloud, certificate verification, 30 s timeout, redirects refused, no env proxy.
Every API shape is [ASSUMPTION] until a first district run (README.md); --preflight checks the rule-type ids, the
Detect disposition id and the field names against the tenant before anything is created.
"""
import argparse
import base64
import glob
import hashlib
import io
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import redirect_stdout

VERSION = "v0.1.2-test"
HERE = os.path.dirname(os.path.abspath(__file__))
PACK = os.path.dirname(os.path.dirname(HERE))
CLOUDS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}
TIMEOUT = 30
PAGE = 500
MAX_PAGES = 40
NAME_PREFIX = "AIA-"
ENV_ID, ENV_SECRET, ENV_CID = "FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_MEMBER_CID"
DEFAULT_RECORD = os.path.join(os.path.expanduser("~"), ".aia-falcon-loader", "created.jsonl")
GROUP_ID_RE = re.compile(r"^[0-9a-f]{32}$")       # [ASSUMPTION] Falcon custom IOA rule group / policy ids: 32 hex
RULE_ID_RE = re.compile(r"^[0-9]{1,20}$")         # [ASSUMPTION] custom IOA rule instance ids: numeric strings
CID_RE = re.compile(r"^[0-9a-fA-F]{32}(-[0-9a-fA-F]{2})?$")

P_TOKEN, P_REVOKE = "/oauth2/token", "/oauth2/revoke"
P_GROUP_Q, P_GROUP_E = "/ioarules/queries/rule-groups/v1", "/ioarules/entities/rule-groups/v1"
P_RULE_E = "/ioarules/entities/rules/v1"
P_TYPE_E = "/ioarules/entities/rule-types/v1"
P_PREV_C = "/policy/combined/prevention/v1"
P_CCID = "/sensors/queries/installers/ccid/v1"       # [ASSUMPTION] returns the authenticated tenant's CID (+ checksum)
TENANT_RE = re.compile(r"^[0-9a-f]{32}$")
ALLOWED = {("POST", P_TOKEN), ("POST", P_REVOKE), ("GET", P_GROUP_Q), ("GET", P_GROUP_E), ("GET", P_TYPE_E),
           ("POST", P_GROUP_E), ("POST", P_RULE_E), ("DELETE", P_GROUP_E), ("GET", P_PREV_C), ("GET", P_CCID)}


class LoaderError(Exception):
    pass


class Refused(LoaderError):
    pass


# ---------------------------------------------------------------------------------------------------------------------
# redaction + output: the ONE path for everything printed
# ---------------------------------------------------------------------------------------------------------------------
AUTH_RE = re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic)?\s*|bearer\s+|basic\s+)[^\s\"',;]+")


class Redactor:
    def __init__(self):
        self.secrets = set()

    def add(self, s):
        if s:
            self.secrets.add(s)

    def __call__(self, x, limit=2000):
        s = x if isinstance(x, str) else str(x)
        for sec in sorted(self.secrets, key=len, reverse=True):
            s = s.replace(sec, "***")
        s = AUTH_RE.sub(lambda m: m.group(1) + "***", s)
        return s if len(s) <= limit else s[:limit] + "...(cut)"


REDACT = Redactor()


def say(msg):
    print(REDACT(msg))


def vid(x, rx=GROUP_ID_RE):
    """A response id is printed / used only when it has the strict format."""
    return x if isinstance(x, str) and rx.match(x) else None


# ---------------------------------------------------------------------------------------------------------------------
# creation record
# ---------------------------------------------------------------------------------------------------------------------
def _in_git_repo(path):
    d = os.path.dirname(path)
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            return True
        nd = os.path.dirname(d)
        if nd == d:
            return False
        d = nd


def body_hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def group_proj(g):
    return [g.get("name"), g.get("description"), str(g.get("platform", "")).lower()]


RULE_HASH_KEYS = ("name", "description", "pattern_severity", "ruletype_id", "disposition_id", "field_values")


def rule_proj(r):
    """Full rule body incl. the safety fields (severity, type, disposition, every field include / exclude), or None
    when any of them is missing / malformed (= cannot be verified)."""
    if not isinstance(r, dict) or any(k not in r or r[k] is None for k in RULE_HASH_KEYS):
        return None
    fvs = r["field_values"]
    if not isinstance(fvs, list):
        return None
    norm = []
    for fv in fvs:
        if not isinstance(fv, dict) or not isinstance(fv.get("name"), str) or not isinstance(fv.get("values"), list):
            return None
        vals = []
        for v in fv["values"]:
            if not isinstance(v, dict) or not isinstance(v.get("label"), str) or not isinstance(v.get("value"), str):
                return None
            vals.append([v["label"], v["value"]])
        norm.append([fv["name"], sorted(vals)])
    return [r["name"], r["description"], str(r["pattern_severity"]).lower(), str(r["ruletype_id"]),
            r["disposition_id"], sorted(norm)]


class Record:
    """Local, append-only creation record (JSON lines, 0600, owner only, never in a git repository or the pack).
    The source of ownership: a group / rule may be deleted (or rolled back) only with a 'created' entry for this
    cloud + member CID that no later 'deleted' entry closed."""

    def __init__(self, path):
        self.path = os.path.abspath(os.path.expanduser(path))
        if _in_git_repo(self.path) or self.path.startswith(PACK + os.sep):
            raise Refused("the creation record must live outside any git repository and the pack")

    def _check(self, fd):
        st = os.fstat(fd)
        if st.st_mode & 0o077 or st.st_uid != os.geteuid():
            raise Refused("the creation record must be owned by you with mode 0600")

    def entries(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return []
        except OSError:
            raise Refused("the creation record cannot be opened safely")
        try:
            self._check(fd)
            with os.fdopen(fd, "r", encoding="utf-8") as fh:
                fd = None
                out = []
                for n, ln in enumerate(fh, 1):
                    if ln.strip():
                        try:
                            e = json.loads(ln)
                        except ValueError:
                            raise Refused("creation record line %d is not JSON: fix it by hand" % n)
                        if not isinstance(e, dict):
                            raise Refused("creation record line %d is not an object" % n)
                        out.append(e)
                return out
        finally:
            if fd is not None:
                os.close(fd)

    def append(self, entry):
        d = os.path.dirname(self.path)
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.stat(d)
        if st.st_mode & 0o022 or st.st_uid != os.geteuid():
            raise Refused("the creation record folder must be yours and not group / world writable")
        entry = dict(entry, ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), tool="falcon_loader",
                     version=VERSION)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            self._check(fd)
            os.write(fd, (json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def preflight(self):
        """Fail before any create if the record cannot be read and written safely."""
        self.entries()
        self.append({"event": "run"})

    def owned_entries(self):
        """Group / rule entries; any created / deleted entry without a valid tenant CID (an older record) = refuse."""
        out = []
        for e in self.entries():
            if e.get("kind") in ("group", "rule") and e.get("event") in ("created", "deleted"):
                if not TENANT_RE.match(str(e.get("tenant_cid", ""))):
                    raise Refused("the creation record holds an entry without a tenant CID (older format): it can't "
                                  "prove which tenant it belongs to - use a new --record and clean up by hand")
                out.append(e)
        return out

    def groups(self, cloud, cid):
        """{group_id: created entry} for this cloud + authenticated tenant CID, minus deleted ones."""
        if not cid or not TENANT_RE.match(cid):
            raise Refused("no resolved tenant CID: ownership cannot be established")
        live = {}
        for e in self.owned_entries():
            if e.get("cloud") != cloud or e.get("tenant_cid") != cid or e.get("kind") != "group":
                continue
            gid = vid(e.get("id"))
            if not gid:
                continue
            if e.get("event") == "created":
                live[gid] = e
            elif e.get("event") == "deleted":
                live.pop(gid, None)
        return live

    def rules(self, cloud, cid, gid):
        """{rule_id: created entry} recorded for group gid."""
        out = {}
        if not cid or not TENANT_RE.match(cid):
            raise Refused("no resolved tenant CID: ownership cannot be established")
        for e in self.owned_entries():
            if (e.get("cloud"), e.get("tenant_cid"), e.get("kind"), e.get("event"), e.get("group_id")) == \
                    (cloud, cid, "rule", "created", gid) and vid(e.get("id"), RULE_ID_RE):
                out[e["id"]] = e
        return out


# ---------------------------------------------------------------------------------------------------------------------
# transport + client
# ---------------------------------------------------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused("redirect %d refused (the loader never follows redirects)" % code)


def urllib_transport(method, url, headers, body):
    """Real transport: https only, certificate verification on, no redirects, fixed timeout, no env proxy."""
    if not url.startswith("https://"):
        raise Refused("non-https URL refused")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                         urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            if not r.geturl().startswith("https://"):
                raise Refused("response from a non-https URL refused")
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            raise Refused("redirect %d refused" % e.code)
        return e.code, e.read()
    except (urllib.error.URLError, OSError) as e:      # network failure: a LoaderError, so apply() rolls back
        raise LoaderError("network error on %s %s: %s" % (method, urllib.parse.urlparse(url).path,
                                                          type(e).__name__))


GROUP_POST_KEYS = {"name", "platform", "description", "comment"}
RULE_POST_KEYS = {"name", "description", "comment", "pattern_severity", "ruletype_id", "disposition_id", "field_values"}
FV_KEYS = {"name", "label", "type", "values"}
FV_VALUE_KEYS = {"label", "value"}
SEVERITY_VALUES = {"critical", "high", "medium", "low", "informational"}


def schema_problems(kind, b):
    """Exact allowlist of the POST bodies (keys and types, nested field_values included). [] = acceptable.
    kind: 'group', 'rule' (payload file) or 'rule_post' (payload + rulegroup_id, as sent)."""
    if not isinstance(b, dict):
        return ["%s body is not an object" % kind]
    if kind == "group":
        if set(b) != GROUP_POST_KEYS:
            return ["group keys must be exactly %s" % sorted(GROUP_POST_KEYS)]
        return ["group %s must be a string" % k for k in sorted(b) if not isinstance(b[k], str)]
    keys = RULE_POST_KEYS | ({"rulegroup_id"} if kind == "rule_post" else set())
    if set(b) != keys:
        return ["rule keys must be exactly %s" % sorted(keys)]
    p = ["rule %s must be a string" % k for k in ("name", "description", "comment", "pattern_severity", "ruletype_id")
         if not isinstance(b[k], str)]
    if kind == "rule_post" and not vid(b["rulegroup_id"]):
        p.append("rulegroup_id is not a valid group id")
    if b.get("pattern_severity") not in SEVERITY_VALUES:
        p.append("pattern_severity not allowed")
    if not isinstance(b["ruletype_id"], str) or not b["ruletype_id"].isdigit():
        p.append("ruletype_id must be a numeric string")
    if not isinstance(b["disposition_id"], int) or isinstance(b["disposition_id"], bool):
        p.append("disposition_id must be an integer")
    fvs = b["field_values"]
    if not isinstance(fvs, list) or not fvs:
        return p + ["field_values must be a non-empty list"]
    for fv in fvs:
        if not isinstance(fv, dict) or set(fv) != FV_KEYS:
            p.append("a field_values entry must have exactly %s" % sorted(FV_KEYS))
            continue
        if not isinstance(fv["name"], str) or not re.match(r"^[A-Za-z]+$", fv["name"]) \
                or not isinstance(fv["label"], str) or fv["type"] != "excludable" \
                or not isinstance(fv["values"], list) or not fv["values"]:
            p.append("a field_values entry has a bad name / label / type / values")
            continue
        labels = []
        for v in fv["values"]:
            if not isinstance(v, dict) or set(v) != FV_VALUE_KEYS or v.get("label") not in ("include", "exclude") \
                    or not isinstance(v.get("value"), str):
                p.append("a field value must be exactly {label: include|exclude, value: string}")
            else:
                labels.append(v["label"])
        if labels.count("include") != 1 or labels.count("exclude") > 1:
            p.append("a field needs exactly one include and at most one exclude")
    return p


def _strings(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for k, v in o.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from _strings(v)


def res_list(doc, what):
    """`resources` must be present and a list."""
    if not isinstance(doc, dict) or not isinstance(doc.get("resources"), list):
        raise Refused("%s: response has no 'resources' list (unknown = refuse)" % what)
    return doc["resources"]


def page_total(doc, what):
    t = (((doc.get("meta") or {}).get("pagination") or {}).get("total")) if isinstance(doc, dict) else None
    if not isinstance(t, int) or isinstance(t, bool) or t < 0:
        raise Refused("%s: pagination total missing or malformed (cannot prove the listing is complete)" % what)
    return t


class Client:
    def __init__(self, cloud, transport, client_id, secret, member_cid=None):
        if cloud not in CLOUDS:
            raise Refused("cloud must be one of %s" % ", ".join(sorted(CLOUDS)))
        self.cloud, self.base, self.t = cloud, CLOUDS[cloud], transport
        self._id, self._secret, self._cid = client_id, secret, member_cid
        self._token = None
        self.detect_id = None
        self.tenant = None          # the authenticated tenant CID (resolve_tenant), 32 lower-case hex
        for s in (client_id, secret):
            REDACT.add(s)

    def guard(self, method, path, body_obj):
        if (method, path) not in ALLOWED:
            raise Refused("request %s %s is not on the loader's allowlist" % (method, path))
        if body_obj is None:
            return
        if re.search(r"\"enabled\"\s*:", json.dumps(body_obj)):
            raise Refused("payload carries an 'enabled' field: the loader never enables anything")
        if path == P_GROUP_E and method == "POST":
            if not str(body_obj.get("name", "")).startswith(NAME_PREFIX):
                raise Refused("rule group name must start with %s" % NAME_PREFIX)
            if schema_problems("group", body_obj):
                raise Refused("rule group body: %s" % "; ".join(schema_problems("group", body_obj)))
        if path == P_RULE_E and method == "POST":
            if schema_problems("rule_post", body_obj):
                raise Refused("rule body: %s" % "; ".join(schema_problems("rule_post", body_obj)))
            if not str(body_obj.get("name", "")).startswith(NAME_PREFIX):
                raise Refused("rule name must start with %s" % NAME_PREFIX)
            if self.detect_id is None or body_obj.get("disposition_id") != self.detect_id:
                raise Refused("rule disposition is not the verified Detect id")
            if not vid(body_obj.get("rulegroup_id")):
                raise Refused("rule body names no valid rule group id")

    def call(self, method, path, query=None, body_obj=None, form=None):
        self.guard(method, path, body_obj)
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        headers = {"Accept": "application/json", "User-Agent": "aia-falcon-loader/1"}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body_obj is not None:
            data = json.dumps(body_obj).encode()
            headers["Content-Type"] = "application/json"
        if path == P_REVOKE:
            headers["Authorization"] = "Basic " + base64.b64encode(("%s:%s" % (self._id, self._secret)).encode()).decode()
        elif path != P_TOKEN:
            if not self._token:
                raise LoaderError("not authenticated")
            headers["Authorization"] = "Bearer " + self._token
        if "Authorization" in headers:
            REDACT.add(headers["Authorization"].split(" ", 1)[1])
        status, raw = self.t(method, url, headers, data)
        try:
            doc = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError, AttributeError):
            doc = None
        if not isinstance(status, int) or status >= 300 or status < 200:
            codes = []
            if isinstance(doc, dict) and isinstance(doc.get("errors"), list):
                codes = [e.get("code") for e in doc["errors"] if isinstance(e, dict) and isinstance(e.get("code"), int)]
            raise LoaderError("%s %s -> HTTP %s%s" % (method, path, status if isinstance(status, int) else "?",
                                                      (" (codes %s)" % codes) if codes else ""))
        if not isinstance(doc, dict):
            raise Refused("%s %s: response is not a JSON object" % (method, path))
        # every response, 2xx included: a non-empty or malformed `errors` = refused before any data is used.
        # [ASSUMPTION] Falcon usually sends `errors: []`; as that is not certain for every endpoint (e.g. the token
        # endpoint), a MISSING or null `errors` is accepted - only present-and-not-a-list or non-empty is an error.
        errs = doc.get("errors")
        if errs is not None and (not isinstance(errs, list) or errs):
            codes = [e.get("code") for e in errs if isinstance(e, dict) and isinstance(e.get("code"), int)] \
                if isinstance(errs, list) else []
            raise Refused("%s %s: HTTP %d with a non-empty or malformed errors field%s - response not used"
                          % (method, path, status, (" (codes %s)" % codes) if codes else ""))
        if path != P_TOKEN:
            self.untainted(doc, "%s %s" % (method, path))
        return doc

    def credentials(self):
        b = base64.b64encode(("%s:%s" % (self._id, self._secret)).encode()).decode()
        return [x for x in (self._id, self._secret, self._token, b) if x]

    def untainted(self, obj, what):
        """Stop (never record, never continue with a redacted copy) when any value of a response - ids and names
        included - contains a registered credential or the token."""
        creds = self.credentials()
        for v in _strings(obj):
            if any(cr in v for cr in creds):
                raise Refused("%s: the response contains a registered credential or token - stopped, nothing "
                              "derived from it is recorded or used" % what)

    def login(self):
        form = {"client_id": self._id, "client_secret": self._secret}
        if self._cid:
            form["member_cid"] = self._cid
        doc = self.call("POST", P_TOKEN, form=form)
        tok = doc.get("access_token")
        if not isinstance(tok, str) or not tok:
            raise LoaderError("no access token in the token response")
        REDACT.add(tok)
        self._token = tok

    def resolve_tenant(self):
        """The authenticated tenant's CID from the API [ASSUMPTION: endpoint and '<cid>-<checksum>' format]. With
        FALCON_MEMBER_CID it must be that child CID. Unresolvable = Refused (no apply / delete / list)."""
        res = res_list(self.call("GET", P_CCID), "tenant CID read")
        if len(res) != 1 or not isinstance(res[0], str) or not CID_RE.match(res[0]):
            raise Refused("the authenticated tenant CID could not be resolved: apply / delete refused")
        t = res[0][:32].lower()
        if self._cid and self._cid[:32].lower() != t:
            raise Refused("the token's tenant is not FALCON_MEMBER_CID: refused")
        self.tenant = t
        return t

    def logout(self):
        if self._token:
            try:
                self.call("POST", P_REVOKE, form={"token": self._token})
            except LoaderError:
                pass
            self._token = None


# ---------------------------------------------------------------------------------------------------------------------
# payloads
# ---------------------------------------------------------------------------------------------------------------------
def load_payloads(pdir):
    out = []
    for p in sorted(glob.glob(os.path.join(pdir, "*.json"))):
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        meta = d.get("_aia") or {}
        g, rules = d.get("rule_group"), d.get("rules")
        if not isinstance(g, dict) or not isinstance(rules, list) or not meta.get("marker"):
            raise Refused("%s: not a generated AIA payload" % os.path.basename(p))
        if not str(g.get("name", "")).startswith(NAME_PREFIX) or meta["marker"] not in g.get("description", ""):
            raise Refused("%s: group must be named %s... and carry the marker" % (os.path.basename(p), NAME_PREFIX))
        sp = schema_problems("group", g) + [x for r in rules for x in schema_problems("rule", r)]
        if sp:
            raise Refused("%s: payload outside the allowed schema: %s" % (os.path.basename(p), "; ".join(sorted(set(sp)))))
        names = [r.get("name") for r in rules]
        if len(set(names)) != len(names):
            raise Refused("%s: duplicate rule names" % os.path.basename(p))
        for r in rules:
            if not str(r.get("name", "")).startswith(NAME_PREFIX) or "enabled" in r:
                raise Refused("%s: a rule is not acceptable (name / enabled)" % os.path.basename(p))
            if r.get("disposition_id") != meta.get("detect_disposition_id"):
                raise Refused("%s: rule %s is not Detect" % (os.path.basename(p), r.get("name")))
        out.append({"file": os.path.basename(p), "meta": meta, "group": g, "rules": rules})
    if not out:
        raise Refused("no payload files in the payload folder")
    names = [pl["group"]["name"] for pl in out]
    if len(set(n.lower() for n in names)) != len(names):
        raise Refused("duplicate rule group names in the payloads")
    return out


def dry_run(payloads):
    for pl in payloads:
        say("WOULD CREATE rule group %s (platform %s, DISABLED, attached to no prevention policy)"
            % (pl["group"]["name"], pl["group"]["platform"]))
        for r in pl["rules"]:
            say("  WOULD ADD rule %s [%s, ruletype %s, disposition %s = Detect]"
                % (r["name"], r["pattern_severity"], r["ruletype_id"], r["disposition_id"]))
    say("DRY RUN: nothing sent (no network). --preflight checks the tenant read-only; --apply creates.")


# ---------------------------------------------------------------------------------------------------------------------
# reads with schema validation
# ---------------------------------------------------------------------------------------------------------------------
def paged(c, path, what, item_id):
    """Strict pagination: total present and constant, every page advances the offset, every item has a valid,
    unique id across all pages, and the final count equals total. Any doubt = Refused."""
    items, seen, off, total = [], set(), 0, None
    for _ in range(MAX_PAGES):
        doc = c.call("GET", path, query={"limit": PAGE, "offset": off})
        page = res_list(doc, what)
        t = page_total(doc, what)
        if total is not None and t != total:
            raise Refused("%s: total changed between pages" % what)
        total = t
        for x in page:
            xid = item_id(x)
            if not xid:
                raise Refused("%s: an item without a valid id" % what)
            if xid in seen:
                raise Refused("%s: duplicate id across pages" % what)
            seen.add(xid)
            items.append(x)
        if off + len(page) == total:
            return items
        if not page or off + len(page) > total:
            raise Refused("%s: pagination does not advance to / matches not its total" % what)
        off += len(page)
    raise Refused("%s: too many pages to read safely" % what)


def all_group_ids(c):
    return paged(c, P_GROUP_Q, "rule-group query", lambda x: vid(x))


def read_groups(c, ids):
    """Exactly one valid group object per requested id: no missing, duplicate, unexpected or malformed entry."""
    out = []
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        res = res_list(c.call("GET", P_GROUP_E, query={"ids": chunk}), "rule-group read")
        got = [g.get("id") if isinstance(g, dict) else None for g in res]
        if len(res) != len(chunk) or sorted(x for x in got if isinstance(x, str)) != sorted(chunk) \
                or len(set(got)) != len(got) or not all(vid(x) for x in got) \
                or not all(isinstance(g.get("name"), str) for g in res):
            raise Refused("rule-group read: not exactly one valid group per requested id (missing, duplicate, "
                          "unexpected or malformed entry)")
        out += res
    return out


def all_groups(c):
    return read_groups(c, all_group_ids(c))


def verify_rule_types(c, payloads):
    """Check the assumed ruletype ids, the Detect disposition id and the field names against the tenant."""
    meta = payloads[0]["meta"]
    want = {}
    for pl in payloads:
        for r in pl["rules"]:
            want.setdefault(r["ruletype_id"], set()).update(fv["name"] for fv in r["field_values"])
    detect = meta.get("detect_disposition_id")
    names = {v: k for k, v in meta.get("rule_types", {}).items()}
    res = res_list(c.call("GET", P_TYPE_E, query={"ids": sorted(want)}), "rule-type read")
    types = {t.get("id"): t for t in res if isinstance(t, dict)}
    probs = []
    for tid, fields in sorted(want.items()):
        t = types.get(tid)
        if not t:
            probs.append("rule type %s not returned by the tenant" % tid)
            continue
        if str(t.get("name", "")).lower() != names.get(tid, "").lower():
            probs.append("rule type %s is not %s in the tenant" % (tid, names.get(tid)))
        dm = t.get("disposition_map")
        if not isinstance(dm, list):
            probs.append("rule type %s: no disposition map" % tid)
            continue
        ids, bad, hits = [], False, []
        for d in dm:
            lab = d.get("label") if isinstance(d, dict) else None
            if not isinstance(d, dict) or not isinstance(d.get("id"), int) or isinstance(d.get("id"), bool) \
                    or not isinstance(lab, str) or not lab.strip():
                bad = True
                continue
            ids.append(d["id"])
            if d["id"] == detect:
                hits.append(lab.strip().lower())
        if bad:
            probs.append("rule type %s: a malformed disposition-map entry" % tid)
        if len(set(ids)) != len(ids):
            probs.append("rule type %s: duplicate disposition ids" % tid)
        if hits != ["detect"]:
            probs.append("rule type %s: disposition %s is not exactly one entry labelled Detect" % (tid, detect))
        tf = t.get("fields")
        tfields = {f.get("name") for f in tf if isinstance(f, dict)} if isinstance(tf, list) else set()
        missing = sorted(fields - tfields)
        if missing:
            probs.append("rule type %s: our field name(s) unknown to the tenant: %s" % (tid, ", ".join(missing)))
    if probs:
        raise Refused("rule-type check failed (nothing created):\n  " + "\n  ".join(probs))
    c.detect_id = detect


def collisions(groups, payloads):
    want = {pl["group"]["name"].lower(): pl["group"]["name"] for pl in payloads}
    return sorted({want[str(g.get("name", "")).lower()] for g in groups if str(g.get("name", "")).lower() in want})


def verify_group(c, rec, gid, pl, rule_ids=None, require_disabled=True, detect=None, expect_names=None,
                 pending=None, check_rule_records=True):
    """Read group gid back BY ID and verify it is the group we created. Returns the live group or raises Refused.
    rule_ids: the rule ids that may be in it (created this run, or recorded); every live rule must be one of them,
    named AIA-, enabled exactly false (unless require_disabled is False: identity-only check for a rollback) and (if
    detect is given) Detect. expect_names: exact rule-name set required. pending: the group entry about to be
    recorded (used instead of the record for the identity read-back that precedes recording). check_rule_records:
    every live rule must match its own creation-record entry (name, full body hash incl. safety fields, Detect);
    False only for a rollback of this run's own new group."""
    if not vid(gid):
        raise Refused("rule group id has an unexpected format: not acted on")
    res = res_list(c.call("GET", P_GROUP_E, query={"ids": [gid]}), "rule-group read-back")
    if len(res) != 1 or not isinstance(res[0], dict):
        raise Refused("rule group %s: read-back did not return exactly one group" % gid)
    g = res[0]
    name = pl["group"]["name"]
    probs = []
    if g.get("id") != gid:
        probs.append("read-back id differs")
    if g.get("name") != name:
        probs.append("name is not %s" % name)
    if pl["meta"]["marker"] not in str(g.get("description", "")):
        probs.append("marker missing")
    entry = pending if pending is not None else rec.groups(c.cloud, c.tenant).get(gid)
    if not entry or entry.get("name") != name:
        probs.append("no creation-record entry for this cloud / member CID / name")
    elif entry.get("body_hash") != body_hash(group_proj(g)):
        probs.append("body hash differs from the creation record (edited since creation)")
    if require_disabled and g.get("enabled") is not False:
        probs.append("enabled is not exactly false")
    if not isinstance(g.get("enabled"), bool):
        probs.append("enabled missing or not boolean (state uncertain)")
    rules = g.get("rules")
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        probs.append("rule list missing or malformed")
    else:
        recorded = rec.rules(c.cloud, c.tenant, gid)
        allowed = rule_ids if rule_ids is not None else set(recorded)
        for r in rules:
            rid = vid(r.get("instance_id"), RULE_ID_RE)
            if not rid or rid not in allowed:
                probs.append("holds a rule not created by this tool (or with an unreadable id)")
                continue
            if check_rule_records:
                re_ = recorded.get(rid)
                live = rule_proj(r)
                if not re_:
                    probs.append("rule %s: no creation-record entry" % rid)
                elif live is None:
                    probs.append("rule %s: a body / safety field is missing or malformed (cannot verify)" % rid)
                elif r.get("name") != re_.get("name") or body_hash(live) != re_.get("body_hash"):
                    probs.append("rule %s: name or body (incl. safety fields) differs from the creation record" % rid)
            if not str(r.get("name", "")).startswith(NAME_PREFIX):
                probs.append("rule %s: name does not start with %s" % (rid, NAME_PREFIX))
            if require_disabled and r.get("enabled") is not False:
                probs.append("rule %s: enabled is not exactly false" % rid)
            if not isinstance(r.get("enabled"), bool):
                probs.append("rule %s: enabled missing or not boolean (state uncertain)" % rid)
            if detect is not None and r.get("disposition_id") != detect:
                probs.append("rule %s: not Detect" % rid)
        if expect_names is not None and sorted(str(r.get("name")) for r in rules) != sorted(expect_names):
            probs.append("rule set differs from what this run added")
    if probs:
        raise Refused("rule group %s (%s) not verified: %s" % (gid, name, "; ".join(sorted(set(probs)))))
    return g


# ---------------------------------------------------------------------------------------------------------------------
# apply / list / delete
# ---------------------------------------------------------------------------------------------------------------------
def apply(c, rec, payloads):
    rec.preflight()
    verify_rule_types(c, payloads)
    col = collisions(all_groups(c), payloads)
    if col:
        raise Refused("a rule group with the same name already exists: %s. Nothing created. Remove or rename it "
                      "yourself, or use --delete if this tool created it." % ", ".join(col))
    cid = c.tenant
    created = []          # [(gid, payload, {rule ids created this run}, pre-POST snapshot)]: new, verified, recorded
    try:
        for pl in payloads:
            name = pl["group"]["name"]
            snapshot = set(all_group_ids(c))              # strict, complete: every group id that existed before
            res = res_list(c.call("POST", P_GROUP_E, body_obj=pl["group"]), "rule-group create")
            gid = vid(res[0].get("id")) if len(res) == 1 and isinstance(res[0], dict) else None
            base = {"kind": "group", "cloud": c.cloud, "tenant_cid": cid, "name": name}
            if not gid:
                rec.append(dict(base, event="create_unverified", why="no valid id in the create response"))
                raise Refused("rule group %s: create returned no valid id - it cannot be verified or rolled back "
                              "by this tool; check the console for %s and delete it by hand" % (name, name))
            if gid in snapshot:
                rec.append(dict(base, event="create_unverified", id=gid, why="returned id existed before the POST"))
                raise Refused("rule group %s: the create returned an id that existed before (%s): not recorded, "
                              "not touched, not rolled back" % (name, gid))
            new_same = [g for g in all_groups(c) if g.get("id") not in snapshot and g.get("name") == name]
            if len(new_same) != 1 or new_same[0].get("id") != gid:
                rec.append(dict(base, event="create_unverified", id=gid,
                                why="%d new groups named like ours appeared" % len(new_same)))
                raise Refused("rule group %s: %d new group(s) with our name appeared after the create (concurrent "
                              "writer?): none claimed, none touched - NEEDS A PERSON" % (name, len(new_same)))
            entry = dict(base, event="created", id=gid, body_hash=body_hash(group_proj(pl["group"])))
            try:
                verify_group(c, rec, gid, pl, rule_ids=set(), require_disabled=False, pending=entry)
            except Refused as e:
                rec.append(dict(base, event="create_unverified", id=gid, why="read-back identity failed"))
                raise Refused("rule group %s: read-back identity failed (%s): not recorded, not touched - "
                              "!!! NEEDS A PERSON !!! check %s in the console and remove it by hand" % (name, e, name))
            rec.append(entry)                              # identity established: only now is it ours
            mine = set()
            created.append((gid, pl, mine, snapshot))
            if res[0].get("enabled") is not False or res[0].get("name") != name:
                raise Refused("rule group %s: create response not verified (enabled must be exactly false, "
                              "name must match)" % name)
            verify_group(c, rec, gid, pl, rule_ids=mine)  # recorded, disabled, empty
            say("created rule group %s (id %s, disabled; verified, recorded)" % (name, gid))
            added = []
            for r in pl["rules"]:
                verify_group(c, rec, gid, pl, rule_ids=mine, detect=c.detect_id, expect_names=added)
                rr = res_list(c.call("POST", P_RULE_E, body_obj=dict(r, rulegroup_id=gid)), "rule create")
                x = rr[0] if len(rr) == 1 and isinstance(rr[0], dict) else {}
                rid = vid(x.get("instance_id"), RULE_ID_RE)
                if not rid or rid in mine or x.get("name") != r["name"] or x.get("rulegroup_id") != gid \
                        or x.get("disposition_id") != c.detect_id or x.get("enabled") is not False:
                    raise Refused("rule %s: create response not verified (id, name, group, Detect, enabled exactly "
                                  "false)" % r["name"])
                rule_read_back(c, gid, rid, r, mine)       # in the group, exactly once, our body, Detect, disabled
                mine.add(rid)                              # only now part of this run's verified rule set
                rec.append({"event": "created", "kind": "rule", "cloud": c.cloud, "tenant_cid": cid, "id": rid,
                            "group_id": gid, "name": r["name"], "body_hash": body_hash(rule_proj(r))})
                added.append(r["name"])
                say("  added rule %s (id %s, Detect, disabled)" % (r["name"], rid))
            verify_group(c, rec, gid, pl, rule_ids=mine, detect=c.detect_id,
                         expect_names=[r["name"] for r in pl["rules"]])
    except LoaderError as e:
        say("STOPPED: %s" % e)
        rollback(c, rec, created)
        raise Refused("apply stopped; see above")
    say("APPLIED: %d rule group(s) created DISABLED, Detect only, attached to no prevention policy, verified by "
        "read-back and recorded in the creation record." % len(created))


def rule_read_back(c, gid, rid, sent, mine):
    """The new rule must appear in group gid exactly once with our full body (incl. safety fields), Detect and
    enabled exactly false; every other rule in the group must already be verified-ours (mine)."""
    res = res_list(c.call("GET", P_GROUP_E, query={"ids": [gid]}), "rule read-back")
    if len(res) != 1 or not isinstance(res[0], dict) or res[0].get("id") != gid \
            or not isinstance(res[0].get("rules"), list):
        raise Refused("rule %s: group read-back not exactly one group with an explicit rule list" % sent["name"])
    hits = [r for r in res[0]["rules"] if isinstance(r, dict) and r.get("instance_id") == rid]
    others = [r for r in res[0]["rules"] if not (isinstance(r, dict) and r.get("instance_id") == rid)]
    live = rule_proj(hits[0]) if len(hits) == 1 else None
    if len(hits) != 1 or live is None or body_hash(live) != body_hash(rule_proj(sent)) \
            or hits[0].get("disposition_id") != c.detect_id or hits[0].get("enabled") is not False:
        raise Refused("rule %s: not read back exactly once with our body, Detect and enabled exactly false"
                      % sent["name"])
    if any(not isinstance(r, dict) or vid(r.get("instance_id"), RULE_ID_RE) not in mine for r in others):
        raise Refused("rule %s: the group holds a rule this run did not verify" % sent["name"])


def needs_person(name, gid, why):
    say("!!! NEEDS A PERSON !!! rule group %s (id %s) was created by this run but is NOT rolled back: %s. Check it in "
        "the console (prevention policies, enabled state) and remove it by hand." % (name, gid, why))


def rollback(c, rec, created):
    """Delete ONLY this run's own new groups (not in the pre-POST snapshot, recorded this run, identity verified by
    read-back) that are provably attached to NO prevention policy (explicit, complete policy data). Enabled state
    does not block it: removing our own new enabled, unattached group is the safe direction. Any doubt = stop and
    hand over to a person."""
    if not created:
        return
    try:
        refs = policy_refs(c)
    except LoaderError as e:
        for gid, pl, _m, _s in created:
            needs_person(pl["group"]["name"], gid, "prevention-policy attachment unknown (%s)" % e)
        return
    for gid, pl, mine, snapshot in reversed(created):
        name = pl["group"]["name"]
        if gid in snapshot or gid not in rec.groups(c.cloud, c.tenant):
            needs_person(name, gid, "not provably new and recorded by this run")
            return
        if gid in refs:
            needs_person(name, gid, "attached to prevention policy %s" % ", ".join(refs[gid]))
            return
        try:
            verify_group(c, rec, gid, pl, rule_ids=mine, require_disabled=False, detect=c.detect_id)
            c.call("DELETE", P_GROUP_E, query={"ids": [gid], "comment": "AIA import rollback"})
        except LoaderError as e:
            needs_person(name, gid, "rollback not verified (%s)" % e)
            return
        rec.append({"event": "deleted", "kind": "group", "cloud": c.cloud, "tenant_cid": c.tenant, "id": gid,
                    "name": name, "why": "rollback"})
        say("rolled back rule group %s (id %s)" % (name, gid))


def owned_groups(c, rec, payloads):
    """[(gid, payload)] for live groups with a creation-record entry for this cloud / CID / name (primary) and a
    generated name; plus the number of same-name / marker look-alikes (never acted on)."""
    by_name = {pl["group"]["name"]: pl for pl in payloads}
    markers = {pl["meta"]["marker"] for pl in payloads}
    recorded = rec.groups(c.cloud, c.tenant)
    mine, lookalike = [], 0
    for g in all_groups(c):
        gid, name = vid(g.get("id")), g.get("name")
        if name in by_name and gid in recorded and recorded[gid].get("name") == name:
            mine.append((gid, by_name[name]))
        elif name in by_name or any(m in str(g.get("description", "")) for m in markers):
            lookalike += 1
    return mine, lookalike


def list_owned(c, rec, payloads):
    mine, look = owned_groups(c, rec, payloads)
    for gid, pl in mine:
        try:
            g = verify_group(c, rec, gid, pl, require_disabled=False)
            say("%s  id=%s enabled=%s rules=%d (verified)" % (pl["group"]["name"], gid,
                                                              "false" if g.get("enabled") is False else "NOT-FALSE",
                                                              len(g["rules"])))
        except Refused as e:
            say("%s  id=%s NOT VERIFIED: %s" % (pl["group"]["name"], gid, e))
    say("%d rule group(s) in the creation record for this cloud; %d same-name / marker look-alike(s) not created "
        "by this tool here (never touched)" % (len(mine), look))
    return mine


def policy_refs(c):
    """{group_id: [policy ids]} from every prevention policy. Strict: valid unique policy ids across pages, total
    matched, offsets advancing (paged()), and an explicit ioa_rule_groups list of valid ids on every policy;
    anything else = Refused (attachment unknown)."""
    refs = {}
    for p in paged(c, P_PREV_C, "prevention-policy read", lambda x: vid(x.get("id")) if isinstance(x, dict) else None):
        if not isinstance(p.get("ioa_rule_groups"), list):
            raise Refused("a prevention policy has no explicit ioa_rule_groups list: attachment unknown")
        for g in p["ioa_rule_groups"]:
            gid = g.get("id") if isinstance(g, dict) else g
            if not vid(gid):
                raise Refused("a prevention policy lists a rule group without a valid id: attachment unknown")
            refs.setdefault(gid, []).append(p["id"])
    return refs


def delete(c, rec, payloads, really):
    mine = list_owned(c, rec, payloads)
    if not mine:
        return
    try:
        refs = policy_refs(c)
    except LoaderError as e:
        raise Refused("cannot establish prevention-policy attachment (%s): delete refused (fail closed)" % e)
    for gid, pl in mine:
        name = pl["group"]["name"]
        try:
            verify_group(c, rec, gid, pl, require_disabled=True, detect=c.detect_id)
            if gid in refs:
                raise Refused("assigned to prevention policy %s" % ", ".join(refs[gid]))
        except Refused as e:
            say("REFUSED %s (id %s): %s" % (name, gid, e))
            continue
        if really:
            verify_group(c, rec, gid, pl, require_disabled=True, detect=c.detect_id)   # re-read right before
            c.call("DELETE", P_GROUP_E, query={"ids": [gid], "comment": "AIA import: removed by falcon_loader"})
            rec.append({"event": "deleted", "kind": "group", "cloud": c.cloud, "tenant_cid": c.tenant, "id": gid,
                        "name": name, "why": "--delete"})
            say("deleted %s (id %s)" % (name, gid))
        else:
            say("WOULD DELETE %s (id %s); add --apply to delete" % (name, gid))


def run(o, transport, env):
    for k in (ENV_ID, ENV_SECRET, ENV_CID):     # registered before anything is loaded or printed, in every mode
        REDACT.add(env.get(k))
    payloads = load_payloads(o.payload_dir)
    online = o.preflight or o.list or o.delete or o.apply
    if not online:
        dry_run(payloads)
        return 0
    if o.cloud not in CLOUDS:
        raise Refused("--cloud is required for online modes (%s)" % ", ".join(sorted(CLOUDS)))
    cid, sec, mcid = env.get(ENV_ID), env.get(ENV_SECRET), env.get(ENV_CID) or ""
    if not cid or not sec:
        raise Refused("set %s and %s in the environment (never on the command line)" % (ENV_ID, ENV_SECRET))
    if mcid and not CID_RE.match(mcid):
        raise Refused("%s has an unexpected format" % ENV_CID)
    rec = Record(o.record) if (o.apply or o.list or o.delete) else None
    if rec is not None:
        rec.entries()                         # unreadable / unsafe record = refuse before any network
    c = Client(o.cloud, transport, cid, sec, mcid)
    try:
        c.login()
        if rec is not None:
            c.resolve_tenant()                    # record entries bind to the authenticated tenant
        if o.list:
            list_owned(c, rec, payloads)
        elif o.delete:
            verify_rule_types(c, payloads)       # the tenant's Detect id, for the per-rule check
            delete(c, rec, payloads, o.apply)
        elif o.preflight:
            verify_rule_types(c, payloads)
            col = collisions(all_groups(c), payloads)
            say("PREFLIGHT: rule types, Detect disposition and field names match the tenant; "
                + ("NAME COLLISION: %s (apply would refuse)" % ", ".join(col) if col else "no name collision"))
            if col:
                return 1
        else:
            apply(c, rec, payloads)
    finally:
        c.logout()
    return 0


# ---------------------------------------------------------------------------------------------------------------------
# self-test (fake transport, temporary record)
# ---------------------------------------------------------------------------------------------------------------------
class FakeFalcon:
    SECRET, TOKEN, CID = "s3cr3t-FAKE-value-xyz", "tok-FAKE-abcdef123", "cid-FAKE-0001"

    def __init__(self, payloads, groups=None, detect_label="Detect", group_enabled=False, policies=None,
                 echo_secret=False, rule_enabled=False, drop_total=False, policy_null=False, rule_list_null=False,
                 echo_secret_ok=False, bad_rule_group=False, reuse_id=None, twin=False, readback_rename=False,
                 rule_drop=False, rule_store_kill=False, policy_total=None, policy_ignore_offset=False, read_mode=None,
                 name_taint=False, rule_taint=False, ccid="0123456789abcdef0123456789abcdef-1A", drop_rule_n=None,
                 tamper_rule_1=None, dup_disposition=False, errors_on=None, errors_value=None):
        self.dup_disposition, self.errors_on, self.errors_value = dup_disposition, errors_on, errors_value
        self.ccid, self.drop_rule_n, self.tamper_rule_1 = ccid, drop_rule_n, tamper_rule_1
        self.calls, self.groups, self.n, self.rn = [], list(groups or []), 0, 0
        self.payloads, self.detect_label, self.group_enabled = payloads, detect_label, group_enabled
        self.policies, self.echo_secret, self.rule_enabled = policies or [], echo_secret, rule_enabled
        self.drop_total, self.policy_null, self.rule_list_null = drop_total, policy_null, rule_list_null
        self.echo_secret_ok, self.bad_rule_group = echo_secret_ok, bad_rule_group
        self.reuse_id, self.twin, self.readback_rename = reuse_id, twin, readback_rename
        self.rule_drop, self.rule_store_kill, self.read_mode = rule_drop, rule_store_kill, read_mode
        self.policy_total, self.policy_ignore_offset = policy_total, policy_ignore_offset
        self.name_taint, self.rule_taint = name_taint, rule_taint

    def ok(self, res, total=None):
        meta = {} if self.drop_total else {"pagination": {"total": len(res) if total is None else total}}
        errs = []
        if self.errors_on and self.errors_on == (self.calls[-1][0], self.calls[-1][1]):
            errs = self.errors_value
        return 200, json.dumps({"resources": res, "meta": meta, "errors": errs}).encode()

    def __call__(self, method, url, headers, body):
        u = urllib.parse.urlparse(url)
        q = urllib.parse.parse_qs(u.query)
        self.calls.append((method, u.path, q, body))
        if u.path == P_TOKEN:
            if self.echo_secret:
                return 401, json.dumps({"errors": [{"code": 401, "message": "bad secret %s" % self.SECRET}]}).encode()
            return 201, json.dumps({"access_token": self.TOKEN}).encode()
        if u.path == P_CCID:
            return self.ok([self.ccid] if self.ccid else [])
        if u.path == P_REVOKE:
            return 200, b"{}"
        if u.path == P_TYPE_E:
            meta = self.payloads[0]["meta"]
            names = {v: k for k, v in meta["rule_types"].items()}
            fields = {fv["name"] for pl in self.payloads for r in pl["rules"] for fv in r["field_values"]}
            return 200, json.dumps({"resources": [
                {"id": i, "name": names.get(i, "?"), "fields": [{"name": f} for f in sorted(fields)],
                 "disposition_map": [{"id": 10, "label": "Monitor"},
                                     {"id": meta["detect_disposition_id"], "label": self.detect_label},
                                     {"id": 30, "label": "Kill Process"}]
                 + ([{"id": meta["detect_disposition_id"], "label": "Kill Process"}] if self.dup_disposition else [])}
                for i in q.get("ids", [])]}).encode()
        if u.path == P_GROUP_Q:
            return self.ok([g["id"] for g in self.groups], len(self.groups))
        if u.path == P_GROUP_E and method == "GET":
            out = []
            for g in self.groups:
                if g["id"] in q.get("ids", []):
                    g2 = dict(g)
                    if self.rule_list_null:
                        g2["rules"] = None
                    out.append(g2)
            if self.read_mode and len(q.get("ids", [])) > 1 or self.read_mode == "all":
                if self.read_mode in ("dup", "all") and out:
                    out = out + [out[0]]
                elif self.read_mode == "missing" and out:
                    out = out[1:]
                elif self.read_mode == "extra":
                    out = out + [{"id": "9" * 32, "name": "Unrequested"}]
                elif self.read_mode == "bad" and out:
                    out = [dict(out[0], id=None)] + out[1:]
            return self.ok(out)
        if u.path == P_GROUP_E and method == "POST":
            d = json.loads(body)
            if self.reuse_id:                          # the API "returns" a pre-existing group's id
                return self.ok([dict(d, id=self.reuse_id, enabled=False, rules=[])])
            self.n += 1
            gid = ("%032x" % self.n) if not self.echo_secret_ok else self.SECRET
            g = dict(d, id=gid, enabled=self.group_enabled, rules=[])
            if self.echo_secret_ok:
                g["name"] = d["name"] + " " + self.SECRET
            resp = dict(g)
            if self.name_taint:
                resp["name"] = d["name"] + " " + self.SECRET
            if self.readback_rename:
                g["name"] = d["name"] + "-other"
            self.groups.append(g)
            if self.twin:                              # a concurrent writer creates a same-named group too
                self.groups.append(dict(g, id="%032x" % (900 + self.n)))
            return self.ok([resp])
        if u.path == P_RULE_E and method == "POST":
            d = json.loads(body)
            self.rn += 1
            r = dict(d, instance_id=str(self.rn), enabled=self.rule_enabled,
                     rulegroup_id=d["rulegroup_id"] if not self.bad_rule_group else "f" * 32)
            if self.drop_rule_n == self.rn:            # this rule fails without being stored; rule 1 may be tampered
                for g in self.groups:
                    if g["id"] == d["rulegroup_id"] and g["rules"] and self.tamper_rule_1:
                        g["rules"][0] = dict(g["rules"][0], **self.tamper_rule_1)
                return self.ok([dict(r, instance_id=None)])
            if self.rule_drop:                         # response without an id, nothing stored
                return self.ok([dict(r, instance_id=None)])
            resp = dict(r)
            if self.rule_taint:
                resp["name"] = d["name"] + " " + self.TOKEN
            if self.rule_store_kill:                   # the tenant stored something other than what it answered
                r = dict(r, disposition_id=30)
            for g in self.groups:
                if g["id"] == d["rulegroup_id"]:
                    g["rules"] = g["rules"] + [r]
            return self.ok([resp])
        if u.path == P_GROUP_E and method == "DELETE":
            self.groups = [g for g in self.groups if g["id"] not in q.get("ids", [])]
            return self.ok([])
        if u.path == P_PREV_C:
            pols = [dict(p, ioa_rule_groups=None) for p in self.policies] if self.policy_null else self.policies
            off = 0 if self.policy_ignore_offset else int(q.get("offset", ["0"])[0])
            lim = int(q.get("limit", ["500"])[0])
            return self.ok(pols[off:off + lim], self.policy_total if self.policy_total is not None else len(pols))
        return 404, b'{"errors":[{"code":404,"message":"not found"}]}'

    def mutating(self):
        return [(m, p) for m, p, _q, _b in self.calls if m in ("POST", "DELETE", "PATCH", "PUT")
                and p not in (P_TOKEN, P_REVOKE)]

    def deletes(self):
        return [q["ids"] for m, p, q, _b in self.calls if m == "DELETE"]


def selftest(pdir):
    payloads = load_payloads(pdir)
    pl0 = payloads[0]
    gname, marker = pl0["group"]["name"], pl0["meta"]["marker"]
    detect = pl0["meta"]["detect_disposition_id"]
    env = {ENV_ID: FakeFalcon.CID, ENV_SECRET: FakeFalcon.SECRET}
    tmp = tempfile.mkdtemp(prefix="aia-falcon-selftest-")
    os.chmod(tmp, 0o700)
    results = []
    counter = [0]

    def newrec():
        counter[0] += 1
        return os.path.join(tmp, "r%d" % counter[0], "created.jsonl")

    def go(argv, fake, env_=None, record=None):
        record = record or newrec()
        o = parser().parse_args(argv + ["--payload-dir", pdir, "--record", record])
        buf = io.StringIO()
        with redirect_stdout(buf):
            try:
                rc = run(o, fake, env if env_ is None else env_)
            except LoaderError as e:
                say("error: %s" % e)
                rc = "refused"
        out = buf.getvalue()
        leak = any(s in out for s in (FakeFalcon.SECRET, FakeFalcon.TOKEN, FakeFalcon.CID))
        return rc, out, leak, record

    def ok(label, cond):
        results.append((label, bool(cond)))

    def created_tenant(record):
        """A fake tenant + record holding one group created by an --apply run."""
        f = FakeFalcon(payloads)
        rc, _o, _l, _r = go(["--cloud", "us-1", "--apply"], f, record=record)
        if rc != 0:
            raise AssertionError("baseline apply failed")
        return f

    try:
        f = FakeFalcon(payloads)
        rc, out, leak, _ = go([], f)
        ok("dry run: no request at all, prints the plan", rc == 0 and not f.calls and "WOULD CREATE" in out)
        f = FakeFalcon(payloads)
        rc, out, leak, recp = go(["--cloud", "us-1", "--apply"], f)
        posts = [b for m, p, _q, b in f.calls if m == "POST" and p == P_RULE_E]
        ok("apply: creates the group + every rule, success only after the final read-back",
           rc == 0 and len(posts) == len(pl0["rules"]) and "APPLIED" in out
           and f.calls[-2][:2] == ("GET", P_GROUP_E))
        sent = [b for m, p, _q, b in f.calls if m == "POST" and p in (P_GROUP_E, P_RULE_E)]
        ok("apply: no 'TLP' marking in any group / rule body sent (descriptions included)",
           sent and not any(b"TLP" in b for b in sent))
        ok("apply: every rule sent with the Detect disposition, no 'enabled'",
           all(json.loads(b)["disposition_id"] == detect and "enabled" not in json.loads(b) for b in posts))
        idx = [(m, p) for m, p, _q, _b in f.calls]
        ok("apply: a read-back BY ID immediately precedes every rule create",
           all(idx[i - 1] == ("GET", P_GROUP_E) for i, x in enumerate(idx) if x == ("POST", P_RULE_E)))
        ok("apply: no PATCH / PUT, no prevention-policy call",
           not any(m in ("PATCH", "PUT") or p == P_PREV_C for m, p, _q, _b in f.calls))
        ok("apply: token revoked at the end", f.calls[-1][1] == P_REVOKE)
        ok("apply: no secret / token / client id in the output", not leak)
        st = os.stat(recp)
        ents = Record(recp).entries()
        ok("record: 0600, group + every rule recorded with cloud / CID / name / body hash",
           st.st_mode & 0o777 == 0o600 and sum(1 for e in ents if e.get("event") == "created") == 1 + len(pl0["rules"])
           and all(e.get("cloud") == "us-1" and "body_hash" in e and e.get("tenant_cid") == "0123456789abcdef0123456789abcdef"
                   for e in ents if e.get("event") == "created"))
        with open(recp) as fh:
            rtext = fh.read()
        ok("record: no secret / token in the record file", FakeFalcon.SECRET not in rtext and FakeFalcon.TOKEN not in rtext)
        ok("record: refused inside the pack / a git repository",
           isinstance(_raises(lambda: Record(os.path.join(HERE, "x.jsonl"))), Refused))
        rp = newrec()
        os.makedirs(os.path.dirname(rp), mode=0o700)
        with open(rp, "w") as fh:
            fh.write("{}\n")
        os.chmod(rp, 0o644)
        f = FakeFalcon(payloads)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f, record=rp)
        ok("record: group/world-readable record file = refuse before any request", rc == "refused" and not f.calls)

        f = FakeFalcon(payloads, groups=[{"id": "a" * 32, "name": gname, "description": "hand-built",
                                          "enabled": True, "rules": []}])
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("apply: same-name group (any owner) = refuse, nothing created", rc == "refused" and not f.mutating())
        f = FakeFalcon(payloads, detect_label="Kill Process")
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("apply: disposition id not 'Detect' in the tenant = refuse, nothing created",
           rc == "refused" and not f.mutating())
        f = FakeFalcon(payloads, group_enabled=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("apply: group returned enabled=true -> rolled back (our own group; safe direction), no rule, no success",
           rc == "refused" and f.deletes() == [["%032x" % 1]] and "APPLIED" not in out
           and not any(p == P_RULE_E for _m, p, _q, _b in f.calls))
        f = FakeFalcon(payloads, group_enabled=None)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("apply: group returned enabled=null -> state uncertain: not recorded, not rolled back, NEEDS A PERSON",
           rc == "refused" and not f.deletes() and "APPLIED" not in out and "NEEDS A PERSON" in out
           and not any(p == P_RULE_E for _m, p, _q, _b in f.calls))
        # pass 5, item 1: disposition map validated entry by entry
        f = FakeFalcon(payloads, dup_disposition=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("disposition id labelled both Detect and Kill Process: refused, nothing created",
           rc == "refused" and not f.mutating())
        f = FakeFalcon(payloads, dup_disposition=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--preflight"], f)
        ok("preflight: duplicate disposition ids refused", rc == "refused")
        # pass 5, item 2: errors checked on 2xx responses too
        f = FakeFalcon(payloads, errors_on=("POST", P_RULE_E), errors_value=[{"code": 400, "message": "partial"}])
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("2xx rule create with resources + errors: stop, no further rule POST, no success",
           rc == "refused" and len([1 for _m, p, _q, _b in f.calls if p == P_RULE_E]) == 1 and "APPLIED" not in out)
        f = FakeFalcon(payloads, errors_on=("POST", P_GROUP_E), errors_value=[{"code": 409}])
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("2xx group create with resources + errors: nothing recorded / used, no rule POST, no delete",
           rc == "refused" and not any(p == P_RULE_E for _m, p, _q, _b in f.calls) and not f.deletes())
        f = FakeFalcon(payloads, errors_on=("GET", P_GROUP_Q), errors_value="oops")
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("malformed errors field (not a list): refused, nothing created", rc == "refused" and not f.mutating())
        # pass 4, item 2: rollback checks enabled (present, boolean) and every rule against its record + Detect
        f = FakeFalcon(payloads, drop_rule_n=2)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("rollback control: rule 2 fails unstored, rule 1 intact -> group rolled back",
           rc == "refused" and f.deletes() == [["%032x" % 1]])
        for label, tamper in (("rule 1 enabled=null", {"enabled": None}),
                              ("rule 1 body changed (severity)", {"pattern_severity": "low"}),
                              ("rule 1 disposition changed to Kill", {"disposition_id": 30})):
            f = FakeFalcon(payloads, drop_rule_n=2, tamper_rule_1=tamper)
            rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
            ok("rollback refused, %s: NEEDS A PERSON, no delete" % label,
               rc == "refused" and not f.deletes() and "NEEDS A PERSON" in out)
        # pass 4, item 1: exact POST schemas (payload files refused before any call)
        def payload_case(label, mutate):
            pdx = os.path.join(tmp, "pl-%d" % len(results))
            os.makedirs(pdx)
            d = json.load(open(os.path.join(pdir, pl0["file"]), encoding="utf-8"))
            mutate(d)
            with open(os.path.join(pdx, "p.json"), "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            fx = FakeFalcon(payloads)
            o = parser().parse_args(["--cloud", "us-1", "--apply", "--payload-dir", pdx, "--record", newrec()])
            buf = io.StringIO()
            with redirect_stdout(buf):
                try:
                    rcx = run(o, fx, env)
                except LoaderError:
                    rcx = "refused"
            ok("schema: %s refused with no call made" % label, rcx == "refused" and not fx.calls)
        payload_case("extra rule key 'action'", lambda d: d["rules"][0].update(action="Kill Process"))
        payload_case("extra group key 'prevention_policy_ids'", lambda d: d["rule_group"].update(
            prevention_policy_ids=["d" * 32]))
        payload_case("unknown nested field_values key", lambda d: d["rules"][0]["field_values"][0].update(scope="x"))
        payload_case("unknown nested value key", lambda d: d["rules"][0]["field_values"][0]["values"][0].update(op="x"))
        payload_case("wrong type (disposition_id as string)", lambda d: d["rules"][0].update(disposition_id="20"))
        cg = Client("us-1", FakeFalcon(payloads), "guard-test-client-id", "guard-test-secret")
        cg.detect_id = detect
        rb = dict(pl0["rules"][0], rulegroup_id="a" * 32, action="Kill Process")
        ok("guard: extra key in a rule POST refused at send time",
           isinstance(_raises(lambda: cg.guard("POST", P_RULE_E, rb)), Refused))
        ok("guard: extra key in a group POST refused at send time", isinstance(_raises(lambda: cg.guard(
            "POST", P_GROUP_E, dict(pl0["group"], prevention_policy_ids=[]))), Refused))
        # pass 4, item 3: tenant CID binding
        recp4 = newrec()
        f = created_tenant(recp4)
        f.ccid = "fedcba9876543210fedcba9876543210-2B"
        f.calls = []
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete", "--apply"], f, record=recp4)
        ok("the same record under a different tenant CID: nothing deleted", not f.deletes())
        f = FakeFalcon(payloads, ccid=None)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("tenant CID unresolvable: apply refused, nothing created", rc == "refused" and not f.mutating())
        recp5 = newrec()
        f = created_tenant(recp5)
        f.calls = []
        f.ccid = None
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete", "--apply"], f, record=recp5)
        ok("tenant CID unresolvable: delete refused", rc == "refused" and not f.deletes())
        recp6 = newrec()
        f = created_tenant(recp6)
        old = [dict(e) for e in Record(recp6).entries()]
        for e in old:
            e.pop("tenant_cid", None)
        with open(recp6, "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(e) + "\n" for e in old))
        f.calls = []
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete", "--apply"], f, record=recp6)
        ok("an older record without tenant CIDs is refused", rc == "refused" and not f.deletes())
        f = FakeFalcon(payloads)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f, env_=dict(env, FALCON_MEMBER_CID="f" * 32))
        ok("FALCON_MEMBER_CID differs from the token's tenant: refused, nothing created",
           rc == "refused" and not f.mutating())
        for label, kw in (("enabled=null", {"rule_enabled": None}), ("enabled=true", {"rule_enabled": True}),
                          ("another group id", {"bad_rule_group": True})):
            f = FakeFalcon(payloads, **kw)
            rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
            ok("apply: rule returned %s -> stop; the stored rule is unverified, so NO rollback delete: NEEDS A PERSON"
               % label, rc == "refused" and not f.deletes() and "NEEDS A PERSON" in out and "APPLIED" not in out
               and len([1 for _m, p, _q, _b in f.calls if p == P_RULE_E]) == 1)
        f = FakeFalcon(payloads, echo_secret_ok=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("apply: a SUCCESS response echoing the secret in id + name: refused, nothing from it printed, "
           "no delete of an unverifiable id", rc == "refused" and not leak and not f.deletes())
        f = FakeFalcon(payloads, echo_secret=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--preflight"], f)
        ok("error response echoing the secret: server text never printed", rc == "refused" and not leak)
        ok("redaction: Authorization / bearer / basic values",
           REDACT("Authorization: Bearer abc.def") == "Authorization: Bearer ***"
           and "zzz" not in REDACT("headers {'Authorization': 'Basic zzz'}"))
        f = FakeFalcon(payloads, drop_total=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("apply: listing without a pagination total = refuse, nothing created", rc == "refused" and not f.mutating())
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], FakeFalcon(payloads), env_={})
        ok("no credentials in the environment = refuse", rc == "refused")
        rc, out, leak, _ = go(["--apply"], FakeFalcon(payloads))
        ok("online mode without --cloud = refuse", rc == "refused")
        ok("no command-line option for credentials",
           not any(re.search(r"secret|client|token|password|key", a, re.I) for a in parser()._option_string_actions))

        # list / delete: ownership by the creation record
        recp = newrec()
        f = created_tenant(recp)
        gid = f.groups[0]["id"]
        copied = {"id": "b" * 32, "name": gname, "description": "copied " + marker, "enabled": False, "rules": []}
        alien = {"id": "c" * 32, "name": "Other-Group", "description": marker, "enabled": False, "rules": []}
        f.groups += [copied, alien]
        f.calls = []
        rc, out, leak, _ = go(["--cloud", "us-1", "--list"], f, record=recp)
        ok("list: only the recorded group; marker / name copies counted, never listed",
           ("id=%s" % gid) in out and "b" * 32 not in out and "c" * 32 not in out and "2 same-name" in out
           and not f.mutating())
        f.calls = []
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete", "--apply"], f, record=newrec())
        ok("delete: name + marker without a creation record = nothing deleted (fail closed)", not f.deletes())
        f.calls = []
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete"], f, record=recp)
        ok("delete without --apply: read-only", "WOULD DELETE" in out and not f.mutating())
        f.calls = []
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete", "--apply"], f, record=recp)
        ok("delete --apply: deletes exactly the recorded, verified group (marker copy untouched)",
           f.deletes() == [[gid]] and any(g["id"] == "b" * 32 for g in f.groups))
        ok("delete: recorded as deleted", any(e.get("event") == "deleted" and e.get("id") == gid
                                              for e in Record(recp).entries()))
        recp2 = newrec()
        f2 = created_tenant(recp2)
        f2.calls = []
        go(["--cloud", "us-2", "--delete", "--apply"], f2, record=recp2)
        ok("delete: a record entry for another cloud does not count", not f2.deletes())

        def del_case(label, mutate, record_filter=None, **kw):
            rp2 = newrec()
            f2 = created_tenant(rp2)
            for k, v in kw.items():
                setattr(f2, k, v)
            mutate(f2)
            if record_filter:                  # rewrite the temporary record without some entries
                keep = [e for e in Record(rp2).entries() if record_filter(e)]
                with open(rp2, "w", encoding="utf-8") as fh:
                    fh.write("".join(json.dumps(e) + "\n" for e in keep))
            f2.calls = []
            go(["--cloud", "us-1", "--delete", "--apply"], f2, record=rp2)
            ok("delete refused: %s" % label, not f2.deletes())

        del_case("group assigned to a prevention policy", lambda f2: setattr(
            f2, "policies", [{"id": "d" * 32, "ioa_rule_groups": [{"id": f2.groups[0]["id"]}]}]))
        del_case("policy attachment list null (unknown)", lambda f2: setattr(
            f2, "policies", [{"id": "d" * 32, "ioa_rule_groups": []}]), policy_null=True)
        del_case("policy without ioa_rule_groups (unknown)", lambda f2: setattr(f2, "policies", [{"id": "d" * 32}]))
        del_case("listing without a pagination total", lambda f2: None, drop_total=True)
        del_case("group enabled", lambda f2: f2.groups[0].update(enabled=True))
        del_case("group enabled state missing", lambda f2: f2.groups[0].pop("enabled"))
        del_case("group rule list null", lambda f2: None, rule_list_null=True)
        del_case("a rule added by someone else (not recorded)", lambda f2: f2.groups[0].update(
            rules=f2.groups[0]["rules"] + [{"instance_id": "999", "name": "AIA-x", "enabled": False,
                                            "disposition_id": detect}]))
        del_case("a rule enabled", lambda f2: f2.groups[0]["rules"][0].update(enabled=True))
        del_case("description edited (body hash)", lambda f2: f2.groups[0].update(
            description=f2.groups[0]["description"] + " edited"))

        class PolicyFails(FakeFalcon):
            def __call__(self, method, url, headers, body):
                if urllib.parse.urlparse(url).path == P_PREV_C:
                    self.calls.append((method, P_PREV_C, {}, body))
                    return 403, b'{"errors":[{"code":403,"message":"access denied"}]}'
                return FakeFalcon.__call__(self, method, url, headers, body)
        rp3 = newrec()
        f3 = created_tenant(rp3)
        pf = PolicyFails(payloads, groups=f3.groups)
        rc, out, leak, _ = go(["--cloud", "us-1", "--delete", "--apply"], pf, record=rp3)
        ok("delete: prevention-policy read fails = refuse (fail closed)", rc == "refused" and not pf.deletes())

        # pass 2, item 1: identity established before recording
        other = {"id": "e" * 32, "name": "Other-Group", "description": "x", "enabled": False, "rules": []}
        f = FakeFalcon(payloads, groups=[dict(other)], reuse_id="e" * 32)
        rc, out, leak, rp = go(["--cloud", "us-1", "--apply"], f)
        ents = Record(rp).entries()
        ok("create returned a pre-existing id: create_unverified, not recorded, not touched, not rolled back",
           rc == "refused" and not f.deletes() and not any(p == P_RULE_E for _m, p, _q, _b in f.calls)
           and any(e.get("event") == "create_unverified" and e.get("id") == "e" * 32 for e in ents)
           and not any(e.get("event") == "created" for e in ents))
        f = FakeFalcon(payloads, twin=True)
        rc, out, leak, rp = go(["--cloud", "us-1", "--apply"], f)
        ents = Record(rp).entries()
        ok("two new same-name groups after the create: none claimed, none touched, NEEDS A PERSON",
           rc == "refused" and not f.deletes() and "NEEDS A PERSON" in out
           and not any(e.get("event") == "created" for e in ents))
        f = FakeFalcon(payloads, readback_rename=True)
        rc, out, leak, rp = go(["--cloud", "us-1", "--apply"], f)
        ents = Record(rp).entries()
        ok("read-back identity fails: never recorded as created, not touched",
           rc == "refused" and not f.deletes() and not any(e.get("event") == "created" for e in ents))
        f = FakeFalcon(payloads)
        go(["--cloud", "us-1", "--apply"], f)
        idx = [(m, p) for m, p, _q, _b in f.calls]
        post = idx.index(("POST", P_GROUP_E))
        ok("a complete group snapshot precedes the create and a re-list follows it",
           ("GET", P_GROUP_Q) in idx[:post] and ("GET", P_GROUP_Q) in idx[post + 1:])
        # pass 2, item 2: rollback safety
        f = FakeFalcon(payloads, group_enabled=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        idx = [(m, p) for m, p, _q, _b in f.calls]
        ok("rollback of our new enabled, unattached group: policies read first, then deleted",
           f.deletes() == [["%032x" % 1]] and ("GET", P_PREV_C) in idx[:idx.index(("DELETE", P_GROUP_E))])
        f = FakeFalcon(payloads, group_enabled=True, policies=[{"id": "d" * 32, "ioa_rule_groups": [{"id": "%032x" % 1}]}])
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("rollback refused when the new group is attached to a policy: NEEDS A PERSON with the group name",
           not f.deletes() and "NEEDS A PERSON" in out and gname in out)
        f = FakeFalcon(payloads, group_enabled=True, policies=[{"id": "d" * 32}])
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("rollback refused when policy attachment data is incomplete: NEEDS A PERSON",
           not f.deletes() and "NEEDS A PERSON" in out)
        pf = PolicyFails(payloads, group_enabled=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], pf)
        ok("rollback refused when the policy read fails: NEEDS A PERSON", not pf.deletes() and "NEEDS A PERSON" in out)
        # pass 2, item 3: per-rule comparison with the record on delete
        def fv0(f2):
            return f2.groups[0]["rules"][0]["field_values"][0]["values"][0]
        del_case("a rule's include regex edited (body hash)", lambda f2: fv0(f2).update(value=".*edited"))
        del_case("a rule's severity changed", lambda f2: f2.groups[0]["rules"][0].update(pattern_severity="low"))
        del_case("a rule's disposition changed to Kill", lambda f2: f2.groups[0]["rules"][0].update(disposition_id=30))
        del_case("a rule's field_values missing", lambda f2: f2.groups[0]["rules"][0].pop("field_values"))
        del_case("a rule renamed (still AIA-)", lambda f2: f2.groups[0]["rules"][0].update(name="AIA-renamed"))
        del_case("a rule's record entry missing (rule never verified)", lambda f2: None,
                 record_filter=lambda e: not (e.get("kind") == "rule" and e.get("id") == "1"))
        # pass 3, item 1: a rule id joins the rollback set only after response + read-back verification
        f = FakeFalcon(payloads, rule_drop=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("rule create without an id and nothing stored: group verified clean, rolled back",
           rc == "refused" and f.deletes() == [["%032x" % 1]])
        f = FakeFalcon(payloads, rule_store_kill=True)
        rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
        ok("rule answered Detect but stored as Kill: read-back fails, no delete, NEEDS A PERSON",
           rc == "refused" and not f.deletes() and "NEEDS A PERSON" in out
           and len([1 for _m, p, _q, _b in f.calls if p == P_RULE_E]) == 1)
        # pass 3, item 2: policy pagination
        pol = [{"id": "d" * 32, "ioa_rule_groups": []}, {"id": "c" * 32, "ioa_rule_groups": []}]
        for label, kw in (("duplicate policy ids", {"policies": [pol[0], dict(pol[0])]}),
                          ("an invalid policy id", {"policies": [dict(pol[0], id="p-1")]}),
                          ("total larger than the items", {"policies": pol, "policy_total": 3}),
                          ("total smaller than the items", {"policies": pol, "policy_total": 1}),
                          ("offset ignored (same page again)", {"policies": pol, "policy_total": 4,
                                                                "policy_ignore_offset": True}),
                          ("a group reference without a valid id", {"policies": [dict(pol[0], ioa_rule_groups=[{"id": 7}])]})):
            del_case("policy listing: %s" % label, lambda f2, kw=kw: [setattr(f2, k, v) for k, v in kw.items()])
            f = FakeFalcon(payloads, group_enabled=True, **kw)
            rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
            ok("rollback refused, policy listing: %s (NEEDS A PERSON)" % label,
               not f.deletes() and "NEEDS A PERSON" in out)
        # pass 3, item 3: response values carrying a credential are never recorded / used
        for label, kw, cred in (("group name carries the secret", {"name_taint": True}, FakeFalcon.SECRET),
                                ("rule name carries the token", {"rule_taint": True}, FakeFalcon.TOKEN)):
            f = FakeFalcon(payloads, **kw)
            rc, out, leak, rp = go(["--cloud", "us-1", "--apply"], f)
            ok("%s: stopped, not recorded, not printed" % label, rc == "refused" and not leak
               and cred not in open(rp).read() and "APPLIED" not in out)
        f = FakeFalcon(payloads, name_taint=True)
        rc, out, leak, rp = go(["--cloud", "us-1", "--apply"], f)
        ok("tainted group create: no 'created' entry, no rule sent",
           not any(e.get("event") == "created" for e in Record(rp).entries())
           and not any(p == P_RULE_E for _m, p, _q, _b in f.calls))
        # pass 3, item 4: batch group reads exact
        two = [{"id": "a" * 32, "name": "G1", "description": "", "enabled": False, "rules": []},
               {"id": "b" * 32, "name": "G2", "description": "", "enabled": False, "rules": []}]
        for mode in ("dup", "missing", "extra", "bad"):
            f = FakeFalcon(payloads, groups=[dict(g) for g in two], read_mode=mode)
            rc, out, leak, _ = go(["--cloud", "us-1", "--apply"], f)
            ok("batch group read %s entry: abort before the collision check, nothing created" % mode,
               rc == "refused" and not f.mutating())
        # pass 2, item 4: credentials registered before anything is loaded / printed (dry run included)
        pd2 = os.path.join(tmp, "payloads")
        os.makedirs(pd2)
        d = json.load(open(os.path.join(pdir, pl0["file"]), encoding="utf-8"))
        d["rule_group"]["name"] = "AIA-" + FakeFalcon.SECRET
        d["rules"][0]["name"] = "AIA-x " + FakeFalcon.CID
        with open(os.path.join(pd2, "p.json"), "w", encoding="utf-8") as fh:
            json.dump(d, fh)
        REDACT.secrets.clear()
        o = parser().parse_args(["--payload-dir", pd2, "--record", newrec()])
        buf = io.StringIO()
        with redirect_stdout(buf):
            run(o, FakeFalcon(payloads), env)
        ok("dry run: payload fields carrying the secret / client id are redacted (credentials registered first)",
           "WOULD CREATE" in buf.getvalue() and FakeFalcon.SECRET not in buf.getvalue()
           and FakeFalcon.CID not in buf.getvalue())
        # guard unit checks
        c = Client("us-1", FakeFalcon(payloads), "guard-test-client-id", "guard-test-secret")
        c.detect_id = detect
        r0 = dict(pl0["rules"][0], rulegroup_id="a" * 32)
        refused = lambda fn: isinstance(_raises(fn), Refused)       # noqa: E731
        ok("guard: PATCH refused", refused(lambda: c.guard("PATCH", P_GROUP_E, {"x": 1})))
        ok("guard: unlisted path refused", refused(lambda: c.guard("POST", "/policy/entities/prevention-actions/v1", {})))
        ok("guard: payload with enabled refused", refused(lambda: c.guard("POST", P_RULE_E, dict(r0, enabled=False))))
        ok("guard: Kill disposition refused", refused(lambda: c.guard("POST", P_RULE_E, dict(r0, disposition_id=30))))
        ok("guard: malformed rule group id refused", refused(lambda: c.guard("POST", P_RULE_E, dict(r0, rulegroup_id="x"))))
        ok("guard: non-AIA name refused", refused(lambda: c.guard("POST", P_GROUP_E, {"name": "X", "platform": "w"})))
        ok("client: unknown cloud refused", refused(lambda: Client("http://api.crowdstrike.com", None, "guard-test-client-id", "guard-test-secret")))
        ok("transport: http URL refused",
           refused(lambda: urllib_transport("GET", "http://api.crowdstrike.com/x", {}, None)))

        class _DeadOpener:          # no socket is opened: the opener itself fails like an unreachable host
            def open(self, *_a, **_k):
                raise urllib.error.URLError("unreachable")
        real = urllib.request.build_opener
        urllib.request.build_opener = lambda *a: _DeadOpener()
        try:
            e = _raises(lambda: urllib_transport("GET", CLOUDS["us-1"] + "/x", {}, None))
        finally:
            urllib.request.build_opener = real
        ok("transport: network failure becomes a LoaderError (rollback path)", isinstance(e, LoaderError))
        ok("transport: redirects refused",
           refused(lambda: _NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://x/")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    bad = [l for l, v in results if not v]
    for l, v in results:
        print("%s  %s" % ("ok  " if v else "FAIL", l))
    print("loader selftest: %d/%d passed (fake transport, temporary record, no network)"
          % (len(results) - len(bad), len(results)))
    return 1 if bad else 0


def _raises(fn):
    try:
        fn()
    except Exception as e:      # noqa: BLE001
        return e
    return None


def parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cloud", choices=sorted(CLOUDS))
    ap.add_argument("--payload-dir", default=os.path.join(HERE, "falcon_api"))
    ap.add_argument("--record", default=DEFAULT_RECORD, help="creation record (default %(default)s)")
    m = ap.add_mutually_exclusive_group()
    m.add_argument("--preflight", action="store_true", help="read-only tenant checks")
    m.add_argument("--list", action="store_true", help="list the groups this tool created (read-only)")
    m.add_argument("--delete", action="store_true", help="remove groups this tool created (needs --apply)")
    m.add_argument("--selftest", action="store_true")
    ap.add_argument("--apply", action="store_true", help="actually create (or, with --delete, delete)")
    return ap


def main(argv=None):
    o = parser().parse_args(argv)
    if o.selftest:
        return selftest(o.payload_dir)
    if (o.list or o.preflight) and o.apply:
        say("--list / --preflight are read-only; drop --apply")
        return 2
    try:
        return run(o, urllib_transport, os.environ)
    except LoaderError as e:
        say("error: %s" % e)
        return 1
    except Exception as e:      # noqa: BLE001 - never a raw traceback (it could carry response text)
        say("error: unexpected %s; nothing further sent" % type(e).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
