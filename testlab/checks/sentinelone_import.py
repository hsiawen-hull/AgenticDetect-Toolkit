"""v0.1.2-test easy import, part C: checks for sentinelone/import/ (no network).

run(pack_dir) -> list of problems (empty = pass). Called from run_tests.py (one line). Also runnable alone:
  python3 -I testlab/checks/sentinelone_import.py
1. gen_s1_import --check: generated/ is byte-identical to a fresh generation from aia_star_rules.md (and a mutated
   generated file is detected).
2. Every generated body: Draft, Treat as Threat off, Network Quarantine off, queryLang 2.0, placeholder scope, passes
   the loader's create validator once scoped, and the test lab's own S1QL lint (_s1.lint) agrees on the limits.
3. Loader selftests with a fake transport (dry-run sends nothing; creates only safe bodies; refuses name collisions,
   foreign deletes, unsafe payloads, http / redirect / bad tokens; never leaks the token; disables a rule that comes
   back active).
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

TOKEN = "TESTTOKEN-ab12cd34ef56-not-real"


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeConsole:
    """Minimal STAR rule store behind the loader's transport interface. Records every call.
    omit: fields dropped from every returned rule; post_return_id: the create response names this id instead of the
    new rule's; create_status: status the console gives a new rule; echo_token: every call fails echoing the token."""

    def __init__(self, rules=None, sites=("111",), groups=("222",), create_status="Draft", echo_token=False,
                 omit=(), post_return_id=None, inject_before_listing=None, page=None, twin_on_post=None,
                 ignore_ids_filter=False, readback_cursor=None, mutation="ok", raise_on=None, raise_msg=None,
                 conflict_dup=False, error_body=None, errors_on=None, create_override=None, on_delete=None,
                 readback_override=None):
        self.rules = {str(r["id"]): r for r in (rules or [])}
        self.sites, self.groups = set(sites), set(groups)
        self.calls, self.next_id = [], 900000000000000001
        self.create_status, self.echo_token = create_status, echo_token
        self.omit, self.post_return_id = set(omit), post_return_id
        # inject_before_listing = (n, rule): the rule appears just before the n-th full listing call (1-based), as if
        # someone created it concurrently; page = a replacement for the pagination value (or "MISSING")
        self.inject, self.page, self.listings = inject_before_listing, page, 0
        # twin_on_post: "name" / "marker" = a concurrent writer creates a second new rule with our name / marker at
        # POST time; ignore_ids_filter: read-back by id returns every rule; readback_cursor: read-back pagination
        # cursor; mutation: "ok" | "noop" (2xx, nothing changes) | "affected0" | "badbody"; raise_on: method that
        # makes the transport raise an exception whose message carries the token
        self.twin_on_post, self.ignore_ids, self.readback_cursor = twin_on_post, ignore_ids_filter, readback_cursor
        self.mutation, self.raise_on = mutation, raise_on
        # raise_msg: custom exception text; conflict_dup: the isLegacy=true listing repeats a rule id with different
        # data; error_body: every call answers HTTP 500 with this body
        self.raise_msg, self.conflict_dup, self.error_body = raise_msg, conflict_dup, error_body
        self.create_override, self.on_delete = create_override or {}, on_delete   # console ignores sent fields /
        # hook run on each DELETE (e.g. a person edits another rule in between)
        self.errors_on = errors_on
        self.readback_override = readback_override or {}     # read-back by id only; "__omit__" drops the field   # "list" | "sites" | "readback" | "post": that 2xx response also carries errors
        self._real_request = self.request
        self.request = self._with_errors

    def _with_errors(self, method, path, params=None, body=None):
        status, js = self._real_request(method, path, params, body)
        kind = ("post" if method == "POST" else "sites" if path.endswith("/sites") else
                "readback" if params and params.get("ids") else "list" if path.endswith("/rules") else None)
        if self.errors_on and self.errors_on == kind and isinstance(js, dict):
            js = dict(js, errors=[{"code": 4000010, "detail": "partial result"}])
        return status, js

    def _out(self, r):
        return {k: v for k, v in r.items() if k not in self.omit}

    def request(self, method, path, params=None, body=None):
        self.calls.append((method, path, json.loads(json.dumps(params)) if params else None,
                           json.loads(json.dumps(body)) if body is not None else None))
        if self.echo_token:
            return 401, {"errors": [{"detail": "bad token " + TOKEN}]}
        if self.raise_on == method:
            raise RuntimeError(self.raise_msg or "transport blew up with Authorization: ApiToken " + TOKEN)
        if self.error_body is not None:
            return 500, self.error_body
        if method == "GET" and path.endswith("/sites"):
            return 200, {"data": {"sites": [{"id": s} for s in self.sites if s == params.get("siteIds")]}}
        if method == "GET" and path.endswith("/groups"):
            return 200, {"data": [{"id": g} for g in self.groups if g == params.get("groupIds")]}
        if method == "GET" and path.endswith("/cloud-detection/rules"):
            if not (params and params.get("ids")):
                self.listings += 1
                if self.inject and self.listings == self.inject[0]:
                    self.rules[str(self.inject[1]["id"])] = self.inject[1]
            rs = list(self.rules.values())
            if params and params.get("ids") and not self.ignore_ids:
                rs = [r for r in rs if str(r["id"]) == params["ids"]]
            js = {"data": [self._out(r) for r in rs], "pagination": {"nextCursor": None}}
            if params and params.get("ids") and self.readback_override:
                for x in js["data"]:
                    for k, v in self.readback_override.items():
                        if v == "__omit__":
                            x.pop(k, None)
                        else:
                            x[k] = v
            if self.conflict_dup and params.get("isLegacy") == "true" and rs and \
                    bool(params.get("ids")) == (self.conflict_dup == "readback"):
                js["data"].append(dict(self._out(rs[0]), description="a different copy"))
            if params and params.get("ids") and self.readback_cursor is not None:
                js["pagination"] = {"nextCursor": self.readback_cursor}
            if self.page == "MISSING":
                del js["pagination"]
            elif self.page is not None:
                js["pagination"] = self.page
            return 200, js
        if method == "POST":
            rid = str(self.next_id)
            self.next_id += 1
            r = dict(body["data"], id=rid, status=self.create_status, **body["filter"])
            r.update(self.create_override)
            self.rules[rid] = r
            if self.twin_on_post:
                tid = str(self.next_id)
                self.next_id += 1
                tw = dict(r, id=tid)
                if self.twin_on_post == "marker":
                    tw["name"] = "AIA-zz someone else's rule"
                self.rules[tid] = tw
            if self.post_return_id:
                return 200, {"data": self._out(self.rules[self.post_return_id])}
            return 200, {"data": self._out(r)}
        if method == "DELETE" and self.on_delete:
            self.on_delete(self)
        if method in ("DELETE", "PUT"):
            if self.mutation == "affected0":
                return 200, {"data": {"affected": 0}}
            if self.mutation == "badbody":
                return 200, ["ok"]
            if self.mutation in ("errors", "error", "nonjson"):   # 2xx with an error field / non-JSON body, even
                for i in body["filter"]["ids"]:                     # though the change happened: must not count
                    if method == "DELETE":
                        self.rules.pop(i, None)
                    else:
                        self.rules[i]["status"] = "Disabled"
                return 200, {"errors": {"data": {"affected": 1}, "errors": [{"code": 4000000, "detail": "x"}]},
                             "error": {"error": "failed"},
                             "nonjson": {"_nonjson": True, "_text": "<html>ok</html>"}}[self.mutation]
            if self.mutation == "empty":             # empty body, nothing done: only the read-back can tell
                return 200, None
            if self.mutation == "emptyok":           # empty body, done: the read-back confirms
                for i in body["filter"]["ids"]:
                    if method == "DELETE":
                        self.rules.pop(i, None)
                    else:
                        self.rules[i]["status"] = "Disabled"
                return 200, None
            if self.mutation == "ok":
                for i in body["filter"]["ids"]:
                    if method == "DELETE":
                        self.rules.pop(i, None)
                    else:
                        self.rules[i]["status"] = "Disabled"
            return 200, {"data": {"affected": 1}}
        return 404, {"errors": ["no route"]}


def run(pack_dir):
    """Never raises: an exception in a check is itself a problem."""
    try:
        return _run(pack_dir)
    except Exception as e:      # noqa: BLE001
        return ["sentinelone_import check crashed: %s: %s" % (type(e).__name__, e)]


def _run(pack_dir):
    probs = []
    imp = os.path.join(pack_dir, "sentinelone", "import")
    gen = _load(os.path.join(imp, "gen_s1_import.py"), "aia_gen_s1_import")
    ld = _load(os.path.join(imp, "s1_loader.py"), "aia_s1_loader")
    gdir = os.path.join(imp, "generated")
    md = os.path.join(pack_dir, "sentinelone", "aia_star_rules.md")

    # 1. regenerate-and-compare, plus a mutation
    probs += ["gen --check: " + p for p in gen.check(md, gdir)]
    tmp = tempfile.mkdtemp(prefix="aia_s1imp_")
    try:
        mdir = os.path.join(tmp, "gen")
        shutil.copytree(gdir, mdir)
        p = os.path.join(mdir, "AIA-03.json")
        with open(p, encoding="utf-8") as fh:
            t = fh.read()
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(t.replace('"networkQuarantine": false', '"networkQuarantine": true'))
        if not gen.check(md, mdir):
            probs.append("selftest: gen --check did not detect an edited generated file")
        os.remove(os.path.join(mdir, "AIA-04a.json"))
        open(os.path.join(mdir, "AIA-99.json"), "w").close()
        got = " ".join(gen.check(md, mdir))
        if "AIA-04a.json missing" not in got or "AIA-99.json is not produced" not in got:
            probs.append("selftest: gen --check did not detect a missing / stale file")
        # loader refuses a generated file that no longer matches the manifest
        out = []
        rc = ld.main(["--site-id", "111", "--rules", "AIA-03", "--generated", mdir], env={}, log=out.append)
        if rc == 0 or "does not match manifest" not in "\n".join(out):
            probs.append("selftest: loader accepted a hand-edited generated file")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 2. generated bodies
    try:
        sys.path.insert(0, os.path.join(pack_dir, "testlab", "emulations"))
        s1 = importlib.import_module("_s1")
    except Exception as e:      # noqa: BLE001 - lint cross-check is optional only if the emulation cannot load
        s1 = None
        probs.append("cannot import testlab _s1 for the lint cross-check: %s" % e)
    finally:
        sys.path.pop(0)
    man = json.load(open(os.path.join(gdir, "manifest.json"), encoding="utf-8"))
    if man.get("skipped"):
        probs.append("generator skipped rule(s) in the shipped form: %s" % man["skipped"])
    for row in man["rules"]:
        b = json.load(open(os.path.join(gdir, row["file"]), encoding="utf-8"))
        d = b["data"]
        where = "generated/%s" % row["file"]
        if (d.get("status"), d.get("treatAsThreat"), d.get("networkQuarantine"), d.get("queryLang")) != \
                ("Draft", "UNDEFINED", False, "2.0"):
            probs.append("%s: not Draft / UNDEFINED / false / 2.0" % where)
        if b["filter"] != {"siteIds": [gen.SCOPE_PLACEHOLDER]}:
            probs.append("%s: scope is not the placeholder" % where)
        if not d["name"].startswith(row["rule"].split("-1a")[0].split("-1b")[0].replace("-cap-2", "-cap") + " "):
            probs.append("%s: name does not start with the rule id" % where)
        scoped = json.loads(json.dumps(b))
        scoped["filter"] = {"siteIds": ["111"]}
        try:
            ld.assert_safe_create(scoped)
        except ld.Refused as e:
            probs.append("%s: loader validator refuses it: %s" % (where, e))
        if s1 is not None and d["queryType"] != "scheduled":
            qs = ld.queries(d)
            for q in qs:
                lp = s1.lint(q, s1.SUBQUERY_MAX if d["queryType"] == "correlation" else None)
                if lp:
                    probs.append("%s: testlab lint: %s" % (where, "; ".join(lp)))

    # 3. loader selftests (every scenario uses its own creation record in a private temp folder)
    rtmp = tempfile.mkdtemp(prefix="aia_s1rec_")
    try:
        return probs + _loader_selftests(ld, man, gdir, rtmp)
    finally:
        shutil.rmtree(rtmp, ignore_errors=True)


def _loader_selftests(ld, man, gdir, rtmp):
    probs = []
    counter = [0]

    def newrec():
        counter[0] += 1
        return os.path.join(rtmp, "r%d" % counter[0], "created.jsonl")

    def go(args, console=None, env=None, record=None):
        out = []
        fc = console if console is not None else FakeConsole()
        rec = record or newrec()
        rc = ld.main(args + ["--record", rec], env={"S1_API_TOKEN": TOKEN} if env is None else env,
                     transport_factory=lambda base, tok: fc, log=out.append)
        return rc, "\n".join(out), fc

    def expect(cond, what):
        if not cond:
            probs.append("loader selftest: " + what)

    def posts(fc):
        return [c for c in fc.calls if c[0] == "POST"]

    def mut(fc, m):
        return [c for c in fc.calls if c[0] == m]

    base = ["--console", "https://example-tenant.sentinelone.net"]
    rc, out, fc = go(base + ["--site-id", "111"])
    expect(rc == 0 and not fc.calls and "dry-run" in out, "dry-run must send nothing")
    rc, out, fc = go(["--site-id", "111"], env={})
    expect(rc == 0 and not fc.calls, "dry-run must not need a token")

    rec_all = newrec()
    rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "all"], record=rec_all)
    expect(rc == 0 and len(posts(fc)) == len(man["rules"]), "apply all should create every rule (rc=%s, %d posts): %s"
           % (rc, len(posts(fc)), out[-300:]))
    for _m, _p, _q, body in posts(fc):
        dd = body["data"]
        expect(dd["status"] == "Draft" and dd["treatAsThreat"] == "UNDEFINED" and dd["networkQuarantine"] is False
               and dd["name"].startswith("AIA-") and ld.MARKER_TOKEN in dd["description"]
               and body["filter"] == {"siteIds": ["111"]}, "unsafe create body %s" % dd["name"])
    expect({(m, p) for m, p, _q, _b in fc.calls} <= {("GET", ld.API + "/sites"), ("GET", ld.RULES),
                                                     ("POST", ld.RULES)}, "apply used an unexpected call")
    expect(not mut(fc, "PUT") and not mut(fc, "DELETE"), "apply must never enable / modify / delete")
    expect(TOKEN not in out, "token printed")
    st = os.stat(rec_all)
    expect(st.st_mode & 0o777 == 0o600 and os.stat(os.path.dirname(rec_all)).st_mode & 0o077 == 0,
           "creation record must be 0600 in a 0700 folder")
    recorded = [json.loads(x) for x in open(rec_all, encoding="utf-8") if '"created"' in x]
    expect(len(recorded) == len(man["rules"]) and all(e["console"] == "https://example-tenant.sentinelone.net" and
                                                      e["scope_id"] == "111" and len(e["body_hash"]) == 64
                                                      for e in recorded), "every create must be recorded, bound")
    # re-run with the same record: verified identical = ALREADY PRESENT, nothing created
    rc2, out2, fc2 = go(base + ["--site-id", "111", "--apply", "--rules", "all"], console=FakeConsole(
        rules=list(fc.rules.values())), record=rec_all)
    expect(rc2 == 0 and not posts(fc2) and "ALREADY PRESENT" in out2, "re-run must create nothing")
    # re-run with a different record: our rules are not provably ours -> collision, nothing created
    rc2, out2, fc2 = go(base + ["--site-id", "111", "--apply", "--rules", "all"], console=FakeConsole(
        rules=list(fc.rules.values())))
    expect(rc2 == 1 and not posts(fc2) and "name collision" in out2, "re-run without the record must refuse")
    # list: ours from the record; foreign and marker-forged rules reported as not ours
    foreign = {"id": "5", "name": "AIA-03 High: aspnet_regiis decrypts config under a web worker (KEY PROVEN) "
               "[step=KEY]", "description": "made by hand", "queryType": "events", "s1ql": "x", "siteIds": ["111"]}
    other = {"id": "6", "name": "Vendor rule", "description": "[aia-import:v1 rule=AIA-03 h=0123456789abcdef]"}
    rc, out, _ = go(base + ["--list"], console=FakeConsole(rules=list(fc.rules.values()) + [foreign, other]),
                    record=rec_all)
    expect(rc == 0 and ("%d rule(s) created by this loader and verified" % len(man["rules"])) in out
           and "1 other AIA-" in out, "list must count only recorded rules: " + out[-200:])
    # collisions
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(rules=[foreign]))
    expect(rc == 1 and not posts(fc) and "name collision" in out, "foreign name collision must abort")
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(
        rules=[dict(foreign, name=foreign["name"].lower())]))
    expect(rc == 1 and not posts(fc), "case-insensitive collision must abort")
    # scope
    rc, out, fc = go(base + ["--site-id", "333", "--apply"])
    expect(rc == 1 and not posts(fc) and "never creates sites or groups" in out, "unknown scope must refuse")
    rc, out, fc = go(base + ["--group-id", "222", "--apply", "--rules", "scheduled,AIA-03"])
    expect(rc == 0 and len(posts(fc)) == 1 and "site-scoped" in out
           and all(c[3]["filter"] == {"groupIds": ["222"]} for c in posts(fc)),
           "group scope: scheduled skipped, AIA-03 created in the group")
    # created rule came back Active (verified ours): disabled, run stops
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(create_status="Active"))
    expect(rc == 1 and len(mut(fc, "PUT")) == 1 and len(posts(fc)) == 1
           and mut(fc, "PUT")[0][3] == {"filter": {"ids": [str(900000000000000001)]}},
           "active-on-create must disable + stop")
    # FINDING 2: create response names an EXISTING (foreign) rule id that is Active -> no disable, no record entry
    victim = dict(foreign, id="77", name="AIA-other existing rule", status="Active", treatAsThreat="Malicious",
                  networkQuarantine=True)
    rec_v = newrec()
    rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-02k"],
                     console=FakeConsole(rules=[victim], post_return_id="77"), record=rec_v)
    expect(rc == 1 and not mut(fc, "PUT") and not mut(fc, "DELETE") and "already existed before the POST" in out,
           "a create response naming another rule's id must never lead to a disable: " + out[-200:])
    expect(not any('"created"' in x for x in open(rec_v, encoding="utf-8")),
           "an unverified create id must not be recorded as ours")
    # FINDING 4: safety fields absent / null in response and read-back -> stop, no mutation
    for omit in (("networkQuarantine",), ("treatAsThreat",), ("status",)):
        rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(omit=omit))
        expect(rc == 1 and len(posts(fc)) == 1 and not mut(fc, "PUT") and not mut(fc, "DELETE")
               and ("cannot be confirmed" in out or "not returned by the API" in out),
               "missing %s must stop after the first create: %s" % (omit[0], out[-160:]))
    for bad in ("draft ", "UNKNOWN"):
        rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(create_status=bad))
        expect(rc == 1 and len(posts(fc)) == 1, "unexpected status %r must stop" % bad)
    # read-back without query text -> identity not verifiable -> stop, nothing disabled
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(omit=("s1ql",), create_status="Active"))
    expect(rc == 1 and not mut(fc, "PUT") and "cannot verify" in out, "no query text = no verification = no disable")
    # FINDING 3: token echoed in SUCCESSFUL responses (rule name, status) -> redacted everywhere
    tokrule = {"id": "8", "name": "AIA-zz " + TOKEN, "description": "", "siteIds": ["111"]}
    rc, out, fc = go(base + ["--list"], console=FakeConsole(rules=[tokrule]))
    expect(TOKEN not in out and "***" in out, "a token in a successful rule name must be redacted: " + out[-200:])
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(create_status="ApiToken " + TOKEN))
    expect(rc == 1 and TOKEN not in out and "***" in out, "a token in a returned status must be redacted")
    rc, out, fc = go(base + ["--list"], console=FakeConsole(echo_token=True))
    expect(rc == 1 and TOKEN not in out and "***" in out, "a server error echoing the token must be redacted")
    red = ld.Redactor()
    expect("abc123" not in red('{"Authorization": "ApiToken abc123"}') and "xyz" not in red("Bearer xyz"),
           "Authorization values must be redacted")
    # delete: record-based ownership
    mine, rec_m = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply"], console=mine, record=rec_m)
    own_ids = sorted(mine.rules)
    forged = dict(mine.rules[own_ids[0]], id="9")              # FINDING 1: a perfect copy of our marker + body
    mine.rules.update({"5": foreign, "6": other, "7": {"id": "7", "name": "Prod rule", "description": ""},
                       "9": forged})
    mine.calls = []
    rc, out, _ = go(base + ["--delete", own_ids[0]], console=mine, record=rec_m)
    expect(rc == 0 and not mut(mine, "DELETE") and "WOULD DELETE" in out, "delete without --apply must be a dry-run")
    for bad in ("5", "6", "7", "9"):
        rc, out, _ = go(base + ["--delete", bad, "--apply"], console=mine, record=rec_m)
        expect(rc == 1 and not mut(mine, "DELETE"), "deleting non-recorded rule %s must refuse" % bad)
    rc, out, _ = go(base + ["--delete-all-created", "--apply"], console=mine)       # empty record
    expect(rc == 1 and not mut(mine, "DELETE") and "no creation record" in out,
           "a forged marker without a record entry must never be deleted")
    rc, out, _ = go(base + ["--delete", own_ids[0], "5", "--apply"], console=mine, record=rec_m)
    expect(rc == 1 and not mut(mine, "DELETE"), "a mixed delete must delete nothing")
    other_console = ["--console", "https://other-tenant.sentinelone.net"]
    rc, out, _ = go(other_console + ["--delete", own_ids[0], "--apply"], console=mine, record=rec_m)
    expect(rc == 1 and not mut(mine, "DELETE"), "a record entry of another console must not count")
    mine.rules[own_ids[1]] = dict(mine.rules[own_ids[1]], s1ql="dataSource.name = 'SentinelOne'")   # edited
    rc, out, _ = go(base + ["--delete", own_ids[1], "--apply"], console=mine, record=rec_m)
    expect(rc == 1 and not mut(mine, "DELETE") and "body hash differs" in out, "an edited rule must not be deleted")
    noq = FakeConsole(rules=list(mine.rules.values()), omit=("s1ql",))
    rc, out, _ = go(base + ["--delete", own_ids[2], "--apply"], console=noq, record=rec_m)
    expect(rc == 1 and not mut(noq, "DELETE") and "cannot verify" in out, "query text absent must refuse delete")
    rescoped = FakeConsole(rules=[dict(r, siteIds=["999"]) if r["id"] == own_ids[2] else r
                                  for r in mine.rules.values()])
    rc, out, _ = go(base + ["--delete", own_ids[2], "--apply"], console=rescoped, record=rec_m)
    expect(rc == 1 and not mut(rescoped, "DELETE"), "a scope mismatch must refuse delete")
    rc, out, _ = go(base + ["--delete-all-created", "--apply"], console=mine, record=rec_m)
    dels = mut(mine, "DELETE")
    expect(rc == 0 and len(dels) == len(own_ids) - 1 and all(c[3] == {"filter": {"ids": [c[3]["filter"]["ids"][0]]}}
                                                             for c in dels)
           and {"5", "6", "7", "9", own_ids[1]} <= set(mine.rules), "delete-all must remove only verified own rules")
    mine.calls = []
    rc, out, _ = go(base + ["--delete-all-created", "--apply"], console=mine, record=rec_m)
    expect(not mut(mine, "DELETE"), "deleted rules must be closed in the record")
    # REVIEW 2 / 1: a pre-existing id whose body matches EXACTLY (appeared after the collision check) is never ours
    objs02k = json.load(open(os.path.join(gdir, "AIA-02k.json"), encoding="utf-8"))
    sent, why = ld.materialize("AIA-02k", objs02k, "siteIds", "111")
    twin = dict(sent["data"], id="88", siteIds=["111"])
    twin["status"] = "Active"
    rec_t = newrec()
    rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-02k"], record=rec_t,
                     console=FakeConsole(post_return_id="88", inject_before_listing=(3, twin)))
    expect(rc == 1 and not mut(fc, "PUT") and not mut(fc, "DELETE") and "already existed before the POST" in out
           and not any('"created"' in x for x in open(rec_t, encoding="utf-8")),
           "a pre-existing exact twin id must never be recorded / disabled: " + out[-200:])
    # REVIEW 2 / 2: strict listing - malformed entries or pagination abort before any create
    for label, con in (("integer id", FakeConsole(rules=[{"id": 5, "name": "x"}])),
                       ("missing name", FakeConsole(rules=[{"id": "5"}])),
                       ("non-object entry", FakeConsole(rules=[]))):
        if label == "non-object entry":
            con.rules = {"5": "garbage"}
            con._out = lambda r: r
        rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=con)
        expect(rc == 1 and not posts(fc) and "malformed" in out, "listing with %s must abort" % label)
    for label, pg in (("missing pagination", "MISSING"), ("no nextCursor key", {}), ("numeric cursor", {"nextCursor": 0}),
                      ("empty cursor", {"nextCursor": ""}), ("pagination not an object", [None])):
        rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(page=pg))
        expect(rc == 1 and not posts(fc), "listing with %s must abort before any create" % label)
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(page={"nextCursor": "c1"}))
    expect(rc == 1 and not posts(fc) and "repeated" in out, "a repeating cursor must abort")
    # REVIEW 2 / 3: every sent field is identity - a changed correlation window / schedule interval refuses delete
    for rule_id, change in (("AIA-SEQ-c1", lambda r: r["correlationParams"]["timeWindow"].__setitem__(
                                "windowMinutes", 30)),
                            ("AIA-14i", lambda r: r["scheduledParams"].__setitem__("runIntervalMinutes", 5)),
                            ("AIA-03", lambda r: r["coolOffSettings"].__setitem__("renotifyMinutes", 60)),
                            ("AIA-03", lambda r: r.__setitem__("severity", "Medium"))):
        con, rec_c = FakeConsole(), newrec()
        rc, out, _ = go(base + ["--site-id", "111", "--apply", "--rules", rule_id], console=con, record=rec_c)
        rid = sorted(con.rules)[0]
        con.rules[rid] = json.loads(json.dumps(con.rules[rid]))
        change(con.rules[rid])
        con.calls = []
        rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_c)
        expect(rc == 1 and not mut(con, "DELETE") and "body hash differs" in out,
               "%s: a changed sent field must refuse delete: %s" % (rule_id, out[-160:]))
    con, rec_c = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_c)
    rid = sorted(con.rules)[0]
    con.rules[rid]["status"] = "Active"                          # a person activated it: still ours
    rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_c)
    expect(rc == 0 and len(mut(con, "DELETE")) == 1, "an activated own rule must still be deletable")
    con2, rec_c2 = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con2, record=rec_c2)
    rid = sorted(con2.rules)[0]
    con2.omit = {"coolOffSettings"}
    rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con2, record=rec_c2)
    expect(rc == 1 and not mut(con2, "DELETE") and "not returned by the API" in out,
           "a sent field missing on read-back must refuse delete")
    # REVIEW 3 / 1: the token is registered before ANY output - argument errors, plan lines, exception paths
    tenv = {"MY_TOK": TOKEN}
    for args in (["--copy", TOKEN], ["--rules", TOKEN, "--site-id", "111"], ["--site-id", "111", "--bogus", TOKEN],
                 ["--rules", TOKEN, "--site-id", "111", "--token-env", "MY_TOK"]):
        rc, out, fc = go(args + ["--token-env", "MY_TOK"], env=tenv)
        expect(rc != 0 and TOKEN not in out and "***" in out, "token in an argument error must be redacted: %s" % args)
    rc, out, fc = go(base + ["--site-id", "111", "--apply", "--token-env=MY_TOK"], env=tenv,
                     console=FakeConsole(raise_on="GET"))
    expect(rc == 1 and TOKEN not in out and "ApiToken ***" in out, "an exception path must be redacted: " + out[-120:])
    rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], env={"S1_API_TOKEN": "short"})
    expect(rc == 1 and not fc.calls and "PLAN" not in out, "token problems must stop before any plan output")
    # REVIEW 3 / 2: a concurrent second rule with our name or marker between snapshot and read-back
    for mode in ("name", "marker"):
        rec_r = newrec()
        rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], record=rec_r,
                         console=FakeConsole(twin_on_post=mode))
        lines = [json.loads(x) for x in open(rec_r, encoding="utf-8")]
        expect(rc == 1 and not mut(fc, "PUT") and not mut(fc, "DELETE") and "cannot tell which one" in out
               and not any(e.get("event") == "created" for e in lines)
               and sum(e.get("event") == "create_unverified" for e in lines) == 2,
               "a concurrent %s twin must block the claim: %s" % (mode, out[-160:]))
    # REVIEW 3 / 3: strict read-back by id
    for label, con in (("ids filter ignored", FakeConsole(rules=[dict(foreign, id="5", name="AIA-x other")],
                                                          ignore_ids_filter=True)),
                       ("incomplete read-back", FakeConsole(readback_cursor="more"))):
        rec_g = newrec()
        rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], record=rec_g, console=con)
        expect(rc == 1 and not mut(fc, "PUT") and not any('"created"' in x for x in open(rec_g, encoding="utf-8")),
               "%s must refuse: %s" % (label, out[-160:]))
    # REVIEW 3 / 4: every scope representation, exactly the recorded scope
    rs = ld.rule_scope
    for rule, want in (({"siteIds": ["111"]}, ("siteIds", "111")),
                       ({"siteIds": ["111"], "filter": {"siteIds": ["111"]}, "siteId": "111"}, ("siteIds", "111")),
                       ({"scopeLevel": "group", "scopeId": "222"}, ("groupIds", "222")),
                       ({"siteIds": ["111"], "groupIds": ["222"]}, None),
                       ({"siteIds": ["111", "112"]}, None),
                       ({"siteIds": ["111"], "filter": {"siteIds": ["112"]}}, None),
                       ({"siteIds": ["111"], "scope": {"groupIds": ["222"]}}, None),
                       ({"siteIds": ["111"], "accountIds": ["1"]}, None),
                       ({"siteIds": ["111"], "siteId": "112"}, None),
                       ({"siteIds": ["111"], "scopeLevel": "account", "scopeId": "1"}, None),
                       ({"siteIds": ["abc"]}, None), ({"siteIds": []}, None), ({"siteIds": "111"}, None),
                       ({"siteIds": ["111"], "filter": "x"}, None), ({}, None)):
        expect(rs(rule) == want, "rule_scope(%s) = %s, expected %s" % (rule, rs(rule), want))
    con, rec_s = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_s)
    rid = sorted(con.rules)[0]
    con.rules[rid]["groupIds"] = ["222"]
    con.calls = []
    rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_s)
    expect(rc == 1 and not mut(con, "DELETE") and "scope" in out, "an extra scope id must refuse delete")
    # REVIEW 3 / 5: a 2xx is not a confirmed mutation
    for mode in ("noop", "affected0", "badbody", "errors", "error", "nonjson", "empty"):
        con, rec_d = FakeConsole(), newrec()
        go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_d)
        rid = sorted(con.rules)[0]
        con.mutation = mode
        rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_d)
        lines = open(rec_d, encoding="utf-8").read()
        expect(rc == 1 and '"deleted"' not in lines and rid in ld.Record(rec_d).owned(
            "https://example-tenant.sentinelone.net"), "delete with a %s response must not be confirmed" % mode)
        con, rec_a = FakeConsole(create_status="Active", mutation=mode), newrec()
        rc, out, _ = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_a)
        expect(rc == 1 and "could NOT be disabled" in out and "DISABLED at once" not in out,
               "disable with a %s response must not be reported as done: %s" % (mode, out[-160:]))
    # REVIEW 4 / 2: an empty body is fine only when the read-back confirms
    con, rec_e = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_e)
    rid = sorted(con.rules)[0]
    con.mutation = "emptyok"
    rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_e)
    expect(rc == 0 and '"deleted"' in open(rec_e, encoding="utf-8").read() and rid not in con.rules,
           "an empty delete body confirmed by the read-back must count: " + out[-160:])
    con = FakeConsole(create_status="Active", mutation="emptyok")
    rc, out, _ = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con)
    expect(rc == 1 and "DISABLED at once" in out, "an empty disable body confirmed by the read-back must count")
    # REVIEW 4 / 1: token charset; output never carries any escaped form of the token
    bad = 'TESTTOKEN-ab12"cd34\\ef56/not-real'
    forms = {bad, json.dumps(bad)[1:-1], repr(bad)[1:-1]}
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], env={"S1_API_TOKEN": bad})
    expect(rc == 1 and not fc.calls and "outside [A-Za-z0-9" in out, "a token with a quote / backslash must be refused")
    for args in (["--rules", bad, "--site-id", "111"], ["--copy", bad], ["--site-id", "111", "--write-payloads", bad,
                                                                          "--rules", "x" + bad]):
        rc, out, fc = go(args, env={"S1_API_TOKEN": bad})
        expect(not any(f in out for f in forms), "an escaped token form leaked: %s" % args)
    red = ld.Redactor()
    red.add(bad)
    for f in forms:
        expect(f not in red("x %s y" % f) and f not in red({"k": bad}), "redactor missed form %r" % f)
    # REVIEW 5 / 1: redact the full text, then cut - no token fragment survives a cut
    frags = {TOKEN[i:i + 5] for i in range(0, 20)} - {TOKEN[i:i + 5] for i in range(len(TOKEN))
                                                       if TOKEN[i:i + 5] in "S1_API_TOKEN"}

    def leaks(text):
        return sorted(f for f in frags if f in text)
    for cut in (300, 2000):
        msg = "x" * (cut - 10) + TOKEN + " tail"                # the token straddles the cut
        rc, out, fc = go(base + ["--site-id", "111", "--apply"], console=FakeConsole(raise_on="GET", raise_msg=msg))
        expect(rc == 1 and not leaks(out), "exception straddling the %d cut leaked %s" % (cut, leaks(out)))
    for n in (480, 495, 1990):
        rc, out, fc = go(base + ["--list"], console=FakeConsole(error_body={"_nonjson": True,
                                                                           "_text": "y" * n + TOKEN}))
        expect(rc == 1 and not leaks(out), "an error body straddling a cut leaked %s" % leaks(out))
    # REVIEW 5 / 2: a repeated id with different data (across the two listings) aborts before any change
    rc, out, fc = go(base + ["--site-id", "111", "--apply"],
                     console=FakeConsole(rules=[{"id": "5", "name": "Vendor rule"}], conflict_dup=True))
    expect(rc == 1 and not posts(fc) and "appears twice" in out, "a conflicting duplicate id must abort")
    con, rec_x = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_x)
    rid = sorted(con.rules)[0]
    con.conflict_dup, con.calls = "readback", []
    rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_x)
    expect(rc == 1 and not mut(con, "DELETE") and "differing copies" in out,
           "a conflicting duplicate across the read-back listings must abort delete")
    con.calls = []
    rc, out, _ = go(base + ["--list"], console=FakeConsole(rules=[{"id": "5", "name": "Vendor rule"}],
                                                           conflict_dup=True))
    expect(rc == 1 and "appears twice" in out, "a conflicting duplicate must abort --list")
    # REVIEW 6 / 1: an errors field on ANY response (with usable data) is refused before its data is used
    for where in ("list", "sites", "readback", "post"):
        rec_w = newrec()
        con = FakeConsole(errors_on=where)
        rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03"], console=con, record=rec_w)
        expect(rc == 1 and "response not used" in out and not mut(fc, "PUT")
               and not any('"created"' in x for x in open(rec_w, encoding="utf-8"))
               and (where in ("readback", "post") or not posts(fc)),
               "errors on the %s response must abort: %s" % (where, out[-160:]))
    # REVIEW 6 / 2: no abbreviated options (they would dodge the early custom-token registration)
    for args in (["--token-e", "MY_TOK", "--rules", TOKEN, "--site-id", "111"],
                 ["--token", "MY_TOK", "--copy", TOKEN], ["--site", "111", "--rules", TOKEN, "--token-env", "MY_TOK"]):
        rc, out, fc = go(args, env={"MY_TOK": TOKEN})
        expect(rc == 2 and TOKEN not in out and not fc.calls, "abbreviated option must be refused: %s" % args[0])
    # REVIEW 7 / 1: a new rule that reads back with Treat as Threat / Network Quarantine ON is OURS -> disabled at once
    for ov in ({"treatAsThreat": "Malicious"}, {"networkQuarantine": True},
               {"treatAsThreat": "Suspicious", "networkQuarantine": True}):
        con, rec_u = FakeConsole(create_override=ov), newrec()
        rc, out, _ = go(base + ["--site-id", "111", "--apply"], console=con, record=rec_u)
        rid = sorted(con.rules)[0] if con.rules else None
        expect(rc == 1 and len(posts(con)) == 1 and len(mut(con, "PUT")) == 1 and rid
               and con.rules[rid]["status"] == "Disabled" and "NEEDS A PERSON" in out and "DISABLED at once" in out
               and '"created"' in open(rec_u, encoding="utf-8").read(),
               "create with %s must be disabled, confirmed and stop: %s" % (ov, out[-200:]))
        con.calls = []                                     # and the delete path refuses it (a response is switched on)
        rc, out, _ = go(base + ["--delete", rid, "--apply"], console=con, record=rec_u)
        expect(rc == 1 and not mut(con, "DELETE") and "changed by a person" in out,
               "a rule with a response switched on must not be deleted by the loader")
    # REVIEW 7 / 2: each rule is re-verified right before its own DELETE
    con, rec_b = FakeConsole(), newrec()
    go(base + ["--site-id", "111", "--apply"], console=con, record=rec_b)
    ids_b = sorted(con.rules)

    def edit_last(c):
        if ids_b[-1] in c.rules:
            c.rules[ids_b[-1]]["severity"] = "Low"
    con.on_delete, con.calls = edit_last, []
    rc, out, _ = go(base + ["--delete-all-created", "--apply"], console=con, record=rec_b)
    dels = [c[3]["filter"]["ids"][0] for c in mut(con, "DELETE")]
    expect(rc == 1 and ids_b[-1] not in dels and ids_b[-1] in con.rules and "changed since it was verified" in out,
           "a rule modified between verification and its own delete must be refused: %s" % out[-200:])
    expect(ids_b[-1] in ld.Record(rec_b).owned("https://example-tenant.sentinelone.net"),
           "the refused rule stays in the record")
    # REVIEW 8: the read-back is authoritative for the safety fields; no fallback to the create response
    for ov, disable in (({"networkQuarantine": "__omit__"}, False), ({"treatAsThreat": None}, False),
                        ({"status": "Disabled"}, False),            # safe, but disagrees with the create response
                        ({"networkQuarantine": True}, True), ({"treatAsThreat": "Malicious"}, True)):
        con = FakeConsole(readback_override=ov)
        rc, out, _ = go(base + ["--site-id", "111", "--apply"], console=con)      # starter = 4 rules
        expect(rc == 1 and len(posts(con)) == 1 and len(mut(con, "PUT")) == (1 if disable else 0)
               and "NEEDS A PERSON" in out and "AIA-03 High" in out,
               "read-back %s: must stop after one create (%s): %s" % (ov, "disable" if disable else "no disable",
                                                                      out[-200:]))
    expect(ld.safety_state({"status": "Draft", "treatAsThreat": "UNDEFINED", "networkQuarantine": False},
                           {"status": "Draft"}) == ([], [], []), "a fully safe read-back must pass")
    expect(ld.safety_state({"status": "Draft", "treatAsThreat": "UNDEFINED", "networkQuarantine": "false"})[0],
           "a wrongly typed safety value must count as unsafe")
    # no internal marking in anything that reaches a console or the public repo
    for f in sorted(os.listdir(gdir)):
        if f.endswith(".json"):
            expect("TLP" not in open(os.path.join(gdir, f), encoding="utf-8").read(), "generated/%s contains TLP" % f)
    pdir = os.path.join(rtmp, "payloads")
    rc, out, _ = go(["--site-id", "111", "--rules", "all", "--write-payloads", pdir])
    for f in sorted(os.listdir(pdir)) if os.path.isdir(pdir) else []:
        expect("TLP" not in json.load(open(os.path.join(pdir, f), encoding="utf-8"))["data"]["description"],
               "loader payload description %s contains TLP" % f)
    expect(rc == 0 and os.path.isdir(pdir) and len(os.listdir(pdir)) == len(man["rules"]), "payloads not written")
    # record safety: loose permissions, record inside a git repository
    loose = newrec()
    os.makedirs(os.path.dirname(loose), mode=0o700)
    with open(loose, "w") as fh:
        fh.write("")
    os.chmod(loose, 0o644)
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], record=loose)
    expect(rc == 1 and not posts(fc) and "0600" in out, "a group/world-readable record must be refused")
    gitrec = os.path.join(rtmp, "repo", "sub", "created.jsonl")
    os.makedirs(os.path.join(rtmp, "repo", ".git"))
    rc, out, fc = go(base + ["--site-id", "111", "--apply"], record=gitrec)
    expect(rc == 1 and not fc.calls and "git repository" in out, "a record inside a git repository must be refused")
    # URL / token / redirect / transport guard
    for url in ("http://example-tenant.sentinelone.net", "https://u:p@example.net", "https://example.net/web/api",
                "https://example.net?x=1", "ftp://example.net", ""):
        rc, out, fc = go(["--console", url, "--list"])
        expect(rc == 1 and not fc.calls, "console URL %r must be refused" % url)
    for env in ({}, {"S1_API_TOKEN": "abc\r\nX-Evil: 1"}, {"S1_API_TOKEN": "a b"}):
        rc, out, fc = go(base + ["--list"], env=env)
        expect(rc == 1 and not fc.calls, "bad / missing token must be refused: %r" % sorted(env))
    try:
        ld.NoRedirect().redirect_request(None, None, 302, "Found", {}, "http://example.net/")
        expect(False, "redirects must raise")
    except ld.Refused:
        pass
    c = ld.Client(FakeConsole(), "https://example-tenant.sentinelone.net", ld.Record(newrec()), ld.Redactor(),
                  log=lambda s: None)
    c.deletable.add("1")
    c.disableable.add("1")
    for m, p, b in (("PUT", ld.RULES + "/enable", {"filter": {"ids": ["1"]}}), ("DELETE", ld.RULES, {"filter": {}}),
                    ("DELETE", ld.RULES, {"filter": {"ids": ["2"]}}),
                    ("DELETE", ld.RULES, {"filter": {"ids": ["1"]}}),          # verified set but not in the record
                    ("PUT", ld.RULES + "/disable", {"filter": {"ids": ["1"]}}), ("POST", ld.API + "/groups", {})):
        try:
            c.call(m, p, body=b)
            expect(False, "client allowed %s %s %s" % (m, p, b))
        except ld.Refused:
            pass
    # unsafe payloads are refused by the validator
    good = json.load(open(os.path.join(gdir, "AIA-SEQ-c1.json"), encoding="utf-8"))
    good["filter"] = {"groupIds": ["222"]}
    ld.assert_safe_create(good)
    for mutate in (lambda b: b["data"].__setitem__("networkQuarantine", True),
                   lambda b: b["data"].__setitem__("treatAsThreat", "Malicious"),
                   lambda b: b["data"].__setitem__("status", "Active"),
                   lambda b: b["data"].__setitem__("activeResponse", {"kill": True}),
                   lambda b: b["data"].__setitem__("name", "Prod rule"),
                   lambda b: b["data"].__setitem__("queryLang", "1.0"),
                   lambda b: b.__setitem__("filter", {}),
                   lambda b: b.__setitem__("filter", {"groupIds": ["222", "223"]}),
                   lambda b: b.__setitem__("filter", {"siteIds": ["111"], "groupIds": ["222"]}),
                   lambda b: b.__setitem__("filter", {"groupIds": ["__AIA_SITE_ID__"]}),
                   lambda b: b["data"]["correlationParams"]["subQueries"][0].__setitem__("subQuery", "x" * 8193)):
        bb = json.loads(json.dumps(good))
        mutate(bb)
        try:
            ld.assert_safe_create(bb)
            expect(False, "validator accepted an unsafe mutation")
        except ld.Refused:
            pass
    # pilot filter
    rc, out, fc = go(base + ["--site-id", "111", "--apply", "--rules", "AIA-03,AIA-SEQ-c2,AIA-SEQ-ep",
                             "--pilot-host", "web-pilot01"])
    bodies = {c[3]["data"]["name"].split(" ")[0]: c[3]["data"] for c in posts(fc)}
    flt = "AND endpoint.name in:anycase ('web-pilot01')"
    expect(rc == 0 and bodies.get("AIA-03", {}).get("s1ql", "").endswith(flt), "pilot filter on events")
    ep = bodies.get("AIA-SEQ-ep", {}).get("scheduledParams", {}).get("query", "")
    expect(ep.count(flt) == ep.count("\n(dataSource.name") + ep.startswith("(dataSource.name") and ep.count(flt) >= 2,
           "pilot filter on every scheduled base line")
    rc, out, fc = go(base + ["--site-id", "111", "--pilot-host", "x') OR (1=1"])
    expect(rc == 1, "a pilot host with quotes must be refused")
    many = []
    for i in range(50):
        many += ["--pilot-host", "pilot-host-%03d" % i]
    rc, out, fc = go(base + ["--site-id", "111", "--rules", "AIA-SEQ-c2"] + many)
    expect(rc == 0 and "SKIPPED AIA-SEQ-c2" in out and "> 8192" in out,
           "an over-long correlation sub-query after the pilot filter must be skipped, not truncated")
    return probs


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    ps = run(os.path.dirname(os.path.dirname(here)))
    for p in ps:
        print("FAIL: " + p)
    print("sentinelone_import checks: %s" % ("PASS" if not ps else "FAIL (%d)" % len(ps)))
    sys.exit(1 if ps else 0)
