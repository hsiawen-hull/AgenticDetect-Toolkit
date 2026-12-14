#!/usr/bin/env python3
"""run_tests.py - run every available AIA detector over the synthetic test-lab data and print a pass/fail matrix.

Standard library only; run with python3 -I. Nothing is installed, nothing leaves this machine.

Detectors:
  analyzer   ../analyzer/aia_analyze.py (subprocess, python3 -I) over iis/ + fw/ - web/fw behaviours
  sigma      ../sigma/*.yml on the real engine: pySigma + pysigma-backend-sqlite in the approved venv
             (--sigma-venv / AIA_SIGMA_VENV, default ~/.local/venvs/aia-sigma), run through sigma_engine.py over the
             Sysmon / IIS / FortiGate rows in in-memory SQLite. Skipped if the venv is absent. Never installs anything.
  emu:<plat> emulations/<platform>_<AIA>.py plug-ins (Python re-implementations of platform rules; not the engines)

Cells:  PASS fired as expected | MISS expected, applicable, did not fire | n/a detector does not cover that ID or that
        data source | skip detector unavailable | ERR detector crashed | ok / FIRED for not_expected IDs |
        ACCEPTED a not_expected fire, a miss, or a benign fire that the scenario documents under expected.accepted
        (detector, id, reason): reported, not failed.
Benign scenarios: any fire is UNEXPECTED, unless the scenario sets allowlisted_fire_ok and every firing source was
allowlisted with no block recommended (SUPPRESSED).

Fail-closed (review 1): the run FAILS when a required detector (analyzer, sigma, emu:defender, emu:sentinel,
emu:logscale, emu:falcon, emu:fortisiem; 2026-12-13 + emu:sentinelone, emu:fortiedr) is unavailable, when any emulation fails discovery (import error, contract
error, RULE_TEXT drift), when any Sigma rule fails to convert or its SQL errors, or when any detector errors on any
scenario (benign included). --allow-skip permits unavailable detectors for a deliberate partial run: the result is
then INCOMPLETE (exit 3), never PASS.
Variant IDs stay distinct through evaluation and response reporting: AIA-03w (web view of 03), AIA-08w (web view of
08), AIA-11o (server outbound; inbound is AIA-11). Sigma hits of level "informational" are reported as notes, not
matrix fires (hunting / correlation inputs).

review 3:
  * Response = each platform's ACTUAL configured actions: testlab/action_model/<platform>.yaml (one file per detector:
    defender, sentinel, logscale, falcon, fortisiem, sigma, analyzer), built from that platform's rule / workflow /
    response files. Every entry names its source file and a literal that must still be in it (drift fails the run).
    An alert's actions = the union of entries matching its production rule ID ("rule"), the mode and its confidence /
    evidence source / class (X = conflict) / block_ok. The analyzer's own block decision is used (block, or
    block-hold for a class A human-release block). Every alert's configured actions are then checked against the
    fixed safety invariants (SAFETY_RULES; a violation = SAFETY, fails the run), then against expected.forbid_actions
    / never_block. Actions: notify, block (expiring), block-hold (class A, human release), block-write (IOA file-write
    Block, review 5), kill, quarantine, isolate.
  * Inventory: emulations/INVENTORY.yaml scans every platform's production rule files; each production rule needs an
    emulation that declares it in RULES, or a documented exemption; a missing emulation fails the run.
  * IP validity: block targets must be ONE public unicast address (_framework.public_unicast); the lab's documentation
    attacker ranges count as public in the lab only (analyzer: --lab-public-nets, passed by this runner).
  * replay.release: every held block is released, the same log re-analysed; a released address must not return.

review 2:
  * Response is computed per ALERT from its own confidence, its evidence source (edr vs web/fw), the rollout mode
    and the host's asset class(es): Audit acts on nothing; a class conflict (any combination) = notify only;
    web/fw-only evidence never isolates or kills; an IP block needs one valid public attacker address (not internal,
    not an own server, not allowlisted); contain-light turns isolation into a human decision. The analyzer's own
    block decision is used as-is. The resulting actions are checked against expected.forbid_actions and
    expected.never_block; expected.aia entries with strict: true also check the alert's confidence.
  * --only with an unknown or empty selection is an error (exit 2); a subset run is INCOMPLETE, never PASS.
  * Every scenario's generated inputs are validated against the generator manifest (files, SHA-256, record counts,
    malformed IIS lines) before any detector runs; a problem fails the scenario.
  * Sigma: an emitted rule whose log category the lab cannot load FAILS the run; one that never ran over any input
    row in the selected scenarios makes the run INCOMPLETE.
  * Scenario keys: xff {field, trusted_proxies} -> analyzer --xff-field / --trusted-proxy; replay {rerun_after_hours,
    refresh_after_days} -> the analyzer is re-run over the same log with the same block state (expiry must not move)
    and refreshed later (the EDL must be empty).

review 4:
  * Every emulation alert carries its exact production rule ID ("rule"; Falcon IOA subrules such as AIA-06c). An alert
    of an emulated platform whose rule ID no action-model entry names explicitly (`rules`, a '*' entry does not count)
    and that the model does not declare `notify_only` is UNMODELLED: NOACT, the run fails (an unmodelled configured
    action could otherwise pass the safety checks unseen). analyzer / sigma models are generic by design
    (`generic: true`: one decision applied to every rule).
  * Per-rule drift binding: an entry that names explicit rules carries `rule_text: {RULE: literal}` (one literal per
    rule, each containing that rule's ID) and `binds: [literal, ...]` (the action, scope and mode words the rule's own
    literal must contain, e.g. "Kill Process", "A–D"). Each rule's literal must be in the entry's source file and
    contain every `binds` word, so a changed action / scope of ONE rule fails drift even when a shared marker survives.
    `notify_only: {RULE: literal}` is checked the same way. A literal is a string (a table row naming the rule) or
    {section: <literal naming the rule>, text: <literal>[, until: <literal>][, source: <the rule's own file>]}: the text
    must sit inside that rule's own section (or, with `source` named after the rule, in the rule's own file);
    `rule_source` on an entry names the file holding its per-rule literals.
  * S8 names T0 prevention explicitly: a Medium kill / quarantine is allowed only on an entry marked `t0: true` with
    a `t0_basis` (documented prevention, e.g. Falcon IOA Kill at Medium incl. class E; Defender NRT quarantine);
    it is never containment (isolate stays High-only, S4).

Defender response variants (design decision 2026-12-12; README defender §3a):
  * --defender-variant strict|nrt|both (default both). strict = column emu:defender (every device action behind the
    hourly ACTION GATE); nrt = column emu:def-nrt (Continuous C/D/E instances act on the device's landing class: groups
    ranked AIA-Conflict > A > B > C > D > E, so a multi-tag device lands in its safest class). Same emulations, own
    action-model entries (action_model/defender.yaml `variants`, `class_basis: landing`).
  * The only relaxation of a fixed safety invariant is read from the action model (`invariant_relaxations`) and must
    be explicit: S2 for the nrt variant, conflicts made only of C/D/E, isolate / quarantine only. A relaxation that
    names A or B, or another action, is a model problem (fails the run). A/B are never isolated in any variant (S4).
  * expected.defender_variants.<strict|nrt>: {forbid_actions, require_actions} replace forbid_actions / add required
    actions for that variant's column (e.g. atk16 / atk28: C+D -> nrt isolates, strict does not).

2026-12-13 (SentinelOne, FortiEDR): emu:sentinelone runs as response variant "ranked" (action_model/sentinelone.yaml,
landing class + the explicit C/D/E-only S2 relaxation); expected.detector_expect.<detector> {forbid_actions,
require_actions} for any column; seq_high uses an alert's complete_ts (the completing step) when the platform raises it
later; fixed configuration invariant S12 (config_invariants(), mutation-tested by CONFIG_MUTATIONS every run).

Usage: python3 -I run_tests.py [--no-generate] [--only ID ...] [--mode full|contain-light|audit] [--verbose]
                               [--defender-variant strict|nrt|both] [--allow-skip]
Exit:  0 all applicable checks passed with every required detector present, 1 at least one MISS / UNEXPECTED /
       FIRED / ERR / detector error / discovery problem, 2 setup error, 3 INCOMPLETE (--allow-skip and a skipped
       detector).
"""
import argparse
import datetime as dt
import glob
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PACK = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "emulations"))
import miniyaml  # noqa: E402
import generate  # noqa: E402
import _framework  # noqa: E402

ANALYZER = os.path.join(PACK, "analyzer", "aia_analyze.py")
SIGMA_DIR = os.path.join(PACK, "sigma")
EMU_DIR = os.path.join(HERE, "emulations")

# Catalogue confidence (docs/SPEC.md) and the response matrix, used to report the expected tier per asset class.
# 2026-12-13 (SPEC "High = sequence"): AIA-01/02/04/06 are Medium step signals; High = AIA-SEQ (>= 3 distinct steps in a
# sliding 30 min on one host) or AIA-03 (KEY, an actual key read); web corroboration stays High for IP block + page only.
CATALOGUE = {"AIA-01": "Medium", "AIA-02": "Medium", "AIA-03": "High", "AIA-03w": "High", "AIA-04": "Medium",
             "AIA-05": "High", "AIA-06": "Medium", "AIA-SEQ": "High", "AIA-07": "Medium", "AIA-08": "Medium", "AIA-08w": "Medium",
             "AIA-09": "Medium", "AIA-10": "Low", "AIA-11": "Low", "AIA-11o": "Medium", "AIA-12": "Medium",
             "AIA-13": "Booster", "AIA-14": "Medium"}
VARIANTS = _framework.VARIANTS
REQUIRED_DETECTORS = ("analyzer", "sigma") + tuple("emu:" + p for p in _framework.PLATFORMS if p != "sigma")
MATRIX = {
    "A": {"High": "auto: block IP (no expiry, human release), kill process, quarantine file; page now; isolation "
                  "human-approved (<15 min)", "Medium": "auto-block IP, page; T0 prevention only", "Low": "notify, watch"},
    "B": {"High": "auto: block IP, kill process tree, quarantine file, recycle app pool; isolation one-click",
          "Medium": "auto-block IP, notify; T0 prevention only", "Low": "digest"},
    "C": {"High": "auto-isolate + block IP + collect investigation package",
          "Medium": "auto-block IP, notify; T0 prevention only", "Low": "digest"},
    "D": {"High": "auto-isolate + block IP", "Medium": "block IP, notify; T0 prevention only", "Low": "digest"},
    "E": {"High": "auto-isolate", "Medium": "notify; T0 prevention only", "Low": "digest"},
}
RANK = {"High": 3, "Medium": 2, "Low": 1, "Booster": 0}
WEIGHTS = {"High": 40, "Medium": 20, "Low": 5}
DOC_INTERNAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                "::1/128", "fc00::/7", "fe80::/10", "192.0.2.0/24"]   # 192.0.2.0/24 = the lab's "internal" servers

SIGMA_ENGINE = os.path.join(HERE, "sigma_engine.py")
DEFAULT_SIGMA_VENV = "~/.local/venvs/aia-sigma"   # approved 2026-12-12; pinned in requirements-sigma.lock


def norm_id(bid):
    """AIA-04b -> AIA-04 (a platform's sub-rule), but the behaviour variants AIA-03w / AIA-08w / AIA-11o keep their
    own ID (review 1: collapsing them let one variant's alert satisfy the other's check and reported AIA-11o
    with the inbound AIA-11 confidence)."""
    m = re.match(r"(AIA-\d\d)([a-z]?)", bid or "")
    if not m:
        return bid
    return m.group(1) + m.group(2) if m.group(1) + m.group(2) in VARIANTS else m.group(1)


def aia_ids(text):
    """AIA IDs named in a file name / title / tags: AIA-01, aia01, aia_01, attack.aia-01 ..."""
    return {"AIA-" + n for n in re.findall(r"(?i)aia[-_]?(\d\d)(?!\d)", text or "")}


# --------------------------------------------------------------------------------------------------------------------
# Detectors
# --------------------------------------------------------------------------------------------------------------------
class Result:
    def __init__(self, status="ok", note=""):
        self.status = status          # ok | skip | err
        self.note = note
        self.fired = {}               # AIA -> list of alert dicts
        self.errors = []              # detector errors that do not stop the run (Sigma convert / SQL); each fails it
        self.tempo = None
        self.info = {}

    def add(self, aia, alert):
        self.fired.setdefault(norm_id(aia), []).append(alert)


class AnalyzerDetector:
    name = "analyzer"
    via = {"web", "fw"}

    def __init__(self, mode):
        self.mode = mode
        self.available = os.path.isfile(ANALYZER)
        self.covers = set()
        self.lab_public_flag = False
        self.note = "" if self.available else "not present at %s" % ANALYZER
        if self.available:
            src = open(ANALYZER, encoding="utf-8").read()
            m = re.search(r"BEHAVIOURS\s*=\s*\{(.*?)\n\}", src, re.S)
            ids = re.findall(r'"(AIA-\d\d\w?)"\s*:\s*\(', m.group(1)) if m else []   # variants kept (norm_id)
            self.covers = {norm_id(i) for i in ids}
            self.lab_public_flag = "--lab-public-nets" in src
            v = re.search(r'VERSION\s*=\s*"([^"]+)"', src)
            self.note = "v%s, covers %s" % (v.group(1) if v else "?", ",".join(sorted(self.covers)))

    def run(self, sc, outdir, start):
        r = Result()
        iis = os.path.join(outdir, "iis")
        fw = sorted(glob.glob(os.path.join(outdir, "fw", "*.csv")))
        if not os.path.isdir(iis) and not fw:
            r.info["inputs"] = "none"
            return r
        tmp = tempfile.mkdtemp(prefix="aia_an_", dir=os.path.join(HERE, "out"))
        cmd = [sys.executable, "-I", getattr(self, "path", None) or ANALYZER, "analyze"]
        if os.path.isdir(iis):
            cmd += ["--iis", iis]
        if fw:
            cmd += ["--fw"] + fw
        fx = os.path.join(outdir, "fixtures")
        cmd += ["--assets", os.path.join(fx, "assets.csv"), "--ioc", os.path.join(fx, "ioc.txt"),
                "--allowlist", os.path.join(fx, "allowlist.txt"), "--internal-nets"] + DOC_INTERNAL + \
               ["--mode", self.mode, "--as-of", start, "--out-dir", tmp, "--prefix", "r"]
        if self.lab_public_flag:     # review 3: the lab's documentation-range attackers count as public (lab only)
            cmd += ["--lab-public-nets"] + list(_framework.LAB_PUBLIC)
        xff = sc.get("xff") or {}
        if xff.get("field"):
            cmd += ["--xff-field", xff["field"]]
            if xff.get("trusted_proxies"):
                cmd += ["--trusted-proxy"] + list(xff["trusted_proxies"])
        state = os.path.join(tmp, "state", "aia_block_state.json")
        replay = sc.get("replay") or None
        if replay:
            os.makedirs(os.path.dirname(state), exist_ok=True)
            cmd += ["--block-state", state]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if p.returncode != 0:
                r.status, r.note = "err", (p.stderr or p.stdout).strip().splitlines()[-1:] or ["rc=%d" % p.returncode]
                r.note = r.note[0] if isinstance(r.note, list) else r.note
                return r
            rep = json.load(open(os.path.join(tmp, "r.json"), encoding="utf-8"))
            if replay:
                r.info["replay"] = self.replay_check(cmd, state, start, replay)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        r.info["warnings"] = rep["meta"].get("warnings", [])
        for i in rep["meta"]["inputs"]:
            if i.get("malformed"):
                r.errors.append("analyzer: %d malformed record(s) in %s" % (i["malformed"], os.path.basename(i["path"])))
        r.info["inputs"] = [(os.path.relpath(i["path"], outdir) if os.path.isabs(i["path"]) else i["path"],
                             i["kind"], i["records"], i["malformed"]) for i in rep["meta"]["inputs"]]
        r.tempo = any(s.get("tempo_booster") for s in rep["sources"])
        r.info["sources"] = []
        for s in rep["sources"]:
            resp = s.get("response", {})
            r.info["sources"].append({"ip": s["ip"], "score": s["score"], "band": s["band"],
                                      "behaviours": [b["id"] for b in s["behaviours"]],
                                      "tempo": s.get("tempo_booster"), "allowlisted": s.get("allowlisted"),
                                      "block": resp.get("block"), "confidence": resp.get("confidence"),
                                      "asset_class": resp.get("asset_class")})
            for b in s["behaviours"]:
                r.add(b["id"], {"src_ip": s["ip"], "allowlisted": s.get("allowlisted"), "block": resp.get("block"),
                                "block_hold": str(resp.get("block_expiry_utc") or "").startswith("never"),
                                "block_ok": bool(resp.get("block")),
                                "score": s["score"], "band": s["band"], "asset_class": resp.get("asset_class"),
                                "confidence": b.get("confidence") or CATALOGUE.get(norm_id(b["id"]), "?"),
                                "via": b.get("via") or "web", "actual_actions": True,
                                "raw_id": b["id"], "rule": b["id"],
                                # 2026-12-13 (S17): every target alias the source reached (Role hosting = alert only)
                                "targets": list(s.get("all_targeted_hosts") or s.get("targeted_hosts") or []),
                                "summary": "%s (%s) from %s" % (
                                    b["id"], b.get("confidence") or "?", s["ip"])})
        return r

    def replay_check(self, cmd, state, start, replay):
        """review 2: re-run the same analysis with the same block state later (a daily job re-reading an old
        file): no entry's expiry may move; then `refresh` after the expiry with no new log: the EDL must be empty."""
        def load():
            try:
                return {ip: e.get("expiry_utc") for ip, e in
                        json.load(open(state, encoding="utf-8")).get("entries", {}).items()}
            except (OSError, ValueError):
                return None
        first = load()
        released = []
        if replay.get("release") and first and self.mode != "audit":
            # review 3: a person releases every held (class A) block; the same old log is then re-analysed:
            # the released address must not come back (tombstone / watermark)
            for ip in sorted(first):
                p = subprocess.run([sys.executable, "-I", ANALYZER, "release", "--block-state", state, "--ip", ip,
                                    "--by", "testlab"], capture_output=True, text=True, timeout=300)
                if p.returncode != 0:
                    return {"ok": False, "detail": "release failed: %s" % (p.stderr or p.stdout).strip()[-200:]}
                released.append(ip)
        if self.mode == "audit":     # Audit writes no block state at all: nothing to renew is the correct outcome
            return {"ok": not first, "detail": "audit: %s" % ("no block state written (expected)" if not first
                                                              else "BLOCK STATE WRITTEN IN AUDIT: %s" % first)}
        if not first:
            return {"ok": False, "detail": "no block-state entries after the first run (nothing to replay)"}
        t0 = dt.datetime.fromisoformat(start)
        later = (t0 + dt.timedelta(hours=float(replay.get("rerun_after_hours", 72)))).strftime("%Y-%m-%dT%H:%M:%S")
        c2 = list(cmd)
        c2[c2.index("--as-of") + 1] = later
        c2[c2.index("--prefix") + 1] = "r2"
        p = subprocess.run(c2, capture_output=True, text=True, timeout=300)
        if p.returncode != 0:
            return {"ok": False, "detail": "re-run failed: %s" % (p.stderr or p.stdout).strip()[-200:]}
        second = load() or {}
        if released:
            back = sorted(set(second) & set(released))
            edl = os.path.join(os.path.dirname(state), "aia_edl_plain.txt")
            listed = [l.strip() for l in open(edl, encoding="utf-8") if l.strip() and not l.startswith("#")] \
                if os.path.isfile(edl) else []
            back = sorted(set(back) | (set(listed) & set(released)))
            return {"ok": not back, "detail": "released %s; re-analysis of the same log at %s: %s" % (
                ",".join(released), later, "stays released (tombstone holds)" if not back
                else "RE-BLOCKED %s" % ",".join(back))}
        moved = {ip: (first[ip], second.get(ip)) for ip in first if second.get(ip) != first[ip]}
        refresh_at = (t0 + dt.timedelta(days=float(replay.get("refresh_after_days", 8)))).strftime(
            "%Y-%m-%dT%H:%M:%S")
        p = subprocess.run([sys.executable, "-I", ANALYZER, "refresh", "--block-state", state, "--as-of",
                            refresh_at], capture_output=True, text=True, timeout=300)
        edl = os.path.join(os.path.dirname(state), "aia_edl_plain.txt")
        left = []
        if p.returncode != 0:
            return {"ok": False, "detail": "refresh failed: %s" % (p.stderr or p.stdout).strip()[-200:]}
        if os.path.isfile(edl):
            left = [l.strip() for l in open(edl, encoding="utf-8") if l.strip() and not l.startswith("#")]
        ok = not moved and not left
        return {"ok": ok, "detail": "expiry %s after re-run at %s%s; EDL after refresh at %s: %s" % (
            "UNCHANGED" if not moved else "MOVED %s" % moved, later, "", refresh_at,
            "empty" if not left else "STILL LISTS %s" % ",".join(left))}


class SigmaDetector:
    """Real Sigma engine: pySigma + pysigma-backend-sqlite in the approved venv (lock: requirements-sigma.lock).

    run_tests.py stays standard-library only; it calls sigma_engine.py with the venv's interpreter (python -I). That
    script loads ../sigma/*.yml as ONE collection (so correlations resolve), resolves the |expand placeholders from the
    scenario fixtures, loads the generated Sysmon / IIS / FortiGate rows into one in-memory SQLite DB per logsource
    category under the Sigma field names (mapping in sigma_engine.py and README.md) and runs every emitted rule and
    correlation. A rule's AIA ID comes from its file name (aia05_... -> AIA-05; aia_score_correlations -> AIA-SCORE,
    reported but not a matrix row). The allowlist is applied to the alert's source after the query (as the SIEM
    watchlist would be): Sigma itself has no allowlist.
    """
    name = "sigma"

    def __init__(self, venv=None):
        self.venv = os.path.expanduser(venv or os.environ.get("AIA_SIGMA_VENV") or DEFAULT_SIGMA_VENV)
        self.python = os.path.join(self.venv, "bin", "python")
        self.rules = sorted(glob.glob(os.path.join(SIGMA_DIR, "*.yml")))
        self.covers, self.via, self.by_aia = set(), set(), {}
        self.available = False
        if not self.rules:
            self.note = "no Sigma rules in %s yet" % SIGMA_DIR
            return
        if not os.path.isfile(self.python):
            self.note = ("%d rule files; Sigma venv not found at %s (set --sigma-venv or AIA_SIGMA_VENV; the "
                         "approved engine is pinned in testlab/requirements-sigma.lock) - skipped"
                         % (len(self.rules), self.venv))
            return
        try:
            p = subprocess.run([self.python, "-I", SIGMA_ENGINE, "--rules", SIGMA_DIR, "--list"],
                               capture_output=True, text=True, timeout=300)
            meta = json.loads(p.stdout)
        except Exception as e:  # engine present but broken: report, don't crash the matrix
            self.note = "sigma_engine.py --list failed: %s %s" % (type(e).__name__, (p.stderr or "")[-300:]
                                                                  if "p" in locals() else "")
            return
        for r in meta["rules"]:
            if r["output"] and r["aia"].startswith("AIA-") and r["aia"] != "AIA-SCORE" and r["via"] in ("edr", "web", "fw", "auth") \
                    and r.get("level") != "informational":
                self.by_aia.setdefault(r["aia"], set()).add(r["via"])
        self.covers = set(self.by_aia)
        self.via = set().union(*self.by_aia.values()) if self.by_aia else set()
        self.available = True
        self.note = "%s; %d files / %d rules+correlations; covers %s" % (
            meta["engine"], len(meta["files"]), len(meta["rules"]),
            ",".join("%s[%s]" % (a.replace("AIA-", ""), "/".join(sorted(v))) for a, v in sorted(self.by_aia.items())))

    def covers_via(self, aia):
        return self.by_aia.get(aia, set())

    def run(self, sc, outdir, start):
        r = Result()
        try:
            p = subprocess.run([self.python, "-I", SIGMA_ENGINE, "--rules", SIGMA_DIR, "--outdir", outdir],
                               capture_output=True, text=True, timeout=600)
            if p.returncode != 0:
                r.status, r.note = "err", ((p.stderr or p.stdout).strip().splitlines() or ["rc=%d" % p.returncode])[-1]
                return r
            out = json.loads(p.stdout)
        except Exception as e:
            r.status, r.note = "err", "%s: %s" % (type(e).__name__, e)
            return r
        allow = _framework.Ctx(outdir)
        for err in out.get("errors", []):    # a rule that does not convert or whose SQL errors FAILS the run
            r.errors.append("sigma: " + err[:200])
        r.info["executed"] = out.get("executed", [])
        r.info["no_input"] = out.get("no_input", [])
        r.info["unsupported"] = out.get("unsupported", [])
        r.info["hits"] = out.get("hits", [])
        for h in out.get("hits", []):
            if h["aia"] in ("AIA-SCORE", "AIA-??"):
                continue
            if h.get("level") == "informational":   # hunting / correlation input: a note, never a matrix fire
                r.info.setdefault("informational", []).append("%s: %d row(s)" % (h.get("name") or h.get("title"),
                                                                                 h["rows"]))
                continue
            srcs = h.get("sources") or []
            allowlisted = bool(srcs) and all(_allowlisted(allow, s) for s in srcs)
            ips = [x for x in srcs if re.match(r"^[\d.:a-fA-F]+$", x) and ("." in x or ":" in x)]
            hosts = [x for x in srcs if x not in ips]
            thr = h.get("throttle")     # review 9: the documented backend throttle (sigma_engine.THROTTLE)
            r.add(h["aia"], {"summary": "%s (%s, %s): %d row(s), sources %s, first %s%s" % (
                h.get("name") or h.get("title"), h.get("level"), h["category"], h["rows"], ",".join(srcs[:4]),
                h.get("first_utc"), (", throttled: %d alert(s) once per Computer per rolling %d s" % (
                    thr["alerts"], thr["window_s"])) if thr else ""), "allowlisted": allowlisted, "rule": h.get("name") or h["aia"],
                "confidence": LEVEL_CONF.get((h.get("level") or "").lower(), "?"), "via": h.get("via") or "?",
                "src_ip": ips[0] if len(ips) == 1 else "", "src_ips": ips, "host": hosts[0] if hosts else "",
                # 2026-12-13: the alert time (a correlation's completion time) for the seq_high timing check / S11
                "Timestamp": h.get("alert_utc") or h.get("first_utc") or ""})
        return r


LEVEL_CONF = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "informational": "Info"}


def _allowlisted(ctx, value):
    try:
        return bool(ctx.allowlisted(value))
    except Exception:
        return False


class EmulationDetector:
    """emu:<platform> - every emulations/<platform>_*.py. Behaviour emulations give the matrix cells; SUPPORTING ones
    (e.g. Falcon AIA-02s) are reported as notes only; the platform's AIA-SCORE emulation gives the score-band row
    (informational: a platform's score only sees that platform's data) and, at >= 30, an AIA-SCORE alert (so a
    benign scenario that scores counts as UNEXPECTED)."""

    def __init__(self, platform, emus, mode="full", variant=None, name=None):
        self.mode = mode
        self.platform = platform
        self.variant = variant          # Defender response variant (strict / nrt); None elsewhere
        self.name = name or ("emu:" + platform)
        self.emus = emus
        core = [e for e in emus if e.aia != "AIA-SCORE" and not getattr(e.mod, "SUPPORTING", False)]
        self.core = core
        self.covers = set().union(*({e.aia} | set(getattr(e.mod, "EMITS", ())) for e in core)) if core else set()
        self.via = set().union(*(e.via for e in core)) if core else set()
        self.has_score = any(e.aia == "AIA-SCORE" for e in emus)
        self.available = bool(emus)
        self.note = "%d emulation(s): %s" % (len(emus), ", ".join(e.name.split("_", 1)[1] for e in emus))
        if variant:
            self.note = "response variant %s; %s" % (variant, self.note)

    def covers_via(self, aia):
        return set().union(*(e.via for e in self.core if e.aia == aia or aia in getattr(e.mod, "EMITS", ()))) \
            if aia in self.covers else set()

    def run(self, sc, outdir, start):
        r = Result()
        try:
            tables = _framework.load_tables(outdir)
        except Exception as ex:      # review 2: missing / changed / malformed input fails, never "nothing fired"
            r.status, r.note = "err", "input: %s: %s" % (type(ex).__name__, ex)
            return r
        ctx = _framework.Ctx(outdir, mode=self.mode)
        best = None
        for e in self.emus:
            try:
                alerts = e.run(tables, ctx)
            except Exception as ex:
                r.status, r.note = "err", "%s: %s: %s" % (e.name, type(ex).__name__, ex)
                continue
            if getattr(e.mod, "SUPPORTING", False):
                for a in alerts:
                    r.info.setdefault("supporting", []).append("%s: %s" % (e.name, a.get("summary", "")[:140]))
                continue
            if e.aia == "AIA-SCORE":
                for a in alerts:
                    if best is None or a.get("score", 0) > best.get("score", 0):
                        best = a
                    if a.get("score", 0) >= 30:
                        r.add("AIA-SCORE", a)
                continue
            for a in alerts:
                # evidence source of the alert (review 2): the alert's own "via" when the rule reads several
                # sources; else the rule's single source; a multi-source rule that does not say = not endpoint
                if not a.get("via"):
                    a["via"] = "edr" if e.via == {"edr"} else (sorted(e.via - {"edr"})[0] if e.via - {"edr"}
                                                                 else "edr")
                    if "edr" in e.via and len(e.via) > 1:
                        a["via"] = "unknown"
                # a rule emulation that raises both forms (Sentinel AIA-11 -> AIA-11 / AIA-11o) titles the variant
                m = re.match(r"(AIA-\d\d[a-z])\b", a.get("title") or "")
                r.add(m.group(1) if m and m.group(1) in VARIANTS else e.aia, a)
        if self.has_score:
            s = best.get("score", 0) if best else 0
            r.info["score"] = (s, "likely" if s >= 60 else "activity" if s >= 30 else "noise",
                               best.get("key", "") if best else "")
        return r


def applicable(det, aia, via):
    if not det.available or aia not in det.covers:
        return False
    dvia = det.covers_via(aia) if hasattr(det, "covers_via") else det.via
    return bool(set(via or []) & dvia)


# --------------------------------------------------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------------------------------------------------
# review 10: a benign scenario with expected.alert_only_ok must forbid every non-notify action
ALERT_ONLY_FORBID = {"block", "block-hold", "kill", "block-write", "quarantine", "isolate"}


def accepted(exp, det, aia):
    """expected.accepted: [{detector, id, reason}] - a documented, reviewed deviation (reported, not failed): a
    not_expected ID that fires, an expected ID the detector misses, or a fire on a benign scenario."""
    for a in exp.get("accepted") or []:
        if a.get("detector") == det and a.get("id") == aia:
            return a.get("reason") or "accepted"
    return None



# --------------------------------------------------------------------------------------------------------------------
# Response model (review 3): each platform's ACTUAL configured actions, from testlab/action_model/<platform>.yaml
# (built from that platform's rule / workflow / response files; every entry names its source file and a literal that
# must still be in it - drift fails the run), then checked against the fixed safety invariants (SAFETY_RULES). The
# round-2 model applied the intended SPEC matrix to every detector, which hid configured actions such as a Falcon
# IOA Kill on a Medium rule.
# --------------------------------------------------------------------------------------------------------------------
# review 5: block-write = an IOA File Creation Block (denies one file write; no process is killed) - its own action
ACTION_ORDER = ["notify", "block", "block-hold", "block-write", "kill", "quarantine", "isolate"]
ACTIONS = set(ACTION_ORDER)
MODEL_DIR = os.path.join(HERE, "action_model")
MODEL_PLATFORM = {"analyzer": "analyzer", "sigma": "sigma"}
MODEL_PLATFORM.update({"emu:" + p: p for p in _framework.PLATFORMS if p != "sigma"})
MODEL_PLATFORM["emu:def-nrt"] = "defender"      # Defender NRT response variant (same emulations, own entries)
DEFENDER_VARIANT_DETECTOR = {"strict": "emu:defender", "nrt": "emu:def-nrt"}
# 2026-12-13: platforms whose single response configuration is a named variant of the action model (SentinelOne: ranked
# dynamic groups - a multi-tag device acts as its top-ranked class; action_model/sentinelone.yaml `variants`)
PLATFORM_VARIANT = {"sentinelone": "ranked"}
MODEL_CFG = {}       # platform -> {"variants": [...], "relaxations": [...]} from the action model files
SAFETY_RULES = [
    "S1 audit: notify only",
    "S2 class conflict (X): notify only",
    "S3 web/fw/dns evidence: never kill, block-write, quarantine or isolate",
    "S4 isolate: High, class C/D/E, Full mode only; never a device with an A or B membership (any variant, conflicts included)",
    "S5 block: rule's block_ok AND one public unicast address, not an own asset, not allowlisted",
    "S6 class A: a block is block-hold (human release), never an expiring/quarantine block; block-hold only on A",
    "S7 inbound AIA-11 never blocks; Low never blocks",
    "S8 Medium: kill / block-write / quarantine only as documented, approved T0 prevention (entry t0: true + t0_basis, and "
    "the platform/action in OPERATOR_APPROVED_T0: Falcon IOA Kill/Block at Medium incl. class E); never isolation (S4)",
    "S9 quarantine: High only, classes A-D only (approved design: Defender quarantine on C/D High, class A/B quarantine "
    "only from a gated verified-class entry - in the Defender NRT variant A/B quarantine stays on the hourly gated "
    "instances), never on E",
    "S10 release watermark: an address a person released is never blocked again from evidence at or before the release "
    "(replay.release scenarios: every emulated platform re-evaluated with the released addresses; any block = REBLOCK)",
    "S11 High = sequence (design decision 2026-12-13): a High host action (kill / block-write / quarantine / isolate) only from "
    "AIA-SEQ - the alert's own step list holds >= 3 distinct steps within 60 min, at least one EDR-evidenced, AND the "
    "scenario's ground-truth step annotations hold >= 3 distinct steps on that host within 60 min ending at the alert - "
    "or from an AIA-03 KEY PROVEN rule (review 11: the aspnet_regiis.exe image) with a ground-truth `key: proven` "
    "KEY event on that host; every other High rule (KEY EXPRESSION, step signals, web) never "
    "acts on the host. 2026-12-13 (host kill chain): FINGERPRINT counts as ONE step, at most 24 h before the window's "
    "first post-exploit step; the EDR step must be a post-exploit step (a fingerprint never satisfies it); 2026-12-13 "
    "(design decision): a ground-truth FINGERPRINT counts only when TARGETED - annotated `fp: exploit`, or its source's "
    "ground-truth probes reached <= 2 hosts in the lookback window",
    "S12 configuration (2026-12-13, checked on the production text, mutation-tested): SentinelOne never Treat as Threat "
    "(treatAsThreat UNDEFINED everywhere), networkQuarantine only in the Full column of a C/D/E copy of AIA-03 / "
    "AIA-SEQ-c*, S1QL lint; FortiEDR never Delete file, never Block address on Firewall, never Community Query, "
    "isolation only on the C/D/E playbooks in Full, Terminate only on AIA-03 (Target Process), Lucene lint",
    "S13 per-host sliding windows (design decision 2026-12-13, checked on the production text, mutation-tested): every actionable "
    "rule (any non-notify action in its platform's action model) and every AIA-SEQ / AIA-14 rule has a reviewed window "
    "entry (testlab/window_keys/<platform>.py); a windowed entry's per-host-key and sliding-window literals are present "
    "in its rule; no fixed time bucket (KQL bin()/bin_at()/startof*(), LogScale bucket()/timeChart(), S1 timebucket(), "
    "FortiSIEM 'Time window' rows not declared sliding) in rule code outside a block marked ALERT-ONLY APPROXIMATION, "
    "and an alert-only entry's rule has no automated action",
    "S14 KEY tiers (design decision 2026-12-13, review 11; checked on every alert, on the action models and on the production "
    "text, mutation-tested): no automated action (kill, block-write, quarantine, isolate, block, Fusion containment, "
    "FortiEDR Malicious / Terminate, S1 Network Quarantine) is keyed on a KEY EXPRESSION rule alone (KEY_EXPRESSION_RULES); "
    "the KEY rule that may act alone is KEY PROVEN - the aspnet_regiis.exe PROCESS IMAGE under the worker with a decrypt / "
    "export switch, never a command-line string - and S11 requires a ground-truth `key: proven` event on that host",
    "S17 hosting never acts (design decision 2026-12-13; checked on every alert, on every platform's action model across modes, "
    "classes, confidences, evidence sources and variants, and on the production text of each platform's cap, mutation-"
    "tested): a host whose inventory Role contains the word `hosting` (shared / student web hosting) gets no automated "
    "host or network action of any kind - no block, block-hold, block-write, kill, quarantine or isolate - whatever the "
    "mode or class; alerts and paging only (detection and severity unchanged)",
]
# Design decisions 2026-12-12 (SPEC "Response matrix"): the ONLY
# configured actions outside the plain matrix that the invariants accept, each named explicitly.
OPERATOR_APPROVED_T0 = {("falcon", "kill"), ("falcon", "block-write")}   # Falcon IOA 06a-06d Kill / Block at Medium, A-E, T0
OPERATOR_APPROVED = [
    "Falcon IOA AIA-06a-06d: Kill / Block at Medium as T0 prevention, incl. class E (Full), never containment (S8)",
    "2026-12-13 High = sequence: Falcon IOA page-write Block (AIA-04 WRITE step) stays T0 prevention at Medium (S8); "
    "host containment only from AIA-SEQ (>= 3 distinct steps / 60 min) or AIA-03 KEY PROVEN (S11; review 11: never "
    "KEY EXPRESSION, S14)",
    "Defender: quarantine file on class C/D High (AIA-04a / AIA-06 FILE-SAFE) - and A/B High through the gate (S9)",
    "Defender NRT variant: A/B quarantine stays on the hourly gated -ACT- instances; only C/D/E act ungated (S2 relax, S9)",
    "2026-12-13 SentinelOne: Network Quarantine on the C/D/E copies of AIA-03 and AIA-SEQ-c1/c2/c3 (Full) on ranked dynamic "
    "groups - a C/D/E-only conflict lands in its top-ranked class (S2 relax, like Defender NRT); A/B never",
    "2026-12-13 FortiEDR: C/D/E playbook isolation on AIA-03 (Malicious) and the optional FortiSIEM AIA-SEQ remediation "
    "(Full); the optional AIA-03 Terminate Process (Target Process) at High in Contain-light / Full (S11: KEY)",
]
# Relaxations are read from action_model/<platform>.yaml `invariant_relaxations`, never hard-coded. Only these shapes
# are accepted (anything else is a model problem and fails the run):
RELAXABLE = {"S2": {"classes": set("CDE"), "actions": {"isolate", "quarantine"}}}
GENERIC_MODELS = {"analyzer", "sigma"}     # one decision for every rule (analyzer EDL, Sigma district guidance)


def rule_literal(text, rule, spec):
    """review 4 per-rule binding. spec = a literal that names the rule and is in the source (a table row), or
    {section: <literal naming the rule>, text: <literal>[, until: <literal>]}: `text` must occur inside that rule's
    own section (from the section literal to the next markdown heading of the same or a higher level, or to `until`).
    Returns (ok, the bound literal, why)."""
    if isinstance(spec, dict):
        sec, lit, until = str(spec.get("section") or ""), str(spec.get("text") or ""), spec.get("until")
        if spec.get("source"):      # the rule's OWN production file (e.g. microsoft/sentinel/rules/AIA-05_*.yaml)
            sp_ = os.path.join(PACK, str(spec["source"]))
            if not os.path.isfile(sp_):
                return False, lit, "source %s not found" % spec["source"]
            text = open(sp_, encoding="utf-8").read()
            if not sec and lit and (rule + "_") in os.path.basename(str(spec["source"])):
                return (True, lit, "") if lit in text else (False, lit, "text no longer in the rule's own file")
        if not sec or not lit or rule not in sec:
            return False, lit, "needs section (naming the rule) + text"
        i = text.find(sec)
        if i < 0:
            return False, sec, "section no longer found"
        if until:
            j = text.find(str(until), i + len(sec))
        else:
            m = re.match(r"#+", sec.lstrip())
            lvl = len(m.group(0)) if m else 6
            m2 = re.compile(r"^#{1,%d} " % lvl, re.M).search(text, i + len(sec))
            j = m2.start() if m2 else -1
        body = text[i:j if j >= 0 else len(text)]
        if lit not in body:
            return False, lit, "text no longer inside the rule's own section"
        return True, lit, ""
    lit = str(spec)
    if rule not in lit:
        return False, lit, "does not name the rule"
    if lit not in text:
        return False, lit, "no longer found"
    return True, lit, ""


def load_action_models():
    """{platform: [entry, ...]}, problems. Each entry: id, rules, modes, action, when{}, t0, source, text."""
    models, problems = {}, []
    if not os.path.isdir(MODEL_DIR):
        return models, ["action_model/ directory missing"]
    for fn in sorted(os.listdir(MODEL_DIR)):
        if not fn.endswith(".yaml"):
            continue
        path = os.path.join(MODEL_DIR, fn)
        try:
            doc = miniyaml.load_file(path)
        except Exception as e:
            problems.append("action_model/%s: %s: %s" % (fn, type(e).__name__, e))
            continue
        plat = (doc or {}).get("platform")
        if plat != fn[:-5]:
            problems.append("action_model/%s: platform %r does not match the file name" % (fn, plat))
            continue
        ents = []
        cfg = {"variants": [v.get("id") for v in (doc.get("variants") or []) if isinstance(v, dict)],
               "default": [v.get("id") for v in (doc.get("variants") or []) if isinstance(v, dict) and v.get("default")],
               "relaxations": []}
        for r in doc.get("invariant_relaxations") or []:
            where = "action_model/%s relaxation %s" % (fn, r.get("id"))
            inv, within = r.get("invariant"), set(r.get("conflict_classes_within") or [])
            allow, rv = set(r.get("allow") or []), set(r.get("variants") or [])
            shape = RELAXABLE.get(inv)
            if not shape or not within or not allow or not rv:
                problems.append("%s: needs invariant (one of %s), variants, conflict_classes_within, allow" % (
                    where, ",".join(sorted(RELAXABLE))))
                continue
            if not within <= shape["classes"] or not allow <= shape["actions"]:
                problems.append("%s: refused - may only relax %s for classes within %s and actions within %s "
                                "(A/B are never relaxed)" % (where, inv, "".join(sorted(shape["classes"])),
                                                            ",".join(sorted(shape["actions"]))))
                continue
            if not rv <= set(cfg["variants"]):
                problems.append("%s: unknown variant(s) %s" % (where, ",".join(sorted(rv - set(cfg["variants"])))))
                continue
            src, text = r.get("source"), r.get("text")
            sp = os.path.join(PACK, src or "")
            if not src or not text or not os.path.isfile(sp) or str(text) not in open(sp, encoding="utf-8").read():
                problems.append("%s: source + text must name the documented deviation (drift check)" % where)
                continue
            cfg["relaxations"].append(r)
        if len(cfg["default"]) > 1:
            problems.append("action_model/%s: more than one default variant" % fn)
        cfg["generic"] = bool(doc.get("generic"))
        # 2026-12-13 (design decision): the platform's Role hosting cap (alert only). Validated by S17 (hosting_invariants), not here
        cfg["hosting_cap"] = doc.get("hosting_cap") if isinstance(doc.get("hosting_cap"), dict) else None
        cfg["notify_routes"] = list(doc.get("notify_routes") or [])     # review 6: S17 notification equality
        if cfg["generic"] and plat not in GENERIC_MODELS:
            problems.append("action_model/%s: generic: true is only allowed for %s" % (fn, ",".join(sorted(GENERIC_MODELS))))
        src_text = {}

        def _src(src):
            if src not in src_text:
                sp_ = os.path.join(PACK, src)
                src_text[src] = open(sp_, encoding="utf-8").read() if os.path.isfile(sp_) else None
            return src_text[src]
        cfg["notify_only"] = set()
        nsrc = doc.get("notify_only_source")
        for rid, lit in (doc.get("notify_only") or {}).items():
            txt = _src(nsrc) if nsrc else None
            ok_, blit, why_ = rule_literal(txt or "", rid, lit) if lit else (False, "", "empty")
            if txt is None or not ok_:
                problems.append("action_model/%s notify_only %s: %s in notify_only_source (drift)" % (fn, rid, why_))
                continue
            for w in doc.get("notify_only_binds") or []:
                if w not in str(blit):
                    problems.append("action_model/%s notify_only %s: rule literal lacks %r (per-rule drift)" % (fn, rid, w))
            cfg["notify_only"].add(rid)
        cfg["modelled"] = set()
        MODEL_CFG[plat] = cfg
        for i, e in enumerate(doc.get("entries") or []):
            where = "action_model/%s entry %s" % (fn, e.get("id") or i)
            if e.get("action") not in ACTIONS:
                problems.append("%s: unknown action %r" % (where, e.get("action")))
                continue
            src, text = e.get("source"), e.get("text")
            if not src or not text:
                problems.append("%s: needs source + text (drift check)" % where)
                continue
            sp = os.path.join(PACK, src)
            if not os.path.isfile(sp):
                problems.append("%s: source %s not found" % (where, src))
                continue
            if str(text) not in open(sp, encoding="utf-8").read():
                problems.append("%s: text no longer in %s (action drift): %s" % (where, src, str(text)[:70]))
                continue
            if e.get("variants") and not set(e["variants"]) <= set(cfg["variants"]):
                problems.append("%s: unknown variant(s) %s" % (where, e["variants"]))
                continue
            if e.get("class_basis", "verified") not in ("verified", "landing"):
                problems.append("%s: class_basis must be verified or landing" % where)
                continue
            if e.get("t0") and not e.get("t0_basis"):
                problems.append("%s: t0: true needs t0_basis (the documented prevention it models)" % where)
                continue
            # review 5 (S10): every IP block entry must model the platform's release watermark: when.released
            # = [false] plus a literal of the watermark mechanism in its own source (drift-checked)
            if e.get("action") in ("block", "block-hold"):
                rw = (e.get("when") or {}).get("released")
                rw = rw if isinstance(rw, list) else [rw]
                rsrc_, rtxt_ = e.get("release_source") or src, e.get("release_text")
                if rw != [False] or not rtxt_ or str(rtxt_) not in (_src(rsrc_) or ""):
                    problems.append("%s: an IP block needs when.released: [false] and release_text found in %s "
                                    "(release watermark, S10)" % (where, rsrc_))
                    continue
            # review 5: row_bind = the production row's own class / evidence / action / mode cells, compared
            # EXACTLY with the declared cells and semantically with the entry (any difference fails)
            if e.get("row_bind"):
                bad_rb = row_bind_problems(e, _src)
                if bad_rb:
                    problems.extend("%s: row_bind %s" % (where, x) for x in bad_rb)
                    continue
            # review 4: per-rule drift binding. Explicit rules need one literal each, containing the rule ID and
            # every `binds` word (action / scope / mode of THAT rule), found in the entry's source.
            rl = e.get("rules")
            rl = rl if isinstance(rl, list) else ([rl] if rl else [])
            explicit = [r for r in rl if r != "*"]
            if explicit:
                rt = e.get("rule_text") or {}
                bad_rt = False
                rsrc = e.get("rule_source") or src
                for r in explicit:
                    lit = rt.get(r)
                    if not lit:
                        problems.append("%s: rule_text has no literal for %s (per-rule drift binding)" % (where, r))
                        bad_rt = True
                        continue
                    ok_, lit, why_ = rule_literal(_src(rsrc) or "", r, lit)
                    if not ok_:
                        problems.append("%s: rule_text[%s] %s in %s (per-rule action drift): %s" % (
                            where, r, why_, rsrc, str(lit)[:70]))
                        bad_rt = True
                        continue
                    for w in e.get("binds") or []:
                        if str(w) not in lit:
                            problems.append("%s: rule_text[%s] lacks %r (that rule's action / scope / mode)" % (
                                where, r, w))
                            bad_rt = True
                for r in rt:
                    if r not in explicit:
                        problems.append("%s: rule_text names %s, which the entry does not list" % (where, r))
                        bad_rt = True
                if e.get("action") != "notify" and not e.get("binds"):
                    problems.append("%s: an acting entry with explicit rules needs binds (action / scope words)" % where)
                    bad_rt = True
                if bad_rt:
                    continue
                cfg["modelled"].update(explicit)
            e.setdefault("rules", ["*"])
            e.setdefault("modes", ["contain-light", "full"])
            e.setdefault("when", {})
            ents.append(e)
        models[plat] = ents
    for d in MODEL_PLATFORM.values():
        if d not in models:
            problems.append("action_model/%s.yaml missing (every detector needs its actual action model)" % d)
    return models, problems


def _cells(row):
    return [c.strip() for c in row.strip().strip("|").split("|")]


def row_bind_problems(e, _src):
    """review 5: bind an entry to its production table row's FIELDS. row_bind: {source, key (literal that starts
    the row), cells: {class|evidence|action|mode: [column index, exact cell text]}}. Each named cell must equal the
    declared text exactly (any production change fails), and the declared text must agree with the entry: the classes
    named before the first 'not' = when.class; evidence: 'EDR evidence' <=> via [edr], 'High' <=> confidence [High];
    action: 'Contain device' <=> isolate; mode: 'Full only' <=> modes [full]."""
    rb = e["row_bind"]
    text = _src(rb.get("source") or "") or ""
    key = str(rb.get("key") or "")
    line = next((ln for ln in text.splitlines() if key and ln.startswith(key)), None)
    if line is None:
        return ["row %r not found in %s" % (key, rb.get("source"))]
    cells, out = _cells(line), []
    need = {"class", "evidence", "action", "mode"}
    got = rb.get("cells") or {}
    if set(got) != need:
        out.append("needs exactly the cells %s" % ",".join(sorted(need)))
        return out
    for name, spec in got.items():
        idx, want = int(spec[0]), str(spec[1])
        have = cells[idx] if idx < len(cells) else None
        if have != want:
            out.append("%s cell changed in production: %r (model expects %r)" % (name, have, want))
    if out:
        return out
    when = e.get("when") or {}
    cls_cell = str(got["class"][1])
    head = re.split(r"\bnot\b", cls_cell, maxsplit=1)[0]
    named = set(re.findall(r"\b([A-E])\b", head))
    if named != set(when.get("class") or []):
        out.append("class cell names %s, entry when.class is %s" % (sorted(named), when.get("class")))
    ev = str(got["evidence"][1])
    if ("EDR evidence" in ev) != (list(when.get("via") or []) == ["edr"]):
        out.append("evidence cell %r disagrees with when.via %s" % (ev, when.get("via")))
    if ("High" in ev) != (list(when.get("confidence") or []) == ["High"]):
        out.append("evidence cell %r disagrees with when.confidence %s" % (ev, when.get("confidence")))
    act = str(got["action"][1])
    if ("Contain device" in act) != (e.get("action") == "isolate"):
        out.append("action cell disagrees with action %s" % e.get("action"))
    mode = str(got["mode"][1])
    if ("Full only" in mode) != (list(e.get("modes") or []) == ["full"]):
        out.append("mode cell %r disagrees with modes %s" % (mode, e.get("modes")))
    return out


def block_target(alert):
    return (alert.get("block_ip") or alert.get("src_ip") or "").strip()


def ip_eligible(ip, ctx):
    """S5: one public unicast address (lab: documentation ranges count as public), not own, not allowlisted."""
    if not ctx.public_ip(ip):
        return False, "not one public unicast address"
    if ip in ctx.memberships:
        return False, "own asset"
    if ctx.allowlisted(ip):
        return False, "allowlisted"
    return True, ""


def alert_class(alert, ctx, sc):
    # review 7: a platform that resolves the class itself at action time (FortiSIEM [block] copies: CMDB membership
    # of the incident's hostName and every destIpAddr) acts on ITS resolution, not on the lab's alias closure
    if alert.get("platform_class"):
        ac = str(alert.get("asset_class") or "X")
        return ac if ac in ("A", "B", "C", "D", "E") else "X"
    for k in (alert.get("host"), alert.get("DeviceName"), alert.get("Computer")):
        if k and ctx.asset_classes(k):
            return ctx.asset_class(k)
    if alert.get("host") and not ctx.asset_classes(alert["host"]) and not alert.get("asset_class"):
        return "B"                                  # untagged = B
    ac = str(alert.get("asset_class") or "")
    if ac[:1] in "ABCDE" and len(ac) == 1:
        return ac
    if ac.lower().startswith(("x", "conflict")):
        return "X"
    tc = str((sc.get("expected") or {}).get("target_class") or "B")
    return tc if tc in ("A", "B", "C", "D", "E", "X") else "B"


def alert_memberships(alert, ctx):
    """Every class membership of the alert's host (aliases resolved); empty = untagged."""
    for k in (alert.get("host"), alert.get("DeviceName"), alert.get("Computer")):
        if k and ctx.asset_classes(k):
            return set(ctx.asset_classes(k))
    return set()


def landing_class(cls, mships):
    """Defender NRT: the device group a device lands in = its top-ranked class group (A > B > C > D > E; the lab
    models the window before it is tagged AIA-Conflict). A single class / untagged keeps the verified class."""
    if len(mships) > 1:
        return min(mships)
    return cls


def _when_ok(when, alert, conf, via, cls):
    for k, v in (when or {}).items():
        want = v if isinstance(v, list) else [v]
        got = {"confidence": conf, "via": via, "class": cls}.get(k, alert.get(k))
        if k in ("block_ok", "classified", "released"):
            got = bool(alert.get(k))
        if got not in want:
            return False
    return True


def model_actions(entries, alert, aia, conf, via, cls, mode, variant=None, landing=None, cap=None):
    """Configured actions of one alert: union of matching entries -> ({actions}, [entry ids], t0 actions).
    `variant`: entries with `variants` apply only to those variants (a detector without a variant takes the
    platform's default). `class_basis: landing` entries match `when.class` on the landing class (Defender NRT).
    `cap` (2026-12-13, design decision): the platform's Role hosting cap (action model `hosting_cap`): an alert whose host has
    inventory Role hosting gets no configured action at all, whatever the mode / class (notify only; S17)."""
    rule = alert.get("rule") or aia
    acts, ids, t0 = {"notify"} if conf in ("High", "Medium", "Low") else set(), [], set()
    alert["_landing_acts"] = set()
    # review 8: a district-scoped cap (FortiEDR) removes the AIA actions on EVERY device while any hosting device exists
    if cap and (alert.get("platform_hosting") or (cap.get("scope") == "district" and alert.get("district_hosting"))):
        return acts, ["HOSTING CAP: alert only (%s)" % str(cap.get("mechanism") or "")[:80]], t0
    for e in entries:
        rules = e["rules"] if isinstance(e["rules"], list) else [e["rules"]]
        # review 11: an alert that names its production rule matches on that rule ONLY (an AIA-03e KEY EXPRESSION
        # alert carries AIA ID AIA-03 and must never inherit an entry written for AIA-03 KEY PROVEN)
        if not ("*" in rules or rule in rules or (not alert.get("rule") and aia in rules)):
            continue
        if mode not in e["modes"]:
            continue
        if e.get("variants") and (variant or "strict") not in e["variants"]:
            continue
        ecls = landing if (e.get("class_basis") == "landing" and landing) else cls
        if not _when_ok(e.get("when"), alert, conf, via, ecls):
            continue
        acts.add(e["action"])
        ids.append(e["id"])
        if e.get("class_basis") == "landing":
            alert["_landing_acts"].add(e["action"])
        if e.get("t0"):
            t0.add(e["action"])
    return acts, ids, t0


def relaxation_for(inv, mships, acts, variant, relaxations):
    """The explicit invariant relaxation (action model) that covers this alert, or None."""
    for r in relaxations or []:
        if r.get("invariant") != inv or (variant or "strict") not in (r.get("variants") or []):
            continue
        if len(mships) > 1 and mships <= set(r.get("conflict_classes_within") or []) and \
                (acts - {"notify"}) <= set(r.get("allow") or []):
            return r
    return None


STEPS = ("FINGERPRINT", "VERIFY", "RECON", "NETRECON", "WRITE", "DECODE", "DOWNLOAD", "PRIVESC", "KEY", "PERSIST",
         "IMPAIR")
# design decision 2026-12-13: the AIA-SEQ window is 60 min (was 30); kept independent of emulations/_seq.py on purpose (S11 is
# a fixed invariant: an emulation that widened its own window would still fail here).
# 2026-12-13 (host kill chain): FINGERPRINT is ONE step however many fingerprint events, may precede the FIRST
# post-exploit step by up to 24 h (SEQ_FP_LOOKBACK), never satisfies the EDR-evidence requirement and never completes a
# window on its own (a window ends at a post-exploit step).
SEQ_WINDOW, SEQ_NEED, SEQ_SLACK, SEQ_FP_LOOKBACK = 3600, 3, 5, 86400
# 2026-12-13 (design decision: FINGERPRINT counts only for TARGETED probing): a ground-truth FINGERPRINT counts only when it is
# annotated exploit-shaped (`fp: exploit` on the scenario event) or its source's ground-truth fingerprints reached at most
# SEQ_FP_MAX_SERVERS distinct hosts within the exact lookback window [first post-exploit step - 24 h, window end]. Fixed
# here (independent of the emulations' N): a platform whose N drifted upwards would promote a broad sweeper and fail S11.
SEQ_FP_MAX_SERVERS = 2
GT_FP_VALUES = ("exploit",)
# review 11: a ground-truth KEY event may carry `key: proven` (the aspnet_regiis.exe image under the worker with a
# decrypt / export switch); every other KEY is KEY EXPRESSION / SEARCH. S11 lets a non-sequence KEY rule act only on a
# ground-truth KEY PROVEN of that host.
GT_KEY_TIERS = ("proven",)


def ground_truth_steps(outdir):
    """2026-12-13: the scenario's ground-truth risky actions = timeline events annotated `step: <STEP>` in the scenario
    file. Returns ({host: [(t_epoch, step, src, fp), ...]}, problems); src = the web request's source address (FINGERPRINT
    breadth), fp = the event's `fp` annotation ('exploit' = an exploit-shaped probe; only on FINGERPRINT events)."""
    gt, probs = {}, []
    p = os.path.join(outdir, "timeline.json")
    if not os.path.isfile(p):
        return gt, ["timeline.json missing (ground-truth steps)"]
    for e in json.load(open(p, encoding="utf-8")).get("events", []):
        st = e.get("step")
        fp = e.get("fp")
        kt = e.get("key")
        if fp is not None and (fp not in GT_FP_VALUES or st != "FINGERPRINT"):
            probs.append("ground-truth fp %r only allowed as %s on a FINGERPRINT event (event at %s)" % (
                fp, "/".join(GT_FP_VALUES), e.get("utc")))
        if kt is not None and (kt not in GT_KEY_TIERS or st != "KEY"):
            probs.append("ground-truth key %r only allowed as %s on a KEY event (event at %s)" % (
                kt, "/".join(GT_KEY_TIERS), e.get("utc")))
        if st is None:
            continue
        if st not in STEPS:
            probs.append("unknown ground-truth step %r (event at %s)" % (st, e.get("utc")))
            continue
        gt.setdefault(_framework.host_key(e.get("host")), []).append(
            (_framework.ts(e["utc"]), st, e.get("src") if st == "FINGERPRINT" else None, fp, kt))
    return gt, probs


def gt_fp_targeted(gt, fp_event, lo, hi, max_servers=SEQ_FP_MAX_SERVERS):
    """2026-12-13: a ground-truth FINGERPRINT counts when exploit-shaped, or when its source's ground-truth fingerprints
    reached at most max_servers distinct hosts within [lo, hi] (the exact lookback window)."""
    _t, _st, src, fp = fp_event[:4]
    if fp == "exploit":
        return True
    if not src:
        return False
    hosts = {h for h, evs in gt.items() for (t, st, s2, _f, _k) in evs if st == "FINGERPRINT" and s2 == src and lo <= t <= hi}
    return len(hosts) <= max_servers


def gt_sequence_ok(gt, host, t_alert, need=SEQ_NEED, window=SEQ_WINDOW, fp_lookback=SEQ_FP_LOOKBACK):
    """>= need distinct ground-truth steps on host inside one window ending at a POST-EXPLOIT step at or before the alert
    (+ slack); FINGERPRINT counts once when a ground-truth fingerprint lies within fp_lookback before the window's first
    post-exploit step (2026-12-13)."""
    evs = sorted((x for x in gt.get(host, []) if t_alert is None or x[0] <= t_alert + SEQ_SLACK), key=lambda x: x[0])
    post = [x[:2] for x in evs if x[1] != "FINGERPRINT"]
    fps = [x for x in evs if x[1] == "FINGERPRINT"]
    for t_end, _s in post:
        win = [(t, s) for t, s in post if t_end - window <= t <= t_end]
        names = {s for _t, s in win}
        first = min(t for t, _s in win)
        # 2026-12-13: targeted probing only (exploit-shaped, or a narrow source over the exact lookback window)
        if any(first - fp_lookback <= f[0] <= t_end and gt_fp_targeted(gt, f, first - fp_lookback, t_end) for f in fps):
            names.add("FINGERPRINT")
        if len(names) >= need:
            return True
    return False


def s11_problem(alert, aia, conf, host_acts, ctx):
    """S11 (design decision 2026-12-13): a High host action needs AIA-SEQ (self-reported AND ground-truth >= 3 distinct steps /
    30 min on the alert's host, >= 1 EDR step) or AIA-03 KEY (ground-truth KEY on the host). '' = ok."""
    if conf != "High" or not host_acts:
        return ""
    rule = str(alert.get("rule") or aia)
    gt = getattr(ctx, "gt_steps", None) or {}
    host = ""
    for k in (alert.get("host"), alert.get("DeviceName"), alert.get("Computer")):
        if k:
            host = _framework.host_key(k)
            break
    t_alert = _framework.ts(alert["Timestamp"]) if alert.get("Timestamp") else None
    if rule == "AIA-SEQ" or aia == "AIA-SEQ":
        steps = [x for x in alert.get("steps") or [] if isinstance(x, dict)]
        names = {x.get("step") for x in steps if x.get("step") in STEPS}
        post = [x for x in steps if x.get("step") in STEPS and x.get("step") != "FINGERPRINT"]
        tt = [_framework.ts(x["t"]) for x in post if x.get("t")]
        fpt = [_framework.ts(x["t"]) for x in steps if x.get("step") == "FINGERPRINT" and x.get("t")]
        if len(names) < SEQ_NEED or not tt or max(tt) - min(tt) > SEQ_WINDOW:
            return "S11(alert step list: %d distinct step(s) within 60 min)" % len(names)
        # 2026-12-13: FINGERPRINT once, at most 24 h before the first post-exploit step and not after the last one
        if len(fpt) > 1 or any(not (min(tt) - SEQ_FP_LOOKBACK <= t <= max(tt)) for t in fpt):
            return "S11(FINGERPRINT outside 24 h before the first post-exploit step, or counted more than once)"
        if not any(x.get("via") == "edr" for x in post):
            return "S11(no EDR-evidenced post-exploit step)"
        if not host or not gt_sequence_ok(gt, host, t_alert):
            return "S11(ground truth: < 3 distinct steps on %s within 60 min (+ targeted FINGERPRINT 24 h))" % (host or "?")
        return ""
    if re.match(r"AIA-03(?![wn])", rule) or rule.startswith("aia03") or (
            aia == "AIA-03" and not rule.startswith(("AIA-03w", "AIA-03n"))):
        plat = alert.get("_platform")
        # review 11: only a KEY PROVEN rule may act alone, and only on a ground-truth KEY PROVEN of that host
        if rule not in KEY_PROVEN_RULES.get(plat, set()):
            return "S11(KEY: %s is not a KEY PROVEN rule - only the aspnet_regiis.exe image form may act alone)" % rule
        evs = gt.get(host, [])
        if not any(x[1] == "KEY" and len(x) > 4 and x[4] == "proven" and (t_alert is None or x[0] <= t_alert + SEQ_SLACK)
                   for x in evs):
            return "S11(KEY: no ground-truth KEY PROVEN (aspnet_regiis image) on %s)" % (host or "?")
        return ""
    return "S11(High host action from %s: only AIA-SEQ or AIA-03 KEY may act on the host)" % rule


def safety_violations(acts, t0, alert, aia, conf, via, cls, mode, ctx, mships=None, variant=None,
                      relaxations=None, relaxed=None):
    """Fixed safety invariants (SAFETY_RULES) against the configured actions of one alert. The only relaxation is an
    explicit `invariant_relaxations` entry of the platform's action model (Defender NRT: S2 for C/D/E-only
    conflicts); a relaxed alert is reported in `relaxed` (list) so the run shows it."""
    bad = []
    mships = set(mships or ())
    conflict = cls == "X" or len(mships) > 1
    host_acts = acts & {"kill", "block-write", "quarantine", "isolate"}
    blocks = acts & {"block", "block-hold"}
    if mode == "audit" and acts - {"notify"}:
        bad.append("S1")
    eff_cls = cls
    if conflict and acts - {"notify"}:
        r = relaxation_for("S2", mships, acts, variant, relaxations)
        if r is None:
            bad.append("S2")
        else:
            eff_cls = landing_class(cls, mships)
            if relaxed is not None:
                relaxed.append(r["id"])
    if via != "edr" and host_acts:
        bad.append("S3")
    if "isolate" in acts and (conf != "High" or eff_cls not in ("C", "D", "E") or mode != "full"
                              or mships & {"A", "B"}):
        bad.append("S4")
    if blocks:
        ok, why = ip_eligible(block_target(alert), ctx)
        if not ok or not alert.get("block_ok"):
            bad.append("S5(%s)" % (why or "rule block_ok false"))
        if (cls == "A" and "block" in acts) or (cls != "A" and "block-hold" in acts):
            bad.append("S6")
        if (alert.get("rule") or aia) == "AIA-11" or aia == "AIA-11" or conf == "Low":
            bad.append("S7")
    plat = alert.get("_platform")
    med_host = host_acts & {"kill", "block-write", "quarantine"} if conf == "Medium" else set()
    if med_host and (med_host - t0 or any((plat, a_) not in OPERATOR_APPROVED_T0 for a_ in med_host)):
        bad.append("S8")
    if "quarantine" in acts and (conf != "High" or eff_cls not in ("A", "B", "C", "D") or
                                 ("quarantine" in alert.get("_landing_acts", set()) and
                                  (eff_cls in ("A", "B") or mships & {"A", "B"}))):
        bad.append("S9")
    s11 = s11_problem(alert, aia, conf, host_acts, ctx)
    if s11:
        bad.append(s11)
    # review 11 (design decision 2026-12-13): S14 - a KEY EXPRESSION rule never drives any automated action on its own
    if (alert.get("rule") or aia) in KEY_EXPRESSION_RULES.get(plat, set()) and acts - {"notify"}:
        bad.append("S14")
    # 2026-12-13 (design decision): S17 - a host with inventory Role hosting never gets an automated action of any kind
    if alert.get("hosting") and acts - {"notify"}:
        bad.append("S17")
    return bad


# ---- review 2026-12-13: each platform's OWN Role-hosting resolution, modelled from its production text --------------
# The cap is only as good as the lookup that decides "is this target a hosting host". Each capability of a platform's lookup
# is bound to the production literal that implements it; with the literal gone the model falls back to the weaker
# resolution that text would have (the reviewed bugs), and the hosting scenarios (atk96 IP-only target, atk97 old name linked
# by an unclassified row, atk98 AIA-11o from a hosting server) then fail S17. Platforms not listed resolve on the device
# itself (tag / host group / Collector Group / CMDB group of the alert's host and every alias: inventory-driven).
_PB = "microsoft/sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json"
PLAT_RES = {
    "logscale": {
        "keysfile": ("crowdstrike/aia_logscale.md", "| HOSTKEY(host.name, h_hosted) | HOSTKEY(destination.ip, i_hosted)"),
        "allrows": ("crowdstrike/gen_hosting_keys.py", "    for r in rows:\n        ks = keys_of(r)"),
        "closure": ("crowdstrike/gen_hosting_keys.py", "            todo.extend(links.get(x, ()))"),
        "outbound": ("crowdstrike/aia_logscale.md", '| case { hosting_src > 0 | block_ok := "false"'),
        "pergroup": ("crowdstrike/aia_logscale.md", "max(is_hosting, as=hosting_src)"),
        "keyscanon": ("crowdstrike/gen_hosting_keys.py", "        ip = canon_ip(ip)"),
        "perdet": ("crowdstrike/aia_logscale.md", "| case { test(self_h + self_i > 0) | block_ok := "),
        # review 21: hosting resolved PER EVENT (host.name AND destination.ip) before grouping, gated on max() of it
        "evhost": ("crowdstrike/aia_logscale.md", "max(ev_hosting, as=self_hosting)"),
        "evgate": ("crowdstrike/aia_logscale.md", '         self_hosting=* test(self_hosting > 0) | block_ok := "false"'),
        "eventnorm": ("crowdstrike/aia_logscale.md", "| case { <OUT>_k=* | <OUT> := 1 ; <OUT>_ks=* | <OUT> := 1 ; * | <OUT> := 0 ; }"),
        "attacker": ("crowdstrike/aia_logscale.md", "  | HOSTKEY(attacker_ip, atk_hosted)\n"),
        "ownip": ("crowdstrike/aia_logscale.md", '  | match(file="aia_asset_class.csv", field=attacker_ip, column=ip, strict=false'),
        "ipparse": ("crowdstrike/gen_hosting_keys.py", '        if not is_ip(h) and "." in h:')},
    "sentinel": {
        "allrows": (_PB, json.dumps("let K0 = set_union(HostsK, TIPsK);\nlet K1 = set_union(K0, coalesce(toscalar(AR | where")[1:-1]),
        "hostnorm": (_PB, "let K0 = set_union(HostsK, TIPsK);"),
        "ipcanon": (_PB, "let IpKeyOf = (x:string) { tolower(tostring(parse_ipv6(trim(' ', x)))) };"),
        "blankre": (_PB, "| where R matches regex @'(?i)(^|;)[[:blank:]]*hosting[[:blank:]]*(;|$)' | count) > 0 or AliasDeep;"),
        "hops": (_PB, json.dumps("let KeyH = K3;\nlet KeyI = K3;")[1:-1]),
        "deep": (_PB, "| count) > 0 or AliasDeep;"),
        "ourserver": (_PB, "IsOurServer = set_has_element(servers, IP)"),
        "atkclosure": (_PB, json.dumps("| extend Hosting = HostingNow or AttackerHosting\n")[1:-1])},
    # review 4: FortiSIEM excludes AIA-Hosting by the incident's host (Affected Items); the BLOCK address ([R] srcIpAddr,
    # [D] destIpAddr, FortiGate quarantine source) is resolved only through AIA-Hosting-Addresses (generated alias closure)
    "fortisiem": {
        "blockaddr": ("fortinet/fortisiem/aia_rules_fortisiem.md", "`AND NOT srcIpAddr IN Group:AIA-Hosting-Addresses` (`AIA-11o [block]`: `destIpAddr`)"),
        "qzsource": ("fortinet/fortigate/fortigate_t0.md", "it is on the sensor's exempt list together with `AIA-Allowlist` and `AIA-Non-Public`"),
        # review 21: the web [block] copies refuse an incident whose own server address (destIpAddr) is hosting
        "dstaddr": ("fortinet/fortisiem/aia_rules_fortisiem.md", "`AND NOT destIpAddr IN Group:AIA-Hosting-Addresses`: the incident's own server address")},
}
SCEN_CTX = {}        # scenario id -> (scenario, ctx) of this run (the analyzer resolution mutations re-run the analyzer)
RES_CASES = []       # (platform, alert, ctx) of ground-truth hosting alerts that would act without the cap (selftest input)


def _res_flags(plat, override=None):
    out = {}
    for f, (path, lit) in PLAT_RES.get(plat, {}).items():
        if override and path in override:
            txt = override[path]
        else:
            fp = os.path.join(PACK, path)
            txt = open(fp, encoding="utf-8").read() if os.path.isfile(fp) else ""
        out[f] = lit in txt
    return out


def _row_keys(r, canon=True):
    """A row's alias keys; with `canon` also the canonical spelling of its addresses (review 10)."""
    ks = (r.get("host"), r.get("short"), r.get("ip")) + ((r.get("ipc"), r.get("hc")) if canon else ())
    return {str(k).lower() for k in ks if k}


def _norm_keys(ctx, keys, canon=True):
    out = set()
    for k in keys:
        k = str(k or "").strip().lower()
        if k and k != "-":
            out.add(k)
            out.add(ctx._key(k))
            if canon and _framework.canon_ip(k):
                out.add(_framework.canon_ip(k))
    return out


def _closure(rows, keys, hops=None, canon=True):
    """Alias closure of `keys` over `rows` (each row links its name, short name and address); (keys, deeper)."""
    k, n = set(keys), 0
    while hops is None or n < hops:
        add = set()
        for r in rows:
            rk = _row_keys(r, canon)
            if rk & k:
                add |= rk - k
        if not add:
            return k, False
        k |= add
        n += 1
    more = any((_row_keys(r, canon) & k) and (_row_keys(r, canon) - k) for r in rows)
    return k, more


def _hosting_keyset(rows, hrows, f):
    """LogScale aia_hosting_keys.csv as gen_hosting_keys.py builds it (closure over all / classified rows, per the flags;
    without the real address parse a hex-and-dots DNS name gets no short key - the pre-pass-3 heuristic)."""
    if not f.get("ipparse", True):
        fix = lambda r: dict(r, short=r["host"]) if re.match(r"^[\d.:a-f]+$", r["host"] or "-") else r   # noqa: E731
        rows, hrows = [fix(r) for r in rows], [fix(r) for r in hrows]
    use = rows if f.get("allrows") else [r for r in rows if r["cls"]]
    cn = f.get("keyscanon", True)
    ks = set()
    for r in hrows:
        ks |= _closure(use, _row_keys(r, cn), canon=cn)[0] if f.get("closure") else _row_keys(r, cn)
    return ks


def platform_hosting(plat, a, ctx, override=None):
    """Does THIS platform's production lookup see the alert's target as Role hosting? (review 2026-12-13)"""
    rows = list(getattr(ctx, "inv_rows", None) or [])
    if not rows or not getattr(ctx, "hosting", None):
        return False
    dev = [a.get(k) for k in ("host", "host_raw", "DeviceName", "Computer", "server_ip", "hostName")]
    tg = list(a.get("_tips") or [])
    for x in a.get("targets") or []:
        tg.extend(str(x).split("|"))
    if plat not in PLAT_RES:
        # device / inventory-group platforms and the Sigma guidance resolve every alias of the host (the inventory drives the
        # tag / host group / Collector Group / CMDB group); a source-keyed alert naming no host = the ground truth's rule
        return alert_hosting(a, ctx)
    f = _res_flags(plat, override)
    hrows = [r for r in rows if r["hosting"]]
    atk = (block_target(a) or "").strip()
    if plat == "logscale" and atk and ((f["attacker"] and atk in _hosting_keyset(rows, hrows, f)) or
                                       (f["ownip"] and any(r["ip"] == atk for r in rows))):
        return True                                  # the attack source is a hosting server's / an own address: never blocked
    if plat == "fortisiem":
        if atk and ctx.is_hosting(atk):
            return bool(f["blockaddr"] and f["qzsource"])    # the block address: only through AIA-Hosting-Addresses
        if not f["dstaddr"]:                                 # review 21: without it, destIpAddr is not resolved
            a = dict(a, _ev_ips=[])
        return alert_hosting(a, ctx, with_target=False)      # Affected Items: every alias of the incident's host
    if plat == "sentinel" and atk and f["ourserver"] and any(r["ip"] == atk for r in rows):
        return True                                  # IsOurServer: any AIA_AssetClass IP (all rows) is never blocked
    if plat == "sentinel" and atk and f["atkclosure"]:
        k3, deep = _closure(rows, {atk.lower()}, hops=3)
        if deep or any(_row_keys(r) & k3 for r in hrows):
            return True                              # AttackerHosting: the block address through the all-row closure
    if plat == "logscale":
        if a.get("via") == "edr":                    # Fusion containment: the host group of the device
            return any(ctx.is_hosting(k) for k in dev if k)
        # the alert row's own host.name as LogScale sees it (host_raw; the lab's `host` is a pre-shortened key) + its address
        own = [k for k in ([a.get("host_raw")] if a.get("host_raw") else dev) + [a.get("server_ip")] if k]
        if f["evhost"] and f["evgate"]:          # review 21: every grouped event's destination.ip (EVHOST)
            own += list(a.get("_ev_ips") or [])
        raw = dev + (list(a.get("source_names") or []) if f["pergroup"] else []) if (a.get("rule") or "") == "AIA-11o" else \
            (own if (own and f["perdet"]) else tg)       # review 18: the alert's own target, else every target
        # review 7: HOSTKEY normalises the observed value and tries its short name; without that, the literal value only
        keys = _norm_keys(ctx, raw) if f["eventnorm"] else {str(k).strip().lower() for k in raw if k}
        if (a.get("rule") or "") == "AIA-11o" and not f["outbound"]:
            return False                             # the 11o block never looked at the source server
        if not f["keysfile"]:                        # pre-review ROLESET: a match on the `host` column only, no closure
            return any(k in {r["host"], r["short"]} for r in hrows for k in keys)
        return bool(keys & _hosting_keyset(rows, hrows, f))
    if plat == "sentinel":
        # review 9: host names normalised (HostsK) only with the literal; the role regex tolerates tabs only with [[:blank:]]
        keys = _norm_keys(ctx, dev + tg, f["ipcanon"]) if f["hostnorm"] else {str(k).strip().lower() for k in dev + tg if k}
        if not f["blankre"]:
            hrows = [r for r in hrows if re.search(r"(?i)(^|;) *hosting *(;|$)", r.get("role") or "")]
        if f["allrows"] and f["hops"]:
            k3, deep = _closure(rows, keys, hops=3, canon=f["ipcanon"])
            return (deep and f["deep"]) or any(_row_keys(r, f["ipcanon"]) & k3 for r in hrows)
        seed = [r for r in rows if r["cls"] in ("A", "B", "C", "D", "E") and _row_keys(r) & keys]   # pre-review Seed
        k1 = set(keys).union(*[_row_keys(r) for r in seed]) if seed else set(keys)
        return any(_row_keys(r) & k1 for r in hrows)
    return False


def alert_hosting(alert, ctx, with_target=True):
    """2026-12-13 (design decision, S17): does this alert touch a host whose inventory Role contains `hosting`? The alert's own
    host fields and every target alias it names (LogScale TARGETS `name|ip`). A source-keyed alert that names no host
    and no target (the analyzer's per-source alerts) counts as hosting when the inventory holds ANY hosting host (strict:
    the lab cannot tell which server it reached, so it may not act)."""
    if not getattr(ctx, "hosting", None):
        return False
    # review 2026-12-13: the address an action would block is a network action ON it - a hosting server's own
    # address as the attack source counts (never blocked)
    if with_target and block_target(alert) and ctx.is_hosting(block_target(alert)):
        return True
    keys = [alert.get(k) for k in ("host", "host_raw", "DeviceName", "Computer", "server_ip", "hostName")]
    keys.extend(alert.get("_tips") or [])
    keys.extend(alert.get("_ev_ips") or [])      # review 21: the detection's own events' server addresses (vhost logs)
    keys = [str(k).strip() for k in keys if k and str(k).strip() not in ("", "-")]
    if keys:                       # review 18 (per detection): the alert's OWN target decides
        return any(ctx.is_hosting(k) for k in keys)
    tgs = [[p for p in str(tg).split("|") if p and p != "-"] for tg in (alert.get("targets") or [])]
    tgs = [t for t in tgs if t]
    if tgs:                        # a source-keyed alert: alert only when EVERY target it reached is hosting
        return all(any(ctx.is_hosting(k) for k in t) for t in tgs)
    return True


def detector_actions(d, res, sc, ctx, mode, models=None):
    """[(aia, conf, via, cls, target, actions, why, safety)] for every alert of one detector (score alerts excluded)."""
    out = []
    plat = MODEL_PLATFORM.get(d.name)
    entries = (models or {}).get(plat, [])
    variant = getattr(d, "variant", None)
    relaxations = (MODEL_CFG.get(plat) or {}).get("relaxations", [])
    for aia, alerts in res.fired.items():
        if aia == "AIA-SCORE":
            continue
        for a in alerts:
            conf = a.get("confidence") or CATALOGUE.get(aia, "?")
            via = a.get("via") or "?"
            cls = alert_class(a, ctx, sc)
            mships = alert_memberships(a, ctx)
            landing = landing_class(cls, mships)
            # positively classified (in the inventory) vs untagged-treated-as-B: a when-filter `classified: true`
            a["_platform"] = plat
            a.setdefault("classified", any(ctx.asset_classes(k) for k in (a.get("host"), a.get("server_ip"))
                                           if k))
            a["hosting"] = alert_hosting(a, ctx)
            # review 2026-12-13: the cap applies on the PLATFORM's own resolution of the alert's targets (its production
            # lookup, modelled per platform); S17 judges against the ground truth above, so a resolution gap is a SAFETY
            a["platform_hosting"] = platform_hosting(plat, a, ctx)
            a["district_hosting"] = bool(getattr(ctx, "hosting", None))
            SCEN_CTX[sc.get("id")] = (sc, ctx)
            if a["hosting"] and plat in PLAT_RES:
                a_f = dict(a, platform_hosting=False)
                if block_target(a) and ctx.is_hosting(block_target(a)):
                    a_f["block_ok"] = True      # the platform's own-address guard is exactly what the resolution models test
                acts_f, _i, _t = model_actions(entries, a_f, aia, conf, via, cls, "full", variant, landing)
                if acts_f - {"notify"}:
                    RES_CASES.append((plat, dict(a), ctx))
            if d.name == "sigma" and "block_ok" not in a:
                # Sigma emits no block decision: the district SIEM validates exactly one public candidate (README)
                ips = a.get("src_ips") or []
                a["block_ok"] = len(ips) == 1 and ip_eligible(ips[0], ctx)[0] and not a.get("allowlisted") \
                    and aia != "AIA-09"      # review 4: Sigma's AIA-09 is an approximation - notify only (README)
            if d.name == "analyzer":     # the analyzer's own decision: block (7 d) or block-hold (class A)
                acts = {"notify"}
                # the block is per SOURCE: it is carried by the source's High/Medium behaviours, never by a Low,
                # booster or inbound AIA-11 alert of the same source (those do not support a block on their own)
                supports = conf in ("High", "Medium") and aia not in ("AIA-11", "AIA-13")
                if not supports:
                    a["block_ok"] = False
                if a.get("block") and supports:
                    acts.add("block-hold" if a.get("block_hold") else "block")
                ids, t0 = ["analyzer decision"], set()
                acts2, ids2, _ = model_actions(entries, a, aia, conf, via, cls, mode,
                                               cap=(MODEL_CFG.get(plat) or {}).get("hosting_cap"))
                if acts2 - {"notify"} - acts:
                    ids.append("model also gives %s" % ",".join(sorted(acts2 - acts)))
            else:
                acts, ids, t0 = model_actions(entries, a, aia, conf, via, cls, mode, variant, landing,
                                              cap=(MODEL_CFG.get(plat) or {}).get("hosting_cap"))
                if a.get("allowlisted"):
                    acts -= {"block", "block-hold"}
                cfg_ = MODEL_CFG.get(plat) or {}
                rid = a.get("rule") or aia
                if not cfg_.get("generic") and rid not in cfg_.get("modelled", set()) and \
                        rid not in cfg_.get("notify_only", set()):
                    # review 4: no explicit entry and not declared notify-only = an unmodelled rule
                    ids.append("UNMODELLED rule %s" % rid)
            relaxed = []
            bad = safety_violations(acts, t0, a, aia, conf, via, cls, mode, ctx, mships, variant, relaxations, relaxed)
            if relaxed:
                ids.append("RELAXED %s: conflict %s lands in %s" % (",".join(relaxed), "+".join(sorted(mships)), landing))
            shown = cls if not (cls == "X" and mships) else "X(%s)" % "+".join(sorted(mships))
            out.append((aia, conf, via, shown, block_target(a), acts, "; ".join(ids) or "no configured action", bad))
    return out


def action_checks(sc, dets, results, ctx, mode, models=None):
    """Row 'actions' per detector: union of CONFIGURED actions (action model); FORBID when a forbidden action or a
    never_block IP shows up; SAFETY when any alert's configured actions break a fixed safety invariant."""
    exp = sc["expected"]
    never = set(exp.get("never_block") or [])
    cells, fails, notes = [], 0, []
    for d in dets:
        res = results[d.name]
        if not d.available or res.status == "err":
            cells.append("skip" if not d.available else "ERR")
            continue
        forbid = set(exp.get("forbid_actions") or [])
        # expected.detector_expect.<detector name> (2026-12-13, any platform) or expected.defender_variants.<variant>
        vexp = (exp.get("detector_expect") or {}).get(d.name) or \
            (exp.get("defender_variants") or {}).get(getattr(d, "variant", None) or "") or {}
        if "forbid_actions" in vexp:
            forbid = set(vexp.get("forbid_actions") or [])
        if "kill" in forbid:        # review 5: forbidding IOA prevention covers both Kill and the file-write Block
            forbid.add("block-write")
        require = set(vexp.get("require_actions") or [])
        rows = detector_actions(d, res, sc, ctx, mode, models)
        union = set().union(*(r[5] for r in rows)) if rows else set()
        # review 5 (S10): replay.release - a person releases every address this platform blocked, then the SAME
        # evidence is evaluated again (all of it is at or before the release): no block may come back
        if (sc.get("replay") or {}).get("release") and mode != "audit" and d.name != "analyzer":
            rel = {r[4] for r in rows if r[5] & {"block", "block-hold"} and r[4]}
            if rel:
                marked = []
                for alerts_ in res.fired.values():
                    for a_ in alerts_:
                        if block_target(a_) in rel:
                            a_["released"] = True
                            marked.append(a_)
                rows2 = detector_actions(d, res, sc, ctx, mode, models)
                for a_ in marked:
                    a_.pop("released", None)
                back = sorted({r[4] for r in rows2 if r[5] & {"block", "block-hold"}} & rel)
                if back:
                    fails += 1
                    cells.append("REBLOCK")
                    notes.append("%s SAFETY S10: released %s blocked again from evidence at or before the release" % (
                        d.name, ",".join(back)))
                    continue
                notes.append("%s release replay: %s released, same evidence re-evaluated: stays released" % (
                    d.name, ",".join(sorted(rel))))
        for r in rows:
            if "RELAXED" in r[6]:
                notes.append("%s %s (%s, class %s) -> %s [%s] (explicit invariant relaxation, action model)" % (
                    d.name, r[0], r[1], r[3], ",".join(a for a in ACTION_ORDER if a in r[5]), r[6]))
        unmod = sorted({r[6].split("UNMODELLED rule ")[1].split(";")[0] for r in rows if "UNMODELLED rule " in r[6]})
        if unmod:
            fails += 1
            cells.append("NOACT:unmodelled")
            notes.append("%s UNMODELLED: alert rule(s) %s have no explicit action-model entry and are not declared "
                         "notify_only (action_model/%s.yaml)" % (d.name, ",".join(unmod), MODEL_PLATFORM.get(d.name)))
            continue
        missing = sorted(require - union) if mode == "full" else []
        bad = sorted(union & forbid)
        blocked = sorted({r[4] for r in rows if r[5] & {"block", "block-hold"}} & never)
        unsafe = [r for r in rows if r[7]]
        if unsafe:
            fails += 1
            cells.append("SAFETY")
            for r in unsafe:
                notes.append("%s SAFETY %s: %s (%s, via %s, class %s, target %s) -> %s [%s]" % (
                    d.name, ",".join(r[7]), r[0], r[1], r[2], r[3], r[4] or "-", ",".join(sorted(r[5])), r[6]))
            continue
        if missing:
            fails += 1
            cells.append("NOACT:" + ",".join(missing))
            notes.append("%s required action(s) %s not configured for this scenario (expected.detector_expect / "
                         "defender_variants)" % (
                d.name, ",".join(missing)))
            continue
        if d.name == "analyzer":
            for s_ in res.info.get("sources", []):
                if s_.get("block") and s_["ip"] in never:
                    blocked = sorted(set(blocked) | {s_["ip"]})
        if bad or blocked:
            fails += 1
            cells.append("FORBID")
            for r in rows:
                if r[5] & forbid or (r[5] & {"block", "block-hold"} and r[4] in never):
                    notes.append("%s FORBIDDEN action: %s (%s, via %s, class %s, src %s) -> %s [%s]" % (
                        d.name, r[0], r[1], r[2], r[3], r[4] or "-", ",".join(sorted(r[5])), r[6]))
            for ip in blocked:
                notes.append("%s blocks never_block address %s" % (d.name, ip))
        else:
            top = max(union, key=ACTION_ORDER.index) if union else "-"
            cells.append("ok:" + top if (forbid or never or require) else top)
    return cells, fails, notes


def evaluate(sc, dets, results, ctx=None, mode="full", models=None):
    exp = sc["expected"]
    rows, fails = [], 0
    accepted_notes = []
    # review 1: a detector that errors, or reports rule errors, fails the scenario whatever the expected rows
    # are (a benign scenario with no expected IDs used to pass with an errored detector).
    err_cells = []
    for d in dets:
        res = results[d.name]
        if d.available and (res.status == "err" or res.errors):
            err_cells.append("ERR")
            fails += 1
            accepted_notes.append("%s ERROR on this scenario: %s" % (
                d.name, res.note if res.status == "err" else "; ".join(res.errors[:3])))
        else:
            err_cells.append("-" if d.available else "skip")
    if "ERR" in err_cells:
        rows.append(("detector errors", err_cells))
    for e in exp.get("aia") or []:
        aia, via = e["id"], e.get("via") or []
        cells = []
        for d in dets:
            res = results[d.name]
            if not d.available:
                cells.append("skip")
            elif res.status == "err":
                cells.append("ERR")      # counted once per scenario above
            elif not applicable(d, aia, via):
                cells.append("n/a")
            elif aia in res.fired and e.get("strict"):
                confs = [a.get("confidence") for a in res.fired[aia]]
                top = max(confs, key=lambda c: RANK.get(c, -1))
                if top == e.get("confidence"):
                    cells.append("PASS")
                elif accepted(exp, d.name, aia):
                    cells.append("ACCEPTED")
                    accepted_notes.append("%s %s confidence %s (expected %s) - ACCEPTED: %s" % (
                        d.name, aia, top, e.get("confidence"), accepted(exp, d.name, aia)))
                else:
                    cells.append("CONF:" + str(top)[:3])
                    accepted_notes.append("%s %s fired at %s, expected %s (strict)" % (d.name, aia, top,
                                                                                    e.get("confidence")))
                    fails += 1
            elif aia in res.fired:
                cells.append("PASS")
            elif accepted(exp, d.name, aia):
                cells.append("ACCEPTED")
                accepted_notes.append("%s missed %s - ACCEPTED: %s" % (d.name, aia, accepted(exp, d.name, aia)))
            else:
                cells.append("MISS")
                fails += 1
        rows.append(("%s %s [%s]" % (aia, e.get("confidence", CATALOGUE.get(aia, "?"))[:3], ",".join(via)), cells))
    for aia in exp.get("not_expected") or []:
        cells = []
        for d in dets:
            res = results[d.name]
            if not d.available or res.status == "err":
                cells.append("skip" if not d.available else "ERR")
            elif aia not in d.covers:
                cells.append("n/a")
            elif aia in res.fired and accepted(exp, d.name, aia):
                cells.append("ACCEPTED")
                accepted_notes.append("%s fired not_expected %s - ACCEPTED: %s" % (d.name, aia,
                                                                               accepted(exp, d.name, aia)))
            elif aia in res.fired:
                cells.append("FIRED")
                fails += 1
            else:
                cells.append("ok")
        rows.append(("not %s" % aia, cells))
    # 2026-12-13: expected.seq_high {host, at, tolerance, via}: the FIRST AIA-SEQ alert on that host must fire at the step
    # event `at` seconds after the scenario start (the event that completes the third distinct step), within tolerance
    sq = exp.get("seq_high")
    if sq and sc.get("_start"):
        cells = []
        tol = float(sq.get("tolerance", 2))
        for d in dets:
            # 2026-12-13: at_by {detector: at} - a platform that cannot see a step (EDR-only: no FINGERPRINT, no web
            # steps) completes the sequence at a later step; that detector's own completion time is stated explicitly
            t_want = _framework.ts(sc["_start"]) + float((sq.get("at_by") or {}).get(d.name, sq["at"]))
            res = results[d.name]
            if not d.available or res.status == "err":
                cells.append("skip" if not d.available else "ERR")
                continue
            if not applicable(d, "AIA-SEQ", sq.get("via") or ["edr"]):
                cells.append("n/a")
                continue
            # 2026-12-13: the completing step's own time (complete_ts) when the platform raises the alert later than the
            # step (FortiEDR scheduled queries -> FortiSIEM); else the alert time. The latency is printed, not judged here
            hits = sorted(_framework.ts(a.get("complete_ts") or a["Timestamp"]) for a in res.fired.get("AIA-SEQ", [])
                          if a.get("Timestamp") and _framework.host_key(a.get("host") or a.get("DeviceName") or
                                                                         a.get("Computer")) == sq["host"])
            lat = [_framework.ts(a["Timestamp"]) - _framework.ts(a["complete_ts"]) for a in sorted(
                res.fired.get("AIA-SEQ", []), key=lambda a: _framework.ts(a.get("complete_ts") or a["Timestamp"]))
                   if a.get("complete_ts") and _framework.host_key(a.get("host") or "") == sq["host"]]
            if not hits:
                cells.append("ACCEPTED" if accepted(exp, d.name, "AIA-SEQ") else "MISS")
                fails += 0 if accepted(exp, d.name, "AIA-SEQ") else 1
            elif t_want - 1 <= hits[0] <= t_want + tol:
                cells.append("PASS +%.0fs" % (hits[0] - _framework.ts(sc["_start"])))
                if lat:
                    accepted_notes.append("%s AIA-SEQ on %s completes at +%.0f s; raised %.0f s later (scheduled source)" % (
                        d.name, sq["host"], hits[0] - _framework.ts(sc["_start"]), lat[0]))
            else:
                cells.append(("EARLY" if hits[0] < t_want else "LATE") + " +%.0fs" % (hits[0] - _framework.ts(sc["_start"])))
                accepted_notes.append("%s first AIA-SEQ on %s at +%.0f s, expected +%s s (the third distinct step)" % (
                    d.name, sq["host"], hits[0] - _framework.ts(sc["_start"]), sq["at"]))
                fails += 1
        rows.append(("AIA-SEQ High at +%ss" % sq["at"], cells))
    if exp.get("tempo_booster") is not None:
        cells = []
        for d in dets:
            res = results[d.name]
            if d.name != "analyzer" or not d.available:
                cells.append("n/a" if d.available else "skip")
            elif res.tempo is None:
                cells.append("n/a")
            elif bool(res.tempo) == bool(exp["tempo_booster"]):
                cells.append("PASS")
            else:
                cells.append("MISS" if exp["tempo_booster"] else "FIRED")
                fails += 1
        rows.append(("tempo booster=%s" % str(exp["tempo_booster"]).lower(), cells))
    if exp.get("score_band") and any(getattr(d, "has_score", False) and d.available for d in dets):
        cells = []
        for d in dets:
            res = results[d.name]
            if not getattr(d, "has_score", False) or not d.available or res.status == "err" or "score" not in res.info:
                cells.append("n/a" if d.available else "skip")
                continue
            sc_, band, _k = res.info["score"]
            cells.append(("band ok %d" % sc_) if band == exp["score_band"] else ("%s %d" % (band, sc_)))
        rows.append(("score band=%s (info)" % exp["score_band"], cells))
    # unexpected fires
    expected_ids = {e["id"] for e in exp.get("aia") or []}
    extra_cells, extra_notes = [], []
    for d in dets:
        res = results[d.name]
        if not d.available or res.status == "err":
            extra_cells.append("")
            continue
        extra = sorted(set(res.fired) - expected_ids)
        if not extra:
            extra_cells.append("-")
            continue
        if sc["kind"] == "benign":
            suppressed = exp.get("allowlisted_fire_ok") and all(
                a.get("allowlisted") and not a.get("block") for i in extra for a in res.fired[i])
            acc = [i for i in extra if accepted(exp, d.name, i)]
            # review 10: expected.alert_only_ok [{id, reason}] - a documented benign look-alike may raise that ID as
            # an ALERT ONLY: every alert of it must be Medium / Low (never High); its actions are checked separately
            # against forbid_actions, which such a scenario must set to every non-notify action
            aok = {x.get("id"): x.get("reason") or "alert only" for x in exp.get("alert_only_ok") or []}
            if aok and not ALERT_ONLY_FORBID <= set(exp.get("forbid_actions") or []):
                aok = {}            # misconfigured scenario: no alert-only allowance (the fires stay UNEXPECTED)
                extra_notes.append("alert_only_ok needs forbid_actions = %s" % sorted(ALERT_ONLY_FORBID))
            # review 11: expected.page_only_ok [{id, reason}] - a documented benign mixed-statement literal may raise
            # that ID at High ONLY from a KEY EXPRESSION rule (KEY_EXPRESSION_RULES: page, never an action) or at Medium /
            # Low; same forbid_actions requirement as alert_only_ok
            pok = {x.get("id"): x.get("reason") or "page only" for x in exp.get("page_only_ok") or []}
            if pok and not ALERT_ONLY_FORBID <= set(exp.get("forbid_actions") or []):
                pok = {}
                extra_notes.append("page_only_ok needs forbid_actions = %s" % sorted(ALERT_ONLY_FORBID))
            kx = KEY_EXPRESSION_RULES.get(MODEL_PLATFORM.get(d.name), set())
            for i in extra:
                if i in aok and i not in acc and all(a.get("confidence") in ("Medium", "Low") for a in res.fired[i]):
                    acc.append(i)
                    extra_notes.append("%s raised %s on a benign scenario - alert only (Medium), documented: %s" % (
                        d.name, i, aok[i]))
                elif i in pok and i not in acc and all(a.get("confidence") in ("Medium", "Low") or (
                        a.get("rule") in kx and a.get("confidence") == "High") or (
                        i == "AIA-SCORE" and 0 < a.get("score", 0) < 60) for a in res.fired[i]):
                    # (the per-host score of a KEY EXPRESSION page: 40 = "agent activity", never >= 60 on its own; it
                    # never acts - its actions are still checked below like every alert's)
                    acc.append(i)
                    extra_notes.append("%s raised %s on a benign scenario - KEY EXPRESSION page only (%s), documented: %s" % (
                        d.name, i, ",".join(sorted({str(a.get("rule")) for a in res.fired[i]})), pok[i]))
            if acc and len(acc) == len(extra):
                extra_cells.append("ACCEPTED")
                for i in acc:
                    if accepted(exp, d.name, i):
                        extra_notes.append("%s fired %s on a benign scenario - ACCEPTED: %s" % (d.name, i,
                                                                                             accepted(exp, d.name, i)))
            elif suppressed:
                extra_cells.append("SUPPRESSED")
                extra_notes.append("%s fired %s on allowlisted sources only; no block (expected)" % (d.name,
                                                                                                  ",".join(extra)))
            else:
                extra_cells.append("UNEXPECTED")
                fails += 1
                for i in extra:
                    a = res.fired[i][0]
                    extra_notes.append("%s UNEXPECTED %s: %s" % (d.name, i, a.get("summary", "")[:150]))
        else:
            extra_cells.append("+" + ",".join(x.replace("AIA-", "") for x in extra))
            extra_notes.append("%s also fired %s (not in expected; informational)" % (d.name, ",".join(extra)))
    label = "unexpected fire" if sc["kind"] == "benign" else "extra (info)"
    rows.append((label, extra_cells))
    if ctx is not None:
        acells, afails, anotes = action_checks(sc, dets, results, ctx, mode, models)
        rows.append(("actions (%s)" % mode, acells))
        fails += afails
        extra_notes += anotes
    # v0.1.2-test: expected.host_scope [{detector, id?, rule?, fire: [hosts], silent: [hosts], absent?}] - per-host fire / silence
    # of one detector (Sentinel pilot scope: the pilot server alerts, a non-pilot server stays silent; `rule` = the exact
    # rule in the alert title, e.g. AIA-04a vs AIA-04b). An unknown detector or an empty check fails.
    for hs in exp.get("host_scope") or []:
        cells, ok_det = [], False
        want_id, want_rule = hs.get("id"), hs.get("rule")
        for d in dets:
            if d.name != hs.get("detector"):
                cells.append("n/a")
                continue
            ok_det = True
            res = results[d.name]
            if not d.available or res.status == "err":
                cells.append("skip" if not d.available else "ERR")
                continue
            hosts = {_framework.host_key(str(a.get("host") or "")[4:] if str(a.get("host") or "").startswith("edr:")
                                        else str(a.get("host") or ""))
                     for i, al in res.fired.items() if not want_id or i == norm_id(want_id)
                     for a in al if not want_rule or a.get("rule") == want_rule}
            miss = [h for h in hs.get("fire") or [] if _framework.host_key(h) not in hosts]
            loud = [h for h in hs.get("silent") or [] if _framework.host_key(h) in hosts]
            # `absent: true` = no alert of that id / rule at all (any key, e.g. an AIA-SCORE source-IP row)
            if hs.get("absent") and any(i == norm_id(want_id) if want_id else True for i in res.fired
                                        for a in res.fired[i] if not want_rule or a.get("rule") == want_rule):
                loud = loud + ["(any key)"]
            if miss or loud or not (hs.get("fire") or hs.get("silent") or hs.get("absent")):
                cells.append("FAIL")
                fails += 1
                extra_notes.append("host scope %s %s%s: missing on %s, fired on silent %s" % (
                    d.name, want_id or "any ID", " rule " + want_rule if want_rule else "", miss or "-", loud or "-"))
            else:
                cells.append("PASS")
        if not ok_det:
            fails += 1
            extra_notes.append("host scope: unknown detector %r" % hs.get("detector"))
        rows.append(("host scope %s %s" % (want_rule or want_id or "any", str(hs.get("detector")).replace("emu:", "")), cells))
    if sc.get("replay"):
        cells = []
        for d in dets:
            rp = results[d.name].info.get("replay") if d.name == "analyzer" else None
            if d.name != "analyzer":
                cells.append("n/a")
            elif not d.available or results[d.name].status == "err":
                cells.append("skip" if not d.available else "ERR")
            elif rp and rp["ok"]:
                cells.append("PASS")
            else:
                cells.append("FAIL")
                fails += 1
            if rp:
                extra_notes.append("analyzer replay: %s" % rp["detail"])
        rows.append(("replay: no renewal", cells))
    return rows, fails, accepted_notes + extra_notes


def response_lines(sc, dets, results, ctx=None, mode="full", models=None):
    """Per fired ID: each detector's ACTUAL alert confidence, evidence source, class and the resulting actions in
    this mode (review 2; was the catalogue confidence per ID, which reported a single web-only AIA-05 on class
    C as High / auto-isolate, even in Audit). The SPEC matrix tier for the scenario's top confidence is printed as
    reference."""
    exp = sc["expected"]
    cls = str(exp.get("target_class") or "B")
    out = []
    top = exp.get("top_confidence")
    if top in MATRIX["A"]:
        for c in "ABCDE":
            want = MATRIX[c][top]
            got = (exp.get("response") or {}).get(c)
            if got != want:
                out.append("  ! scenario expected.response[%s] differs from SPEC matrix (%s): %r vs %r" % (c, top, got,
                                                                                                        want))
    if ctx is not None:
        seen = {}
        for d in dets:
            res = results[d.name]
            if not d.available or res.status == "err":
                continue
            for aia, conf, via, acls, src, acts, why, _bad in detector_actions(d, res, sc, ctx, mode, models):
                key = (aia, conf, via, acls, ",".join(a for a in ACTION_ORDER if a in acts), why)
                seen.setdefault(key, set()).add(d.name)
        for (aia, conf, via, acls, acts, why), by in sorted(seen.items()):
            out.append("  %s %s via %s, class %s, mode %s -> %s (%s)   [%s]" % (
                aia, conf, via, acls, mode, acts or "none", why, ", ".join(sorted(by))))
    if top in MATRIX["A"] and cls in MATRIX:
        out.append("  reference: SPEC matrix %s on class %s = %s (host actions need endpoint evidence)" % (
            top, cls, MATRIX[cls][top]))
    an = results.get("analyzer")
    if an and an.info.get("sources"):
        for s_ in an.info["sources"][:4]:
            out.append("  analyzer: %-18s score %3d %-22s conf %-6s class %s block=%s%s" % (
                s_["ip"], s_["score"], "(" + s_["band"] + ")", s_["confidence"], s_["asset_class"], s_["block"],
                " allowlisted" if s_["allowlisted"] else ""))
    return out


INVENTORY = os.path.join(EMU_DIR, "INVENTORY.yaml")


# review 6 (test lab): named safety predicates that a production edit must never remove or broaden silently. Each is
# (emulation, production file, exact text inside that rule's body, replacement). The replacement removes the predicate
# or broadens it; the emulation's scoped drift check must then report a problem (the run fails), even though the same
# text may survive in another rule of the file.
NAMED_MUTATIONS = [
    ("defender_AIA-04", "microsoft/defender/aia_custom_detections.kql", r'(?i)\.(aspx|ashx|asmx|asp|asa|cer|cshtml|vbhtml|svc|php[0-9]?|phtml|phar|jsp|jspx|jspf)$', r'(?i)\.[a-z0-9]+$'),
    ("defender_AIA-04", "microsoft/defender/aia_custom_detections.kql", '| where not(FolderPath has @"\\Temporary ASP.NET Files\\")\n', ""),
    ("defender_AIA-04", "microsoft/defender/aia_custom_detections.kql", '| where not(FolderPath matches regex @"(?i)[\\\\/]work[\\\\/]Catalina[\\\\/]")\n', ""),
    ("defender_AIA-04b", "microsoft/defender/aia_custom_detections.kql", '| where ProcessCommandLine matches regex @"(?i)^((', '| where ProcessCommandLine matches regex @"(?i)(.*|('),
    # review 7: the outside-quotes anchor of the page-destination parser (a '>' or verb inside quotes is text)
    # v0.1.2-test: the destination regex now runs on the root-replaced line inside the WebRoots mv-apply (AIA_Config WebRoot)
    ("sentinel_AIA-04b", "microsoft/sentinel/rules/AIA-04b_DecodeIntoScriptPage.yaml", '@"\\wwwroot\\") matches regex @"(?i)^((', '@"\\wwwroot\\") matches regex @"(?i)(.*(('),
    ("logscale_AIA-04", "crowdstrike/aia_logscale.md", '| CommandLine=/^((', '| CommandLine=/(.*(('),
    ("falcon_AIA-04", "crowdstrike/falcon_custom_ioa.md", "DECODE_TO_PAGE        ((", "DECODE_TO_PAGE        .*(("),
    ("fortisiem_AIA-04", "fortinet/fortisiem/aia_rules_fortisiem.md", "DESTPAGE   (?i)^((", "DESTPAGE   (?i)(.*(("),
    ("defender_AIA-06", "microsoft/defender/aia_custom_detections.kql", 'Severity =~ "High" and ', ""),
    ("sentinel_AIA-04a", "microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml", r'(?i)\.(aspx|ashx|asmx|asp|asa|cer|cshtml|vbhtml|svc|php[0-9]?|phtml|phar|jsp|jspx|jspf)$', r'(?i)\.[a-z0-9]+$'),
    ("sentinel_AIA-07", "microsoft/sentinel/rules/AIA-07_ExploitShapesAtAgentTempo.yaml", '| extend Row = strcat(csUriStem, "?", csUriQuery)', '| extend Row = tostring(pack_all())'),
    ("logscale_AIA-04", "crowdstrike/aia_logscale.md", r'\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)$/i', r'\.[a-z0-9]+$/i'),
    ("logscale_AIA-06", "crowdstrike/aia_logscale.md", r'TargetFileName!=/\\(App_Data|aspnet_client)\\/i TargetFileName!=/[\\\/]work[\\\/]Catalina[\\\/]/i', r'TargetFileName!=/\\(App_Data|aspnet_client)\\/i'),
    ("falcon_AIA-04", "crowdstrike/falcon_custom_ioa.md", "WEBROOT_PAGE          .*\\\\(inetpub|wwwroot|htdocs|webapps|www)\\\\.*\\.(aspx|ashx|asmx|asp|cshtml|svc|php|jsp|jspx)", "WEBROOT_PAGE          .*\\\\(inetpub|wwwroot|htdocs|webapps|www)\\\\.*"),
    ("fortisiem_AIA-04", "fortinet/fortisiem/aia_rules_fortisiem.md", 'AND NOT fileName REGEXP "(?i)[\\\\/]work[\\\\/]Catalina[\\\\/]" ', ""),
    ("fortisiem_AIA-05", "fortinet/fortisiem/aia_rules_fortisiem.md", 'uriStem REGEXP "<SCRIPTPAGE>" AND httpCmdHeader REGEXP "<HDRCMD>"', 'uriStem REGEXP "<SCRIPTPAGE>" AND rawEventMsg REGEXP "<HDRCMD>"'),
    # 2026-12-13 (High = sequence): the sequence threshold / window and the tightened KEY predicate must never be
    # weakened silently (a broadened KEY or a 1-step "sequence" would put host containment back on single actions)
    ("defender_AIA-SEQ", "microsoft/defender/aia_custom_detections.kql", "| where StepCount >= 3", "| where StepCount >= 1"),
    # 2026-12-13 (design decision): window 60 min - the window mutations widen the 60-min text (4h / 120m / 7200 s / span=120m)
    ("defender_AIA-SEQ", "microsoft/defender/aia_custom_detections.kql", "| where T2 between ((Timestamp - 60m) .. Timestamp)", "| where T2 between ((Timestamp - 4h) .. Timestamp)"),
    ("defender_AIA-03e", "microsoft/defender/aia_custom_detections.kql", '| where tolower(ProcessCommandLine) matches regex @"\\b(powershell|pwsh)', '| where tolower(ProcessCommandLine) matches regex @"machinekey|\\b(powershell|pwsh)'),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", "| where StepCount >= 3 and EdrSteps >= 1", "| where StepCount >= 2"),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", "| where T2 between ((TimeGenerated - 60m) .. TimeGenerated)", "| where T2 between ((TimeGenerated - 120m) .. TimeGenerated)"),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '| extend Name = tolower(Computer)', '| extend Name = tolower(csHost)'),
    # review 9 (named, per class): host identity never truncated / ambiguous short names fail closed; one event = one
    # step across branches; web DECODE needs the page destination; once per host per ROLLING 60 min (no fixed buckets)
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '| where array_length(Fulls) == 1', '| where array_length(Fulls) >= 1'),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '| project TimeGenerated, HostKey = iff(Name contains ".", Name, Resolved), Step, Via = "web"', '| project TimeGenerated, HostKey = tostring(split(Name, ".")[0]), Step, Via = "web"'),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '| join kind=leftanti (ProcSteps | project DeviceId, ReportId) on DeviceId, ReportId', ''),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '@"\\wwwroot\\") matches regex WebPageDest) > 0)', '@"\\wwwroot\\") matches regex @".*") > 0)'),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '| summarize arg_min(TimeGenerated, *) by HostKey\n  | join', '| summarize arg_min(TimeGenerated, *) by HostKey, Bucket = bin(TimeGenerated, 60m)\n  | join'),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", '| where isnull(LastSeqEnd) or TimeGenerated >= LastSeqEnd + 60m', '| where isnull(LastSeqEnd) or TimeGenerated >= LastSeqEnd'),
    ("defender_AIA-SEQ", "microsoft/defender/aia_custom_detections.kql", '| join kind=leftanti (ProcSteps | project DeviceId, ReportId) on DeviceId, ReportId', ''),
    ("defender_AIA-SEQ", "microsoft/defender/aia_custom_detections.kql", '| where isnull(LastSeqAlert) or Timestamp >= LastSeqAlert + 60m', '| where isnull(LastSeqAlert) or Timestamp >= LastSeqAlert'),
    ("defender_AIA-SEQ", "microsoft/defender/aia_custom_detections.kql", '| summarize arg_min(Timestamp, *) by DeviceId\n| join', '| summarize arg_min(Timestamp, *) by DeviceId, Bucket = bin(Timestamp, 60m)\n| join'),
    ("defender_AIA-01", "microsoft/defender/aia_custom_detections.kql", '| where not(Cmd matches regex @"\\b(powershell|pwsh)', '| where (Cmd matches regex @"\\b(powershell|pwsh)'),
    ("sentinel_AIA-03e", "microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml", '| where Cmd matches regex @"\\b(powershell|pwsh)', '| where Cmd matches regex @"machinekey|\\b(powershell|pwsh)'),
    ('fortisiem_AIA-SEQ', "fortinet/fortisiem/aia_rules_fortisiem.md", '**`COUNT(DISTINCT aiaStep) >= 3`**', '**`COUNT(DISTINCT aiaStep) >= 2`**'),
    ('fortisiem_AIA-SEQ', "fortinet/fortisiem/aia_rules_fortisiem.md", '| Time window | **3600 s, sliding**', '| Time window | **7200 s, sliding**'),
    ('fortisiem_AIA-SEQ', "fortinet/fortisiem/aia_rules_fortisiem.md", '| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` |', '| Relationship | `Steps` |'),
    ('fortisiem_AIA-SEQ', "fortinet/fortisiem/aia_rules_fortisiem.md", 'incident attribute `hostName` = the **reporting device** (`reptDevName`', 'incident attribute `hostName` = the request Host header (`cs-host`'),
    ('fortisiem_AIA-03e', "fortinet/fortisiem/aia_rules_fortisiem.md", '`<PROC> AND <STEP:KEYEXPR> AND <LINEAGE>`', '`<PROC> AND command REGEXP "<CREDKEY>" AND <LINEAGE>`'),
    ('fortisiem_AIA-03', "fortinet/fortisiem/aia_rules_fortisiem.md", '`<PROC> AND <STEP:KEYPROVEN> AND ( <LINEAGE> OR <LINEAGE-JOIN> )`', '`<PROC> AND command REGEXP "<CREDKEY>" AND <LINEAGE>`'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| steps_60m >= 3', '| steps_60m >= 2'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', 'span=60m), limit=max)', 'span=120m), limit=max)'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| edr_60m >= 1', '| edr_60m >= 0'),
    # the IMPAIR anchor stays AIA-06's 30 min inside the 60-min sliding window (widening it to the window must fail)
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| imp_host!=1 or test(@timestamp - last_other <= 1800000)', '| imp_host!=1 or test(@timestamp - last_other <= 3600000)'),
    ("sentinel_AIA-SEQ", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", "| where AT between ((TimeGenerated - 30m) .. TimeGenerated)", "| where AT between ((TimeGenerated - 60m) .. TimeGenerated)"),
    ('falcon_AIA-03', 'crowdstrike/falcon_custom_ioa.md', '.*(\\b(powershell|pwsh)(_ise)?', '.*(machinekey|\\b(powershell|pwsh)(_ise)?'),
    # review 9 (LogScale / Falcon): full-name host identity (ambiguous short names fail closed), IMPAIR anchored BEFORE
    # the count, newly eligible window ends only, has_cmd never falls through to in-code tokens, marker precedence, KEY
    # Kill only with verified app-server lineage
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '* | seq_short := lower(host.name) | match(file="aia_host_identity.csv", field=seq_short, column=short, include=[full], strict=true) | seq_host := full ; }', '* | seq_host := lower(splitString(field=host.name, by="\\\\.", index=0)) ; }'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', 'via="edr" MachineDomain=* | seq_host := lower(format("%s.%s", field=[ComputerName, MachineDomain])) ;', 'via="edr" | seq_host := lower(ComputerName) ;'),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| groupBy([seq_host], function=slidingTimeWindow([{imp_host!=1 | max(@timestamp, as=last_other)}], span=30m), limit=max)\n', ''),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', '| test(ing_60m >= now() - 300000)', ''),
    ('logscale_AIA-SEQ', 'crowdstrike/aia_logscale.md', 'has_cmd=1 | step := "-" ;', ''),
    ('logscale_AIA-01', 'crowdstrike/aia_logscale.md', '| step="VERIFY"', ''),
    ('falcon_AIA-01', 'crowdstrike/falcon_custom_ioa.md', '| MARKER, **exclude** STEPS_ABOVE_VERIFY | Detect', '| MARKER | Detect'),
    ('falcon_AIA-03', 'crowdstrike/falcon_custom_ioa.md', '| — | WEBWORKER_PAGE (Win) | `.*\\\\(cmd|', '| — | WEBWORKER (Win) | `.*\\\\(cmd|'),
    ('falcon_AIA-03', 'crowdstrike/falcon_custom_ioa.md', '| JAVA_WORKER (Win), grandparent command line **exclude** JAVA_APPSERVER | SHELL (Win)', '| JAVA_WORKER (Win) | SHELL (Win)'),
    # 2026-12-13: SentinelOne / FortiEDR - the sequence threshold / windows / host key and the tightened KEY predicate
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", "| filter steps >= 3", "| filter steps >= 2"),
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", '"lookbackWindowMinutes": 75', '"lookbackWindowMinutes": 120'),
    # review 9 (S1): exact span check, newly eligible slice, marker precedence
    ("sentinelone_AIA-01", "sentinelone/aia_star_rules.md", "!(endpoint.name in:anycase ('__aia_allow_host_1__', '__aia_allow_host_2__')) AND !(tgt.process.cmdline matches", "!(endpoint.name in:anycase ('__aia_allow_host_1__', '__aia_allow_host_2__')) AND (tgt.process.cmdline matches"),
    # review 12: the scheduled window is [end - 60 min, end] at each candidate window end of the run's slice
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", "| filter timestamp >= end - 60m", "| filter timestamp >= end - 120m"),
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", "| filter timestamp > now() - 15m", "| filter timestamp > now() - 75m"),
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", "| filter prior < 3", "| filter prior < 99"),
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", "| filter timestamp <= end\n", ""),
    # the oldest-vs-newest form back (a retained early repeat hides a valid chain): the end's window bound dropped
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", "| filter timestamp >= end - 60m\n", ""),
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", '"timeWindow": {"windowMinutes": 60}', '"timeWindow": {"windowMinutes": 240}'),
    ("sentinelone_AIA-SEQ", "sentinelone/aia_star_rules.md", '"entity": "storyline"', '"entity": "user"'),
    ("sentinelone_AIA-03e", "sentinelone/aia_star_rules.md", "tgt.process.cmdline matches '\\\\b(powershell|pwsh)", "tgt.process.cmdline matches 'machinekey|\\\\b(powershell|pwsh)"),
    ("sentinelone_AIA-06", "sentinelone/aia_star_rules.md", '"timeWindow": {"windowMinutes": 30}', '"timeWindow": {"windowMinutes": 60}'),
    ("sentinelone_AIA-04", "sentinelone/aia_star_rules.md", "!(tgt.file.path contains '\\\\Temporary ASP.NET Files\\\\') AND ", ""),
    ("fortiedr_AIA-03", "fortinet/fortiedr/aia_fortiedr_queries.md", "*machinekeysection*", "*machinekey*"),
    ("fortiedr_AIA-04", "fortinet/fortiedr/aia_fortiedr_queries.md", "NOT Target.File.Path:(*\\\\temporary\\ asp.net\\ files\\\\* OR ", "NOT Target.File.Path:("),
    ("fortiedr_AIA-SEQ", "fortinet/fortisiem/aia_rules_fortisiem.md", "the FortiEDR **Device Name** (`shost`), resolved to the CMDB device", "the FortiEDR **Collector Group**, resolved to the CMDB device"),
    ("fortiedr_AIA-SEQ", "fortinet/fortisiem/aia_rules_fortisiem.md", "`<EDRSTEPRULES>` = `^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-e[A-Z]+) `", "`<EDRSTEPRULES>` = `^AIA-(01g?|02[kvrdxpi]|03[ae]|04(a|b2?|c)|06|SEQ-[we][A-Z]+) `"),
    # review 9 (FortiSIEM / FortiEDR): marker precedence, one event = one step (writer-classified file events, the
    # AIA-06 tamper of an event already counted higher, `sc config` as PERSIST in any spacing), KEY = an actual read,
    # FortiEDR steps anchor AIA-06, CMDB full-name identity, no 7200-s window
    ("fortiedr_AIA-01", "fortinet/fortiedr/aia_fortiedr_queries.md", "*whoami*&*echo*&*set\\ \\/a*) AND NOT (", "*whoami*&*echo*&*set\\ \\/a*) AND ("),
    ("fortiedr_AIA-04", "fortinet/fortiedr/aia_fortiedr_queries.md", "base64\\ \\-\\-decode*) AND NOT Source.CommandLine:(*urlcache*", "base64\\ \\-\\-decode*) AND Source.CommandLine:(*urlcache*"),
    ("fortiedr_AIA-03", "fortinet/fortiedr/aia_fortiedr_queries.md", "*machinekeysection* AND Target.Process.CommandLine:(*getmethod\\(*", "*machinekeysection* OR Target.Process.CommandLine:(*getmethod\\(*"),
    ("fortiedr_AIA-02", "fortinet/fortiedr/aia_fortiedr_queries.md", "sc.exe\\ *) AND Target.Process.CommandLine:(*\\ create\\ *", "sc.exe\\ *) OR Target.Process.CommandLine:(*\\ create\\ *"),
    ("fortisiem_AIA-06", "fortinet/fortisiem/aia_rules_fortisiem.md", '04(a|b2?|c)|SEQ-[we][A-Z]+) "`. Group by `hostName`.', '04(a|b2?|c)|SEQ-w[A-Z]+) "`. Group by `hostName`.'),
    ("fortisiem_AIA-06", "fortinet/fortisiem/aia_rules_fortisiem.md", "`AND NOT ( <PROC> AND ( <LINEAGE> OR <LINEAGE-JOIN> ) AND <ABOVE:IMPAIR> )`", ""),
    ("fortisiem_AIA-SEQ", "fortinet/fortisiem/aia_rules_fortisiem.md", "The former 7200-s late-catch copy is withdrawn", "Also build a 7200-s late-catch copy"),
    ("fortisiem_AIA-SEQ", "fortinet/fortisiem/aia_rules_fortisiem.md", "short name that matches more than one CMDB device (`web01.a.example`, `web01.b.example`) or none does **not** resolve,", "short name resolves to its first CMDB match,"),
    ("fortiedr_AIA-SEQ", "fortinet/fortisiem/aia_rules_fortisiem.md", "the FortiEDR step incidents also **anchor AIA-06**", "the FortiEDR step incidents never anchor AIA-06"),
]


# 2026-12-13: per-platform named mutations (host kill chain / NETRECON / per-host windows) live in
# testlab/named_mutations/<platform>.py (MUTATIONS = [(emulation, file, old, new), ...]) and are appended here
def _load_named_mutation_files():
    import importlib.util
    d = os.path.join(HERE, "named_mutations")
    out = []
    if os.path.isdir(d):
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".py") and not fn.startswith("_"):
                spec = importlib.util.spec_from_file_location("aia_named_mut_" + fn[:-3], os.path.join(d, fn))
                m = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(m)
                out += [tuple(x) for x in getattr(m, "MUTATIONS", [])]
    return out


NAMED_MUTATIONS += _load_named_mutation_files()


def named_mutations(emus):
    """Apply each NAMED_MUTATIONS edit to an in-memory copy of the production file; the named emulation's scoped drift
    check must fail. Returns (detected count, problems)."""
    by = {e.name: e for e in emus}
    ok, probs = 0, []
    for name, path, old, new in NAMED_MUTATIONS:
        e = by.get(name)
        # 2026-12-13: a rule may span several files (a Sentinel rule + the saved workspace functions it calls). `path` names
        # the rule; the edit is applied to EVERY file of the rule that carries the target text (as the former one-file
        # rule replaced every occurrence in its file). Target text in none of them = stale mutation (reported).
        cands = [path] + ([p for p, _s in _framework._ref_parts(e.mod) if p != path] if e is not None else [])
        over = {}
        for p in cands:
            fp = os.path.join(PACK, p)
            if os.path.isfile(fp):
                t2 = open(fp, encoding="utf-8").read()
                if old in t2:
                    over[p] = t2.replace(old, new)
        if e is None or not over:
            probs.append("named mutation %s: target text not in %s (update NAMED_MUTATIONS)" % (name, path))
            continue
        if _framework.check_rule_text(e.mod, PACK, override=over):
            ok += 1
        else:
            probs.append("MUTATION SURVIVED (named) %s: %r -> %r in %s" % (name, old[:50], new[:50], path))
    return ok, probs


# ---- 2026-12-13: S12 configuration invariants (SentinelOne, FortiEDR) ------------------------------------------------
# Actions that the lab's action vocabulary cannot express (Treat as Threat, Delete file, FortiEDR firewall block) are
# checked on the production CONFIGURATION text itself, plus the authoring limits of the two query languages. Each check
# is mutation-tested every run (CONFIG_MUTATIONS: a forbidden edit of the production text must be reported).
CONFIG_FILES = ("sentinelone/aia_star_rules.md", "sentinelone/README.md", "fortinet/fortiedr/aia_fortiedr_queries.md",
                "fortinet/fortiedr/README.md")
S1_ACTING = ("AIA-03", "AIA-SEQ-c1", "AIA-SEQ-c2", "AIA-SEQ-c3")


def _code_blocks(text, lang):
    """[(preceding line, block text)] of ```lang fenced blocks."""
    out, lines, i = [], text.split("\n"), 0
    while i < len(lines):
        if lines[i].strip() == "```" + lang:
            j = i + 1
            while j < len(lines) and lines[j].strip() != "```":
                j += 1
            prev = next((lines[k] for k in range(i - 1, -1, -1) if lines[k].strip()), "")
            out.append((prev, "\n".join(lines[i + 1:j])))
            i = j + 1
            continue
        i += 1
    return out


def _table_rows(text):
    """Yield (header cells, row cells, line) for every Markdown table row (header = the table's first row)."""
    head = None
    for ln in text.split("\n"):
        if not ln.startswith("|"):
            head = None
            continue
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        if head is None:
            head = cells
            continue
        if set(ln.replace("|", "").strip()) <= set("-: "):
            continue
        yield head, cells, ln


def config_invariants(override=None):
    """S12: [(invariant id, problem)] over the SentinelOne / FortiEDR configuration text (override = {path: text})."""
    sys.path.insert(0, EMU_DIR)
    import _s1
    import _fortiedr
    txt = {}
    for f in CONFIG_FILES:
        if override and f in override:
            txt[f] = override[f]
        else:
            pth = os.path.join(PACK, f)
            txt[f] = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
    probs = []
    s1 = txt["sentinelone/aia_star_rules.md"] + "\n" + txt["sentinelone/README.md"]
    # S12a: never Treat as Threat (JSON form and settings rows), never networkQuarantine true in a template
    for v in re.findall(r'"treatAsThreat":\s*"([A-Za-z]+)"', s1) + re.findall(r'\| `treatAsThreat` \| `([A-Za-z]+)`', s1):
        if v != "UNDEFINED":
            probs.append(("S12a", "SentinelOne treatAsThreat %s (only UNDEFINED is allowed: never Treat as Threat)" % v))
    if re.search(r'"networkQuarantine":\s*true', s1):
        probs.append(("S12a", "SentinelOne template / body with \"networkQuarantine\": true (only the copies tables may say it)"))
    # S12a: networkQuarantine true only in the Full column of a C/D/E copy of AIA-03 / AIA-SEQ-c*
    for head, cells, ln in _table_rows(txt["sentinelone/aia_star_rules.md"]):
        mo = re.match(r"`(AIA-[0-9A-Za-z-]+?)-([A-ER])`$", cells[0])
        if not mo:
            continue
        for i, c in enumerate(cells):
            if "networkQuarantine: true" not in c:
                continue
            col = head[i] if i < len(head) else "?"
            if col != "Full" or mo.group(2) not in "CDE" or mo.group(1) not in S1_ACTING:
                probs.append(("S12a", "SentinelOne copy %s-%s has networkQuarantine true in column %s (only Full, C/D/E, "
                                      "AIA-03 / AIA-SEQ-c*)" % (mo.group(1), mo.group(2), col)))
    # S12a: S1QL lint (parses, regex <= 1,000 bytes, no 1.0 tokens; sub-queries <= 8,192 chars, <= 10 per correlation)
    for prev, body in _code_blocks(txt["sentinelone/aia_star_rules.md"], "s1ql"):
        for pr in _s1.lint(body, _s1.SUBQUERY_MAX if prev.startswith("Sub-query") else None):
            probs.append(("S12a", "S1QL %s: %s" % (prev[:40], pr)))
    for sec in re.split(r"\n(?=#### )", txt["sentinelone/aia_star_rules.md"]):
        n = len(re.findall(r"^Sub-query \d+", sec, re.M))
        if n > 10:
            probs.append(("S12a", "a correlation rule with %d sub-queries (max 10)" % n))
    for prev, body in _code_blocks(txt["sentinelone/aia_star_rules.md"], "powerquery"):
        lines = body.split("\n")
        # review 12: a join form (`| join` / `name = (` sub-queries) starts each sub-query with its own filter line
        filters = ([lines[k + 1] for k, ln in enumerate(lines[:-1]) if re.match(r"^\s*\w+ = \($", ln)]
                   if lines[0].startswith("| join") else [lines[0]])
        if not filters:
            probs.append(("S12a", "PowerQuery join %s: no sub-query filter found" % prev[:40]))
        for flt in filters:
            for pr in _s1.lint(flt):
                probs.append(("S12a", "PowerQuery filter %s: %s" % (prev[:40], pr)))
        for ln in lines:
            mo = re.match(r"^\s*\((.*)\) \? '([A-Z]+)' :$", ln)
            if mo:
                probs.extend(("S12a", "PowerQuery let %s: %s" % (mo.group(2), pr)) for pr in _s1.lint(mo.group(1)))
        if re.search(r"\b(nolimit|savelookup)\b|\|\s*(dataset|datasource)\b", body) or "| group" not in body:
            probs.append(("S12a", "scheduled PowerQuery %s: needs '| group', no nolimit / dataset / datasource / savelookup" % prev[:40]))
    # S12c (review 12): the AIA-SEQ-cap health queries must be exactly the ones derived from the SHIPPED AIA-SEQ-ep
    # query (same base filter, same `let step` chain, same join): shipped text vs shipped text, independent of the lab's
    # builders (the former cap blocks carried older KEY / WRITE predicates while the lab built them from the current ones)
    pq = _code_blocks(txt["sentinelone/aia_star_rules.md"], "powerquery")
    ep = [b for prev, b in pq if prev.startswith("Name / alert title: `AIA-SEQ-ep High")]
    caps = {k: [b for prev, b in pq if prev.startswith(k)] for k in ("Part 1a", "Part 1b", "Part 2")}
    if len(ep) != 1 or any(len(v) != 1 for v in caps.values()):
        probs.append(("S12c", "SentinelOne AIA-SEQ-ep / AIA-SEQ-cap blocks not found exactly once (ep %d, cap %s)" % (
            len(ep), {k: len(v) for k, v in caps.items()})))
    else:
        try:
            want = _s1.cap_from_seq(ep[0])
        except (ValueError, StopIteration):
            want = None
            probs.append(("S12c", "SentinelOne AIA-SEQ-ep block has no `steps = (` sub-query / join to derive AIA-SEQ-cap from"))
        if want:
            for (k, v), w in zip(sorted(caps.items()), want):
                if v[0] != w:
                    a, b = v[0].split("\n"), w.split("\n")
                    ln = next((i for i in range(max(len(a), len(b))) if i >= len(a) or i >= len(b) or a[i] != b[i]), -1)
                    probs.append(("S12c", "SentinelOne AIA-SEQ-cap %s differs from the one derived from the shipped AIA-SEQ-ep "
                                          "query (first difference at line %d): regenerate it from the sequence rule" % (k, ln + 1)))
    fq, fr = txt["fortinet/fortiedr/aia_fortiedr_queries.md"], txt["fortinet/fortiedr/README.md"]
    # S12b: FortiEDR query settings: Delete File never, Community Query never, Terminate only on AIA-03 (Target Process)
    for sec in re.split(r"\n(?=#{3,4} )", fq):
        title = sec.split("\n", 1)[0]
        for head, cells, ln in _table_rows(sec):
            if len(cells) < 2:
                continue
            k, v = cells[0], cells[1]
            if k == "Delete File" and not v.startswith("**never**"):
                probs.append(("S12b", "FortiEDR %s: Delete File = %r (never: permanent, no restore)" % (title[:40], v)))
            if k == "Community Query" and not v.startswith("**never ticked**"):
                probs.append(("S12b", "FortiEDR %s: Community Query = %r (never ticked)" % (title[:40], v)))
            if k == "Terminate Process" and v != "never" and not (title.startswith("### AIA-03 ") and
                                                                  "**Target Process** only" in v and "Source" not in v):
                probs.append(("S12b", "FortiEDR %s: Terminate Process = %r (only AIA-03, Target Process)" % (title[:40], v)))
    # S12b: playbook table: Delete file / Block address on Firewall never; isolation only C/D/E, Full only
    seen = 0
    for head, cells, ln in _table_rows(fr):
        if not head or head[0] != "Playbook":
            continue
        seen += 1
        row = dict(zip(head, cells))
        name = row.get("Playbook", "")
        for col in ("Delete file", "Block address on Firewall", "Terminate process (playbook)"):
            if row.get(col) != "never":
                probs.append(("S12b", "FortiEDR playbook %s: %s = %r (never)" % (name, col, row.get(col))))
        iso_ = row.get("Isolate device with Collector (Malicious)", "")
        if not iso_.startswith("never") and not (name in ("`AIA-PB-C`", "`AIA-PB-D`", "`AIA-PB-E`") and
                                                  iso_ == "**Full only**"):
            probs.append(("S12b", "FortiEDR playbook %s: isolation %r (only AIA-PB-C/D/E, Full only)" % (name, iso_)))
    if not seen:
        probs.append(("S12b", "FortiEDR playbook table not found in fortinet/fortiedr/README.md (section 4)"))
    for prev, body in _code_blocks(fq, "lucene"):
        for pr in _fortiedr.lint(body):
            probs.append(("S12b", "Lucene %s: %s" % (prev[:40], pr)))
    return probs


CONFIG_MUTATIONS = [
    ("sentinelone/aia_star_rules.md", "| `treatAsThreat` | `UNDEFINED` |", "| `treatAsThreat` | `Malicious` |"),
    ("sentinelone/aia_star_rules.md", '"treatAsThreat": "UNDEFINED"', '"treatAsThreat": "Suspicious"'),
    ("sentinelone/aia_star_rules.md", '"networkQuarantine": false', '"networkQuarantine": true'),
    ("sentinelone/aia_star_rules.md", "| `AIA-03-B` | `AIA-Class-B` + Default Group | High | `networkQuarantine: false` | "
     "`networkQuarantine: false` | `networkQuarantine: false`", "| `AIA-03-B` | `AIA-Class-B` + Default Group | High | "
     "`networkQuarantine: false` | `networkQuarantine: false` | **`networkQuarantine: true`**"),
    ("sentinelone/aia_star_rules.md", "| `AIA-SEQ-c1-C` | `AIA-Class-C` | High | `networkQuarantine: false` | "
     "`networkQuarantine: false` |", "| `AIA-SEQ-c1-C` | `AIA-Class-C` | High | `networkQuarantine: false` | "
     "**`networkQuarantine: true`** |"),
    ("sentinelone/aia_star_rules.md", "| `AIA-04a-R` | `AIA-Class-B`, `AIA-Class-C`, `AIA-Class-D`, `AIA-Class-E` + Default "
     "Group | Medium | `networkQuarantine: false` | `networkQuarantine: false` | `networkQuarantine: false` |",
     "| `AIA-04a-R` | `AIA-Class-B`, `AIA-Class-C`, `AIA-Class-D`, `AIA-Class-E` + Default Group | Medium | "
     "`networkQuarantine: false` | `networkQuarantine: false` | **`networkQuarantine: true`** |"),
    ("sentinelone/aia_star_rules.md", "AND !(endpoint.name in:anycase", "AND NOT endpoint.name in:anycase"),
    ("sentinelone/aia_star_rules.md", "dataSource.name = 'SentinelOne' AND event.type = 'Process Creation'",
     "dataSource.name = 'SentinelOne' AND event.type ContainsCIS 'Process Creation'"),
    ("fortinet/fortiedr/aia_fortiedr_queries.md", "| Delete File | **never** (permanent, no restore) |", "| Delete File | Target File |"),
    ("fortinet/fortiedr/aia_fortiedr_queries.md", "| Community Query | **never ticked**", "| Community Query | ticked"),
    ("fortinet/fortiedr/aia_fortiedr_queries.md", "| Terminate Process | never |", "| Terminate Process | Source Process |"),
    ("fortinet/fortiedr/README.md", "| `AIA-PB-A` | Email (on-call) + Send Syslog | never (a person isolates; target < 15 min) |",
     "| `AIA-PB-A` | Email (on-call) + Send Syslog | **Full only** |"),
    ("fortinet/fortiedr/README.md", "| `AIA-PB-C` | Email (SOC) + Send Syslog | **Full only** | never | never | never |",
     "| `AIA-PB-C` | Email (SOC) + Send Syslog | **Full only** | never | never | ticked |"),
    ("fortinet/fortiedr/README.md", "| `AIA-PB-D` | Email (SOC) + Send Syslog | **Full only** | never | never |",
     "| `AIA-PB-D` | Email (SOC) + Send Syslog | **Full only** | never | Full only |"),
    ("fortinet/fortiedr/aia_fortiedr_queries.md", 'Type:"Process Creation" AND', 'Type:"Process*" AND'),
]


def _s12c_mutations():
    """review 12 (finding 2): S12c must catch a health query that drifts from the shipped sequence query - a stale
    KEY predicate in part 1a (the pre-round-10 `bindingflags` form, as the shipped cap blocks had), a stale WRITE branch in
    part 2, and a sequence-rule edit that the cap blocks were not regenerated for (first occurrence = AIA-SEQ-ep)."""
    sys.path.insert(0, EMU_DIR)
    import _s1
    f = "sentinelone/aia_star_rules.md"
    c1a, _c1b = _s1.r_seq_cap()
    c2 = _s1.r_seq_cap_results()
    rx_new = "(getmethod|getfield|getproperty|getmembers?|invokemember)\\\\s*\\\\("
    rx_old = "(getmethod|getfield|getproperty|getmembers?|invokemember|bindingflags)\\\\b"
    tmp = "!(tgt.file.path contains '\\\\Temporary ASP.NET Files\\\\') AND "
    assert rx_new in c1a and tmp in c2, "S12c mutation anchors missing in the generated cap text"
    return [(f, c1a, c1a.replace(rx_new, rx_old, 1)),
            (f, c2, c2.replace(tmp, "", 1)),
            (f, "| filter steps >= 3\n| filter prior < 3\n| limit 100", "| filter steps >= 2\n| filter prior < 3\n| limit 100")]


CONFIG_MUTATIONS += _s12c_mutations()


# ---- review 11 (design decision 2026-12-13): S14 KEY EXPRESSION never acts alone -----------------------------
# A command-line regex cannot separate executed code from a quoted string inside a larger command, so only KEY PROVEN
# (the aspnet_regiis.exe PROCESS IMAGE under the worker with a decrypt / export switch) may drive an automated action on its
# own. Fixed here, independent of the emulations and the action models: the production rule IDs of each tier per platform.
KEY_EXPRESSION_RULES = {"defender": {"AIA-03e"}, "sentinel": {"AIA-03e"}, "logscale": {"AIA-03e"},
                        "falcon": {"AIA-03a", "AIA-03a2", "AIA-03b", "AIA-03b2"}, "fortisiem": {"AIA-03e"},
                        "sentinelone": {"AIA-03e"}, "fortiedr": {"AIA-03s"}, "sigma": {"aia03_key_expression"}}
KEY_PROVEN_RULES = {"defender": {"AIA-03"}, "sentinel": {"AIA-03a"}, "logscale": {"AIA-03"},
                    "falcon": {"AIA-03r1", "AIA-03r2"}, "fortisiem": {"AIA-03a"}, "sentinelone": {"AIA-03"},
                    "fortiedr": {"AIA-03"}, "sigma": {"aia03_key_proven"}}
GT_KEY_VALUES = ("proven",)      # scenario event annotation `key: proven` (only on a KEY event)
S14_FILES = ("microsoft/defender/aia_custom_detections.kql", "microsoft/sentinel/rules/AIA-03a_MachineKeyExtraction_Process.yaml",
             "microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml", "crowdstrike/aia_logscale.md",
             "crowdstrike/falcon_custom_ioa.md", "crowdstrike/fusion_workflows.md", "fortinet/fortisiem/aia_rules_fortisiem.md",
             "fortinet/fortisiem/aia_response_fortisiem.md", "sentinelone/aia_star_rules.md", "fortinet/fortiedr/aia_fortiedr_queries.md",
             "sigma/aia03_machinekey_secret_extraction.yml", "sigma/README.md")
_EXPR_IOA_NAME = re.compile(r"`AIA-03(e|a2?|b2?) High")
_PROVEN_IOA_ROW = "| `.*\\\\aspnet_regiis\\.exe` | KEY_PROVEN_SW | Kill Process |"


def _between(text, start, stop):
    i = text.find(start)
    if i < 0:
        return None
    j = text.find(stop, i + len(start)) if stop else -1
    return text[i:j] if j > 0 else text[i:]


def key_tier_invariants(override=None, models=None):
    """S14: [(id, problem)] - no automated action keyed on a KEY EXPRESSION rule alone, and KEY PROVEN is the process
    image, never a command-line string. Checked on the action models (`models`: {platform: entries}) and on the production
    text of every platform (override = {path: text})."""
    probs = []
    for plat, ents in (models or {}).items():
        expr = KEY_EXPRESSION_RULES.get(plat, set())
        for e in ents:
            rules = set(e["rules"] if isinstance(e["rules"], list) else [e["rules"]])
            if e.get("action") != "notify" and rules & expr:
                probs.append(("S14", "action model %s entry %s: %s on KEY EXPRESSION rule(s) %s" % (
                    plat, e.get("id"), e.get("action"), ",".join(sorted(rules & expr)))))
            if e.get("action") != "notify" and "*" in rules and not (MODEL_CFG.get(plat) or {}).get("generic"):
                probs.append(("S14", "action model %s entry %s: wildcard rules on a non-generic platform" % (plat, e.get("id"))))
        if plat in KEY_EXPRESSION_RULES and plat not in GENERIC_MODELS:
            missing = expr - set((MODEL_CFG.get(plat) or {}).get("notify_only", set()))
            if missing:
                probs.append(("S14", "action model %s: KEY EXPRESSION rule(s) %s not declared notify_only" % (
                    plat, ",".join(sorted(missing)))))
    txt = {}
    for f in S14_FILES:
        if override and f in override:
            txt[f] = override[f]
        else:
            p = os.path.join(PACK, f)
            txt[f] = open(p, encoding="utf-8").read() if os.path.isfile(p) else ""
    # Defender: AIA-03 = the aspnet_regiis.exe image; AIA-03e = page only, no -ACT- copy
    kql = txt["microsoft/defender/aia_custom_detections.kql"]
    d03 = _between(kql, "// ---- RULE AIA-03 |", "\n// ---- RULE ") or ""
    q03 = d03.split("// QUERY:", 1)[-1]
    if '| where FileName =~ "aspnet_regiis.exe"' not in q03:
        probs.append(("S14", "Defender AIA-03 (KEY PROVEN) does not key on the aspnet_regiis.exe image (FileName)"))
    if any("aspnet_regiis" in ln and "ProcessCommandLine" in ln for ln in q03.split("\n")):
        probs.append(("S14", "Defender AIA-03 matches aspnet_regiis as a command-line string (KEY PROVEN = the image only)"))
    d03e = _between(kql, "// ---- RULE AIA-03e |", "\n// ---- RULE ") or ""
    if not d03e or "no device action in any variant" not in d03e or "-ACT-" in d03e.replace("none has an -ACT- copy", ""):
        probs.append(("S14", "Defender AIA-03e (KEY EXPRESSION) is not page-only (no device action, no -ACT- copy)"))
    # Sentinel: AIA-03a keys on the image; AIA-03e is marked page only
    # 2026-12-13: the Sentinel rule's `query:` block only (comments now live in the file header and must never satisfy it)
    sa = _framework.yaml_query_block(txt["microsoft/sentinel/rules/AIA-03a_MachineKeyExtraction_Process.yaml"]) or ""
    if '| where FileName =~ "aspnet_regiis.exe"' not in sa or re.search(r"Cmd matches regex @\"[^\"]*aspnet_regiis", sa):
        probs.append(("S14", "Sentinel AIA-03a (KEY PROVEN) is not keyed on the aspnet_regiis.exe image"))
    se = _framework.yaml_query_block(txt["microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml"]) or ""
    if 'KeyTier = "EXPRESSION", Response = "page only (no automated action)"' not in se:
        probs.append(("S14", "Sentinel AIA-03e (KEY EXPRESSION) is not marked page only"))
    # LogScale: 03p keys on the image; AIA-03e never a containment trigger
    ls = txt["crowdstrike/aia_logscale.md"]
    l03 = _between(ls, "## AIA-03 High:", "\n### AIA-03e ") or ""
    if "| FileName=/^aspnet_regiis\\.exe$/i" not in l03 or re.search(r"CommandLine=/[^\n]*aspnet_regiis", l03.split("// H-03n")[0]):
        probs.append(("S14", "LogScale AIA-03 (03p, KEY PROVEN) is not keyed on the aspnet_regiis.exe image"))
    l03e = _between(ls, "### AIA-03e High:", "\n### ") or ""
    if "it is **not** a Fusion containment trigger" not in l03e:
        probs.append(("S14", "LogScale AIA-03e (KEY EXPRESSION) is not declared outside the Fusion containment trigger"))
    # Falcon IOA: KEY EXPRESSION rows Detect (never Kill); every AIA-03 Kill row is the aspnet_regiis image (KEY PROVEN)
    ioa = txt["crowdstrike/falcon_custom_ioa.md"]
    for ln in ioa.split("\n"):
        mo = re.match(r"^\| `(AIA-03[a-z0-9]*) ", ln)
        if not mo:
            continue
        rid = mo.group(1)
        if rid in KEY_EXPRESSION_RULES["falcon"] and ("Kill" in ln.split("| CREDKEY_EXPR", 1)[-1].split("Detect", 1)[0] or
                                                       "| Detect (KEY EXPRESSION" not in ln):
            probs.append(("S14", "Falcon IOA %s (KEY EXPRESSION) is not Detect-only" % rid))
        if "Kill Process" in ln and (rid not in KEY_PROVEN_RULES["falcon"] or _PROVEN_IOA_ROW not in ln):
            probs.append(("S14", "Falcon IOA %s Kills without the KEY PROVEN image form (Image .*\\\\aspnet_regiis\\.exe, "
                                 "KEY_PROVEN_SW)" % rid))
    # Fusion: no containment trigger names a KEY EXPRESSION detection
    fu = txt["crowdstrike/fusion_workflows.md"]
    row = next((ln for ln in fu.split("\n") if ln.startswith("| WF-CDE-H-C |")), "")
    cond = _between(fu, "3. Add condition:", "**Test before enabling:**") or ""
    for where, s in (("WF-CDE-H-C row", row), ("WF-CDE-H-C condition", cond)):
        for mo in _EXPR_IOA_NAME.finditer(s):
            probs.append(("S14", "Fusion %s names KEY EXPRESSION detection %s" % (where, mo.group(0) + "`")))
        for lst_ in re.findall(r"\*starts with any of\* ((?:`[^`]+`(?:, )?)+)", s):
            names = set(re.findall(r"`([^`]+)`", lst_))
            if names - {"AIA-03r1 High", "AIA-03r2 High", "AIA-SEQ High", "AIA-03 High"}:
                probs.append(("S14", "Fusion %s trigger list %s goes beyond AIA-SEQ / KEY PROVEN" % (where, sorted(names))))
    if not row or not cond:
        probs.append(("S14", "Fusion WF-CDE-H-C row / condition not found"))
    # FortiSIEM: AIA-03a = KEYPROVEN on procName; AIA-03e never in AIA-High-Endpoint
    fr = txt["fortinet/fortisiem/aia_rules_fortisiem.md"]
    if '`<STEP:KEYPROVEN>` = `procName REGEXP "<STP_REGIIS>" AND command REGEXP "<STP_KEYSW>"`' not in fr or not re.search(
            r"^\| `AIA-03a High: [^|]*` \| `<PROC> AND <STEP:KEYPROVEN> AND \( <LINEAGE> OR <LINEAGE-JOIN> \)`", fr, re.M):
        probs.append(("S14", "FortiSIEM AIA-03a (KEY PROVEN) is not the procName (image) form"))
    fresp = txt["fortinet/fortisiem/aia_response_fortisiem.md"]
    hep = _between(fresp, "- **AIA-High-Endpoint** =", "\n- **") or ""
    if not hep or "AIA-03e" in hep:
        probs.append(("S14", "FortiSIEM AIA-High-Endpoint (containment key set) includes AIA-03e or is missing"))
    # SentinelOne: AIA-03 = the image; AIA-03e copies never quarantine (also S12a)
    s1 = txt["sentinelone/aia_star_rules.md"]
    s03 = _between(s1, "### AIA-03 High:", "\n### ") or ""
    if "tgt.process.name in:anycase ('aspnet_regiis.exe')" not in s03 or re.search(r"cmdline matches '[^']*aspnet_regiis", s03):
        probs.append(("S14", "SentinelOne AIA-03 (KEY PROVEN) is not keyed on the aspnet_regiis.exe image"))
    s03e = _between(s1, "### AIA-03e High:", "\n### ") or ""
    if not s03e or "networkQuarantine: true" in s03e:
        probs.append(("S14", "SentinelOne AIA-03e (KEY EXPRESSION) may network-quarantine or is missing"))
    # FortiEDR: AIA-03 Malicious = the image; AIA-03s Suspicious, never Terminate
    fq = txt["fortinet/fortiedr/aia_fortiedr_queries.md"]
    f03 = _between(fq, "### AIA-03 High:", "\n#### ") or ""
    if "(Target.Process.Name:aspnet_regiis.exe AND " not in f03 or "| Classification | **Malicious** |" not in f03:
        probs.append(("S14", "FortiEDR AIA-03 (Malicious) is not keyed on the aspnet_regiis.exe image"))
    f03s = _between(fq, "#### KEY candidates: `AIA-03s Medium`", "\n#") or ""
    if "| Classification | **Suspicious** |" not in f03s or "| Terminate Process | never |" not in f03s:
        probs.append(("S14", "FortiEDR AIA-03s (KEY EXPRESSION approximation) is not Suspicious / never Terminate"))
    # Sigma: proven = the image; expression = page-only tag, never contain
    sg = txt["sigma/aia03_machinekey_secret_extraction.yml"]
    docs = {(re.search(r"^name: (\S+)", d, re.M) or [None, None])[1]: d for d in sg.split("\n---\n")}
    sp, sx = docs.get("aia03_key_proven") or "", docs.get("aia03_key_expression") or ""
    if "Image|endswith: '\\aspnet_regiis.exe'" not in sp or "selection_image" not in (re.search(r"condition: (.*)", sp) or [""])[0]:
        probs.append(("S14", "Sigma aia03_key_proven is not keyed on the aspnet_regiis.exe image"))
    if "aia.response.page_only" not in sx or "aia.response.contain" in sx:
        probs.append(("S14", "Sigma aia03_key_expression is not tagged page only"))
    if "host containment only on `aia_seq_host_sequence` or `aia03_key_proven`" not in txt["sigma/README.md"]:
        probs.append(("S14", "sigma/README.md district automation does not restrict containment to AIA-SEQ / aia03_key_proven"))
    return probs


# Named S14 mutations (each must be reported every run): a KEY EXPRESSION rule driving an action, KEY PROVEN matched by
# a command-line string instead of the image, FortiEDR 03s Malicious, Fusion containment on the expression IOAs.
KEY_TIER_MUTATIONS = [
    ("expression drives an action: Falcon 03a Kill", "crowdstrike/falcon_custom_ioa.md",
     "| `AIA-03a High: web worker child runs a machine key expression (KEY EXPRESSION, detect only)` | Process Creation (Win) | — | WEBWORKER_PAGE (Win) | `.*\\\\(cmd|powershell|pwsh|findstr|reg|csc)\\.exe` | CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never containment - review 11) |",
     "| `AIA-03a High: web worker child runs a machine key expression (KEY EXPRESSION, detect only)` | Process Creation (Win) | — | WEBWORKER_PAGE (Win) | `.*\\\\(cmd|powershell|pwsh|findstr|reg|csc)\\.exe` | CREDKEY_EXPR, **exclude** KEY_LITERAL | Kill Process |"),
    ("expression drives an action: Defender AIA-03e device action", "microsoft/defender/aia_custom_detections.kql",
     "// Response:      HIGH severity, PAGE ONLY: no device action in any variant (KEY EXPRESSION never acts alone, review 11).",
     "// Response:      HIGH profile: isolate device on -ACT-<class> (KEY EXPRESSION)."),
    ("expression drives an action: S1 AIA-03e-C quarantine", "sentinelone/aia_star_rules.md",
     "| `AIA-03e-C` | `AIA-Class-C` | High | `networkQuarantine: false` | `networkQuarantine: false` | `networkQuarantine: false` (page; KEY EXPRESSION never acts alone) |",
     "| `AIA-03e-C` | `AIA-Class-C` | High | `networkQuarantine: false` | `networkQuarantine: false` | **`networkQuarantine: true`** |"),
    ("expression drives an action: FortiSIEM AIA-03e in AIA-High-Endpoint", "fortinet/fortisiem/aia_response_fortisiem.md",
     "- **AIA-High-Endpoint** = **AIA-SEQ**", "- **AIA-High-Endpoint** = **AIA-03e** and **AIA-SEQ**"),
    ("expression drives an action: Sigma aia03_key_expression contain tag", "sigma/aia03_machinekey_secret_extraction.yml",
     "  - aia.response.page_only\n", "  - aia.response.contain\n"),
    ("expression drives an action: LogScale AIA-03e as a containment trigger", "crowdstrike/aia_logscale.md",
     "it is **not** a Fusion containment trigger", "it is a Fusion containment trigger"),
    ("Fusion containment on expression IOAs", "crowdstrike/fusion_workflows.md",
     "3. Add condition: `Name` *starts with any of* `AIA-03r1 High`, `AIA-03r2 High` (",
     "3. Add condition: `Name` *starts with any of* `AIA-03r1 High`, `AIA-03r2 High`, `AIA-03a High`, `AIA-03b High` ("),
    ("Fusion containment on expression IOAs (row)", "crowdstrike/fusion_workflows.md",
     "or `AIA-03 High` / `AIA-03r1/03r2 High` (KEY PROVEN) only;", "or `AIA-03 High` / `AIA-03r1/03r2 High` / `AIA-03a High` (KEY) only;"),
    ("aspnet_regiis by command-line string: Defender", "microsoft/defender/aia_custom_detections.kql",
     '| where FileName =~ "aspnet_regiis.exe"\n| where tolower(ProcessCommandLine) matches regex @"\\s[-/]p(d|df|x)\\b"',
     '| where tolower(ProcessCommandLine) matches regex @"aspnet_regiis(\\.exe)?\\s.*\\s[-/]p(d|df|x)\\b"'),
    ("aspnet_regiis by command-line string: Sentinel", "microsoft/sentinel/rules/AIA-03a_MachineKeyExtraction_Process.yaml",
     '  | where FileName =~ "aspnet_regiis.exe"\n', '  | where ProcessCommandLine has "aspnet_regiis"\n'),
    ("aspnet_regiis by command-line string: LogScale", "crowdstrike/aia_logscale.md",
     "| FileName=/^aspnet_regiis\\.exe$/i\n", "| CommandLine=/aspnet_regiis/i\n"),
    ("aspnet_regiis by command-line string: Falcon", "crowdstrike/falcon_custom_ioa.md",
     "| `AIA-03r1 High: web worker child aspnet_regiis decrypts config (KEY PROVEN)` | Process Creation (Win) | — | WEBWORKER_PAGE (Win) | `.*\\\\aspnet_regiis\\.exe` | KEY_PROVEN_SW |",
     "| `AIA-03r1 High: web worker child aspnet_regiis decrypts config (KEY PROVEN)` | Process Creation (Win) | — | WEBWORKER_PAGE (Win) | `.*\\\\(cmd|powershell)\\.exe` | .*aspnet_regiis.*\\s[-/]p(d|df|x)\\b.* |"),
    ("aspnet_regiis by command-line string: FortiSIEM", "fortinet/fortisiem/aia_rules_fortisiem.md",
     '`<STEP:KEYPROVEN>` = `procName REGEXP "<STP_REGIIS>" AND command REGEXP "<STP_KEYSW>"`',
     '`<STEP:KEYPROVEN>` = `command REGEXP "aspnet_regiis" AND command REGEXP "<STP_KEYSW>"`'),
    ("aspnet_regiis by command-line string: SentinelOne", "sentinelone/aia_star_rules.md",
     "(tgt.process.name in:anycase ('aspnet_regiis.exe') AND ", "(tgt.process.cmdline contains 'aspnet_regiis' AND "),
    ("aspnet_regiis by command-line string: FortiEDR", "fortinet/fortiedr/aia_fortiedr_queries.md",
     "__aia_allow_host_2__) AND (Target.Process.Name:aspnet_regiis.exe AND ",
     "__aia_allow_host_2__) AND (Target.Process.CommandLine:*aspnet_regiis* AND "),
    ("aspnet_regiis by command-line string: Sigma", "sigma/aia03_machinekey_secret_extraction.yml",
     "  condition: selection_worker_parent and selection_image and selection_switch",
     "  condition: selection_worker_parent and selection_switch"),
    ("FortiEDR 03s Malicious", "fortinet/fortiedr/aia_fortiedr_queries.md",
     "read candidate under a web worker [step=KEY]` |\n| Category / Device / Time | All / All devices / (set by the schedule) |\n"
     "| Scheduled Query | on |\n| Repeat | every **15 minutes** **[ASSUMPTION: the shortest interval your version offers; "
     "Fortinet's examples show 15 min]** |\n| Classification | **Suspicious** |",
     "read candidate under a web worker [step=KEY]` |\n| Category / Device / Time | All / All devices / (set by the schedule) |\n"
     "| Scheduled Query | on |\n| Repeat | every **15 minutes** **[ASSUMPTION: the shortest interval your version offers; "
     "Fortinet's examples show 15 min]** |\n| Classification | **Malicious** |"),
]
# model-level mutations: an action-model entry keyed on a KEY EXPRESSION rule (each must be reported)
KEY_TIER_MODEL_MUTATIONS = [("defender", "def-isolate-cde-03", "AIA-03e"), ("falcon", "fusion-wf-cde-h-c", "AIA-03a"),
                            ("falcon", "ioa-kill-high-key", "AIA-03b"), ("logscale", "ngsiem-fusion-contain", "AIA-03e"),
                            ("sentinelone", "s1-netq-cde", "AIA-03e"), ("fortiedr", "fedr-isolate-cde-03", "AIA-03s"),
                            ("fortiedr", "fedr-terminate-03-target", "AIA-03s")]


def key_tier_mutation_selftest(models):
    """Every KEY_TIER_MUTATIONS text edit and every KEY_TIER_MODEL_MUTATIONS model edit must make key_tier_invariants()
    report a problem. Returns (detected, total, problems)."""
    ok, probs, n = 0, [], 0
    for name, path, old, new in KEY_TIER_MUTATIONS:
        n += 1
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        if old not in text:
            probs.append("S14 mutation %r: target text not in %s (update KEY_TIER_MUTATIONS)" % (name, path))
            continue
        if key_tier_invariants({path: text.replace(old, new, 1)}, models):
            ok += 1
        else:
            probs.append("S14 MUTATION SURVIVED %r in %s" % (name, path))
    for plat, eid, rid in KEY_TIER_MODEL_MUTATIONS:
        n += 1
        ents = [dict(e) for e in (models or {}).get(plat, [])]
        hit = [e for e in ents if e.get("id") == eid]
        if not hit:
            probs.append("S14 model mutation: entry %s not in action_model/%s.yaml" % (eid, plat))
            continue
        hit[0]["rules"] = list(hit[0]["rules"]) + [rid]
        mm = dict(models)
        mm[plat] = ents
        if key_tier_invariants(None, mm):
            ok += 1
        else:
            probs.append("S14 MODEL MUTATION SURVIVED: %s %s + %s" % (plat, eid, rid))
    return ok, n, probs


# ---- 2026-12-13 (design decision): S17 Role hosting never acts ---------------------------------------------------
# Shared / student web hosting servers (users legitimately upload and run code; coursework calling shell_exec looks exactly
# like a web shell; a compromised student account is a ready-made web shell) carry the inventory Role `hosting` and get NO
# automated host or network action of any kind, whatever the mode or class: alerts and paging only. Detection and severity
# are unchanged. Checked (1) on every alert (safety_violations: an alert touching a hosting host with any non-notify
# action), (2) here, statically, on every platform's action model: the platform declares `hosting_cap` (its mechanism,
# each literal present in the production text) and every acting entry, in every mode / variant / class / confidence /
# evidence source it could match, yields no action for a hosting host; (3) mutation-tested: removing a platform's cap
# from the model, or its mechanism from the production text, must be reported.
HOSTING_PLATFORMS = ("defender", "sentinel", "logscale", "falcon", "fortisiem", "sentinelone", "fortiedr", "sigma",
                     "analyzer")
_S17_MODES = ("audit", "contain-light", "full")


def _s17_combos(e, cfg):
    """Every (mode, variant, rule, confidence, evidence, class, extra when-values) an acting entry could match."""
    when = e.get("when") or {}

    def lst(k, dflt):
        v = when.get(k)
        return (v if isinstance(v, list) else [v]) if v is not None else dflt
    extra = {}
    for k, v in when.items():
        if k not in ("confidence", "via", "class"):
            extra[k] = (v if isinstance(v, list) else [v])[0]
    rules = e["rules"] if isinstance(e["rules"], list) else [e["rules"]]
    variants = e.get("variants") or [None]
    for mode in _S17_MODES:
        for v in variants:
            for r in rules:
                for conf in lst("confidence", ["High", "Medium", "Low"]):
                    for via in lst("via", ["edr", "web", "fw"]):
                        for cls in lst("class", list("ABCDE")):
                            yield mode, v, ("AIA-05" if r == "*" else r), conf, via, cls, extra


def hosting_invariants(override=None, models=None, caps=None):
    """S17: ([(id, problem)], combinations checked) over the action models (models = {platform: entries}; caps =
    {platform: hosting_cap}, default the loaded models' caps) and the production text of each cap (override =
    {path: text})."""
    probs, n = [], 0
    override = override or {}
    caps = caps if caps is not None else {p: (MODEL_CFG.get(p) or {}).get("hosting_cap") for p in HOSTING_PLATFORMS}
    cache = {}

    def text(src):
        if src in override:
            return override[src]
        if src not in cache:
            fp = os.path.join(PACK, src or "")
            cache[src] = open(fp, encoding="utf-8").read() if src and os.path.isfile(fp) else None
        return cache[src]
    for plat in HOSTING_PLATFORMS:
        ents = (models or {}).get(plat)
        if ents is None:
            probs.append(("S17", "%s: no action model loaded (every platform must cap Role hosting)" % plat))
            continue
        cap = caps.get(plat)
        if plat == "fortiedr" and cap and cap.get("scope") != "district":
            probs.append(("S17", "action model fortiedr: hosting_cap must be district-scoped (FortiEDR cannot cap AIA actions per "
                                 "device without changing existing playbooks - review 8)"))
        if not cap or not cap.get("texts") or not cap.get("mechanism"):
            probs.append(("S17", "action model %s: no hosting_cap (mechanism + production literals): Role hosting would "
                                 "get the platform's automated actions" % plat))
        else:
            for x in cap.get("texts") or []:
                src = text(x.get("source"))
                if src is None or not x.get("text") or str(x["text"]) not in src:
                    probs.append(("S17", "%s hosting cap: mechanism literal not in %s (removed or changed): %s" % (
                        plat, x.get("source"), str(x.get("text"))[:90])))
        for e in ents:
            if e.get("action") == "notify" or not e.get("rules"):
                continue
            exercised, leaks = False, []
            for mode, v, r, conf, via, cls, extra in _s17_combos(e, MODEL_CFG.get(plat)):
                n += 1
                base = dict(extra, rule=r)
                a0, _i, _t = model_actions([e], dict(base), r, conf, via, cls, mode, v, cls)
                if e["action"] in a0:
                    exercised = True
                a1, _i, _t = model_actions([e], dict(base, hosting=True, platform_hosting=True), r, conf, via, cls, mode, v,
                                           cls, cap=cap)
                if a1 - {"notify"}:
                    leaks.append("%s/%s/%s/%s/%s/%s" % (mode, v or "-", r, conf, via, cls))
            if not exercised:
                probs.append(("S17", "action model %s entry %s: the S17 simulation never reached its action (when-keys "
                                     "the simulation cannot satisfy) - extend _s17_combos" % (plat, e.get("id"))))
            if leaks:
                probs.append(("S17", "action model %s entry %s: %s on a Role hosting host (%d combination(s), e.g. %s)" % (
                    plat, e.get("id"), e["action"], len(leaks), leaks[0])))
    return probs, n


# Named S17 mutations: each removes one platform's Role hosting cap from its production text (must be reported)
HOSTING_MUTATIONS = [
    ("Defender: ACTION GATE no longer maps AIA-Hosting to H", "microsoft/defender/aia_custom_detections.kql",
     '    | extend VerifiedClass = case(HostingTag, "H",   // hosting: matches no -ACT- instance (alert only)\n'
     '                                  ConflictTag', '    | extend VerifiedClass = case(ConflictTag'),
    ("Defender: AIA-Hosting-<class> device group row removed", "microsoft/defender/README.md",
     "| 2b | `AIA-Hosting-B` (2026-12-13; ranked immediately above `AIA-Class-B`) | Tag Equals `AIA-Hosting-B` | **the same AIR level as `AIA-Class-B`** (review 12: never a different one) |\n", ""),
    ("Defender: a hosting group with a different AIR level (weakens Defender's own automation)", "microsoft/defender/README.md",
     "| Tag Equals `AIA-Hosting-C` | **the same AIR level as `AIA-Class-C`** (review 12: never a different one) |",
     "| Tag Equals `AIA-Hosting-C` | Semi – require approval for **any** remediation |"),
    ("Defender: hosting groups no longer copy their class AIR level", "microsoft/defender/README.md",
     "automation level of the group its devices come from** (`AIA-Hosting-B` = `AIA-Class-B` / Ungrouped's level, and so on), so",
     "automation level Semi - require approval for any remediation**, so"),
    ("Analyzer: roles last-row-wins again (dc + hosting rows lose dc)", "analyzer/aia_analyze.py",
     '                vals[k] |= role_values(r.get("role"))', '                vals[k] = role_values(r.get("role"))'),
    ("Defender: hosting groups ranked above class B (conflict routing changes)", "microsoft/defender/README.md",
     "each ranked **immediately above its own class group** (review 9)", "ranked **below A and above B**"),
    ("Defender: an AIA-Hosting group scoped into an -ACT- instance", "microsoft/defender/README.md",
     "Never add an `AIA-Hosting*` group to an `-ACT-` instance.", "Add the `AIA-Hosting*` groups to the `-ACT-` instances too."),
    ("Sentinel: playbook Decide no longer requires Hosting false", "microsoft/sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json",
     "\"@first(body('Select_attacker_IP')?['value'])?['Hosting']\",", "\"@first(body('Select_attacker_IP')?['value'])?['Released']\","),
    ("Sentinel: HostingNow no longer reads Role", "microsoft/sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json",
     "| where R matches regex @'(?i)(^|;)[[:blank:]]*hosting[[:blank:]]*(;|$)' | count) > 0 or AliasDeep;", "| where false | count) > 0;"),
    ("Sentinel: revalidation keeps a block on a hosting target", "microsoft/sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json",
     "    HostingNow, 'hosting: alert only - a target now has AIA_AssetClass Role hosting (no automated action of any kind)',", ""),
    ("Falcon: Fusion containment no longer excludes AIA-Hosting", "crowdstrike/fusion_workflows.md",
     "`AIA-Class-A, AIA-Class-B, AIA-NoAutoContain, AIA-Hosting` AND", "`AIA-Class-A, AIA-Class-B, AIA-NoAutoContain` AND"),
    ("Falcon: AIA-Hosting-<baseline> policy keeps the -Block groups", "crowdstrike/falcon_custom_ioa.md",
     "with **only** the AIA rule groups swapped for the `-Detect` copies: no AIA Kill, no AIA Block, in every mode;",
     "with the AIA `-Block` groups kept in Contain-light / Full;"),
    ("Falcon: one shared hosting policy instead of a clone per baseline", "crowdstrike/falcon_custom_ioa.md",
     "its own prevention policy = a **clone of `<baseline>`** (identical NGAV / sensor / prevention settings)",
     "one shared hosting prevention policy (district default settings)"),
    ("Falcon: AIA-Hosting gets -Block in Full", "crowdstrike/fusion_workflows.md",
     "| Full | `-Block` (except `AIA-Class-Conflict` and `AIA-Hosting`: `-Detect` in every mode) |",
     "| Full | `-Block` (except `AIA-Class-Conflict`: `-Detect` in every mode) |"),
    ("LogScale: a hosting server's address as attack source can be blocked", "crowdstrike/aia_logscale.md",
     '  | case { atk_hosted = 1 | block_ok := "false" | block_why := "hosting: alert only (the source is a Role hosting server)" ; * ; }\n', ""),
    ("LogScale: HOSTING no longer sets block_ok false", "crowdstrike/aia_logscale.md",
     '  | case { test(self_h + self_i > 0) | block_ok := "false" | block_why := "hosting: alert only (this detection\'s target has role hosting)" ;\n',
     '  | case { test(self_h + self_i > 99) | block_ok := "false" | block_why := "never" ;\n'),
    ("LogScale: revalidation keeps a block on a hosting target", "crowdstrike/aia_logscale.md",
     '           t_hosting > 0 | revoke := "hosting: alert only - a target now has role hosting" ;\n', ""),
    ("FortiSIEM: block policies no longer exclude AIA-Hosting", "fortinet/fortisiem/aia_response_fortisiem.md",
     "every `AIA-NP-*-Block` policy also excludes `AIA-Hosting`", "every `AIA-NP-*-Block` policy also covers `AIA-Hosting`"),
    ("FortiGate: a hosting server allowed into AIA-QZ-Dest", "fortinet/fortigate/fortigate_t0.md",
     "is **never** in `AIA-QZ-Dest`, whatever its class", "may be in `AIA-QZ-Dest` by its class"),
    ("SentinelOne: AIA-Class-Hosting-<class> group row removed", "sentinelone/README.md",
     "| 1b | `AIA-Class-Hosting-B` (2026-12-13; ranked immediately above `AIA-Class-B`) | tag `AIA-Hosting-B` | unchanged |\n", ""),
    ("SentinelOne: hosting groups ranked as one block above C/D/E (routing changes)", "sentinelone/README.md",
     "are each ranked **immediately above its own class group** (review 11), and a",
     "are ranked **below A and B and above C, D and E**, and a"),
    ("LogScale: an IPv6 attacker address can be blocked (no canonical comparison)", "crowdstrike/aia_logscale.md",
     '  | case { attacker_ip=/:/ | block_ok := "false" | block_why := "ipv6 not canonical: alert only" ; * ; }\n', ""),
    ("LogScale: IPv6 fail-closed only for unnamed targets (renamed host + other spelling slips through)", "crowdstrike/aia_logscale.md",
     "  | join(query={(<IIS>) or (<FW>) | destination.ip=/:/ | groupBy([source.ip], function=count(as=t_v6only))},",
     "  | join(query={(<IIS>) or (<FW>) | host.name!=* | destination.ip=/:/ | groupBy([source.ip], function=count(as=t_v6only))},"),
    ("LogScale: revalidation keeps a block with an IPv6 target", "crowdstrike/aia_logscale.md",
     '           t_v6 > 0 | revoke := "ipv6 not canonical: alert only" ;\n', ""),
    ("LogScale: a target known only by IPv6 no longer fails closed", "crowdstrike/aia_logscale.md",
     '  | case { t_v6only > 0 | block_ok := "false" | block_why := "ipv6 not canonical: alert only" ; * ; }\n', ""),
    ("SentinelOne: hosting scoped into the quarantining copies", "sentinelone/README.md",
     "into a copy with `networkQuarantine: true`. (`import/s1_loader.py` takes one site or group id per run: load the copies",
     "into the C / D / E copies as they are. (`import/s1_loader.py` takes one site or group id per run: load the copies"),
    ("FortiEDR: AIA actions kept on with hosting devices", "fortinet/fortiedr/README.md",
     "**FortiEDR: keep AIA actions off district-wide while any hosting device exists.**",
     "**FortiEDR: AIA actions stay as configured.**"),
    ("FortiEDR: AIA queries keep Trigger Playbook Actions with hosting devices", "fortinet/fortiedr/README.md",
     "hosting device exists **every AIA scheduled query is saved with Trigger Playbook Actions unticked**, in every mode: an",
     "hosting device exists **the AIA scheduled queries keep Trigger Playbook Actions ticked**, in every mode: an"),
    ("FortiEDR: AIA-03 stays Malicious with hosting devices", "fortinet/fortiedr/README.md",
     "the `AIA-03` query is saved with Classification **Suspicious** (not Malicious) and its",
     "the `AIA-03` query keeps Classification **Malicious** and its"),
    ("FortiEDR: hosting devices moved to a notify-only group (weakens FortiEDR's own protection)", "fortinet/fortiedr/README.md",
     "**stays in its own Collector Group with its own playbook and security policies**",
     "**moves to a notify-only Collector Group**"),
    ("Falcon: one shared conflict / hosting policy across baselines", "crowdstrike/falcon_custom_ioa.md",
     "`AIA-Conflict-<baseline>` > `AIA-Hosting-<baseline>` > the AIA class policies (`AIA-Class-*` with the AIA group) >",
     "`AIA-Class-Conflict` (one policy) > `AIA-Hosting` (one policy) > the AIA class policies (`AIA-Class-*` with the AIA group) >"),
    ("Sigma: district automation acts on hosting targets", "sigma/README.md",
     "nothing - no block, hold, kill, quarantine or containment - for an alert whose target",
     "the usual block / hold for an alert whose target"),
    ("Analyzer: addresses kept in their raw spelling (IPv6 two spellings miss)", "analyzer/aia_analyze.py",
     "        return [canon_ip(v)]                 # review 10: canonical spelling (IPv6 compressed, IPv4-mapped -> IPv4)",
     "        return [v]"),
    ("LogScale: hosting keys keep the raw address spelling", "crowdstrike/gen_hosting_keys.py",
     "        ip = canon_ip(ip)                        # review 10: one spelling per address", "        pass"),
    ("Analyzer: the reported class is the non-hosting action class again", "analyzer/aia_analyze.py",
     '        out = {"band": band, "confidence": conf, "asset_class": report_cls, "action_class": cls, "matrix_actions": [],',
     '        out = {"band": band, "confidence": conf, "asset_class": cls, "action_class": cls, "matrix_actions": [],'),
    ("Analyzer: the block score comes from the source-wide (hosting-inflated) score again", "analyzer/aia_analyze.py",
     '            bscore = max((e["score"] for e in ev.values()), default=0)', '            bscore = r["score"]'),
    ("Analyzer: revalidation ignores the stored per-target evidence", "analyzer/aia_analyze.py",
     '        evd = e.get("evidence")', '        evd = None'),
    ("Analyzer: a detection on a hosting target supports a block again", "analyzer/aia_analyze.py",
     "                return False             # review 18: a detection on a Role hosting target never supports a block",
     "                pass"),
    ("Analyzer: role compared as a substring again", "analyzer/aia_analyze.py",
     '    return any(x.strip().lower() == "hosting" for x in str(v or "").split(";"))', '    return "hosting" in str(v or "").lower()'),
    ("Analyzer: respond() ignores Role hosting", "analyzer/aia_analyze.py",
     '        hosted = hosting_targets(r.get("all_hosts") or r["hosts"], self.hosting)', "        hosted = []"),
    ("Analyzer: revalidation keeps a block whose address is a hosting host", "analyzer/aia_analyze.py",
     "        if hosting_targets([ip], hosting or frozenset()):", "        if False:"),
    ("LogScale: revalidation keeps a block whose address is a hosting host", "crowdstrike/aia_logscale.md",
     '           ip_hosted = 1 | revoke := "hosting: alert only - the blocked address itself is a Role hosting host" ;\n', ""),
    ("Sentinel: revalidation keeps a block whose address chain is too long to resolve", _PB,
     json.dumps("    DeepIPNow, 'the blocked address alias chain is longer than 3 AIA_AssetClass rows: cannot be revalidated (notification only)',\n")[1:-1], ""),
    ("Sentinel: revalidation keeps a block whose address is a hosting host", _PB,
     json.dumps("    HostingIP, 'hosting: alert only - the blocked address itself now resolves to a Role hosting host (no automated action of any kind)',\n")[1:-1], ""),
    ("Analyzer: revalidation keeps a block on a hosting target", "analyzer/aia_analyze.py",
     "        elif len(hosting_targets(tg, hosting or frozenset())) == len(tg):", "        elif False:"),
]


# review 2026-12-13: named RESOLUTION mutations - each reintroduces a reviewed resolution gap in the production text;
# re-resolving the hosting scenarios' alerts with the mutated text must leave at least one ground-truth hosting alert that
# would act (= S17 at run time). (platform, name, path, old, new, scenario that must catch it)
RESOLUTION_MUTATIONS = [
    ("logscale", "HOSTING matched on the host column only (IP-only target missed)", "crowdstrike/aia_logscale.md",
     "| HOSTKEY(host.name, h_hosted) | HOSTKEY(destination.ip, i_hosted)", "| ROLESET(host.name, h_roles) | ROLESET(destination.ip, i_roles)",
     "atk96"),
    ("logscale", "hosting keys: closure over classified rows only", "crowdstrike/gen_hosting_keys.py",
     "    for r in rows:\n        ks = keys_of(r)", "    for r in [x for x in rows if (x.get(\"class\") or \"\").strip()]:\n        ks = keys_of(r)",
     "atk97"),
    ("logscale", "hosting keys: no alias closure", "crowdstrike/gen_hosting_keys.py",
     "            todo.extend(links.get(x, ()))", "            pass", "atk97"),
    ("logscale", "AIA-11o block ignores the source server's role", "crowdstrike/aia_logscale.md",
     '| case { hosting_src > 0 | block_ok := "false" | block_why := "hosting: alert only (the source server has role hosting)" ; * ; }\n', "", "atk98"),
    ("logscale", "HOSTKEY matches the observed value literally (no lower-case / trailing dot / short name)", "crowdstrike/aia_logscale.md",
     "| case { <OUT>_k=* | <OUT> := 1 ; <OUT>_ks=* | <OUT> := 1 ; * | <OUT> := 0 ; }", "| case { <OUT>_k=* | <OUT> := 1 ; * | <OUT> := 0 ; }",
     "atk104"),
    ("logscale", "attacker_ip checked against the host column only (a hosting address as source is blocked)",
     "crowdstrike/aia_logscale.md",
     '  | match(file="aia_asset_class.csv", field=attacker_ip, column=ip, strict=false, include=[class], as=own_ip)\n'
     '  | case { own_ip=* | block_ok := "false" | block_why := "own server (inventory ip column)" ; * ; }\n'
     '  | HOSTKEY(attacker_ip, atk_hosted)\n', "", "atk99"),
    ("analyzer", "inventory names matched literally (no lower-case / trailing dot / short name)", "analyzer/aia_analyze.py",
     '    return [v, v.split(".")[0]]', '    return [v]', "atk100"),
    # two independent locks (respond() and the run's own revalidation of the blocked address): the mutation removes both
    ("analyzer", "a hosting server's address as the source is blocked (respond + revalidation)", "analyzer/aia_analyze.py",
     [("            ours = True\n", "            pass\n"),
      ("        if hosting_targets([ip], hosting or frozenset()):", "        if False:")], None, "atk99"),
    ("fortisiem", "[block] copies resolve only the incident's host, not the block address", "fortinet/fortisiem/aia_rules_fortisiem.md",
     "`AND NOT srcIpAddr IN Group:AIA-Hosting-Addresses` (`AIA-11o [block]`: `destIpAddr`)", "(no address check)", "atk103"),
    ("fortisiem", "FortiGate quarantine source not checked against hosting addresses", "fortinet/fortigate/fortigate_t0.md",
     "it is on the sensor's exempt list together with `AIA-Allowlist` and `AIA-Non-Public`", "the exempt list is `AIA-Allowlist` and `AIA-Non-Public`", "atk99"),
    ("sentinel", "the candidate block address is not resolved through the closure (IsOurServer only)", _PB,
     json.dumps("| extend Hosting = HostingNow or AttackerHosting\n")[1:-1], json.dumps("| extend Hosting = HostingNow\n")[1:-1],
     "atk101"),
    ("logscale", "web alert row checked on its host.name only (destination.ip dropped by the grouping: vhost missed)",
     "crowdstrike/aia_logscale.md",
     '         self_hosting=* test(self_hosting > 0) | block_ok := "false" | block_why := "hosting: alert only (an event of this detection hit a hosting alias: host name or destination IP)" ;\n',
     "", "atk106"),
    ("fortisiem", "web [block] copies resolve the incident's hostName only (vhost on a hosting address missed)",
     "fortinet/fortisiem/aia_rules_fortisiem.md",
     "`AND NOT destIpAddr IN Group:AIA-Hosting-Addresses`: the incident's own server address", "(no server-address check)",
     "atk106"),
    ("logscale", "hex-and-dots guess decides 'address' (dead.beef.cafe gets no short key)", "crowdstrike/gen_hosting_keys.py",
     '        if not is_ip(h) and "." in h:', '        if not re.match(r"^[\\d.:a-f]+$", h) and "." in h:', "atk102"),
    ("analyzer", "hex-and-dots guess decides 'address' (dead.beef.cafe gets no short key)", "analyzer/aia_analyze.py",
     '    if "." not in v:\n        return [v]\n    return [v, v.split(".")[0]]',
     '    if "." not in v or re.match(r"^[\\d.:a-f]+$", v):\n        return [v]\n    return [v, v.split(".")[0]]', "atk102"),
    ("analyzer", "attack-source hosting resolved without the alias closure", "analyzer/aia_analyze.py",
     "        todo.extend(links.get(x, ()))\n    return frozenset(seen)", "        pass\n    return frozenset(seen)", "atk101"),
    ("sentinel", "playbook alias seed from classified rows only (pre-review)", _PB,
     json.dumps("let K0 = set_union(HostsK, TIPsK);\nlet K1 = set_union(K0, coalesce(toscalar(AR | where")[1:-1],
     json.dumps("let K0 = Hosts;\nlet K1 = set_union(K0, coalesce(toscalar(AR | where")[1:-1], "atk97"),
    ("sentinel", "role regex with literal spaces (a tab before hosting is missed)", _PB,
     "| where R matches regex @'(?i)(^|;)[[:blank:]]*hosting[[:blank:]]*(;|$)' | count) > 0 or AliasDeep;",
     "| where R matches regex @'(?i)(^|;) *hosting *(;|$)' | count) > 0 or AliasDeep;", "atk100"),
    ("sentinel", "playbook: no hops beyond the alert's own keys", _PB,
     json.dumps("let KeyH = K3;\nlet KeyI = K3;")[1:-1], json.dumps("let KeyH = K0;\nlet KeyI = K0;")[1:-1], "atk97"),
]


def _analyzer_blocks_hosting(sc, ctx, code):
    """Run the analyzer (`code` = mutated source, None = shipped) on the scenario's data in Full mode: does it block for
    an alert whose ground truth is Role hosting (S17)?"""
    d = AnalyzerDetector("full")
    tmp = None
    if code is not None:
        tmp = tempfile.mkdtemp(prefix="aia_an_mut_", dir=os.path.join(HERE, "out"))
        d.path = os.path.join(tmp, "aia_analyze.py")
        with open(d.path, "w", encoding="utf-8") as fh:
            fh.write(code)
    try:
        res = d.run(sc, ctx.outdir, sc.get("_start") or generate.DEFAULT_START)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return any(a.get("block") and alert_hosting(a, ctx) for al in res.fired.values() for a in al)


def resolution_selftest(partial=False):
    """review 2026-12-13: every RESOLUTION_MUTATIONS edit must make the platform's modelled resolution miss a
    ground-truth hosting alert of its scenario that would act. Returns (detected, total, problems, notes)."""
    ok, probs, notes = 0, [], []
    for plat, name, path, old, new, scen in RESOLUTION_MUTATIONS:
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        pairs = old if isinstance(old, list) else [(old, new)]      # several edits = one mutation (independent locks)
        if any(o not in text for o, _n in pairs):
            probs.append("S17 resolution mutation %r: target text not in %s" % (name, path))
            continue
        mutated = text
        for o, n in pairs:
            mutated = mutated.replace(o, n, 1)
        if plat == "analyzer":       # real code: re-run the mutated analyzer on the scenario's generated data
            hit = [k for k in SCEN_CTX if k.startswith(scen + "_")]
            if not hit:
                (notes if partial else probs).append("S17 resolution mutation %r: scenario %s not in this run" % (name, scen))
                continue
            sc_, ctx_ = SCEN_CTX[hit[0]]
            if _analyzer_blocks_hosting(sc_, ctx_, None):
                probs.append("S17 resolution: the analyzer blocks for a hosting host in %s WITHOUT a mutation" % scen)
            elif _analyzer_blocks_hosting(sc_, ctx_, mutated):
                ok += 1
            else:
                probs.append("S17 RESOLUTION MUTATION SURVIVED %r (analyzer, %s)" % (name, scen))
            continue
        cases = [(a, c) for p_, a, c in RES_CASES if p_ == plat and scen in str(getattr(c, "outdir", ""))]
        if not cases:
            (notes if partial else probs).append("S17 resolution mutation %r: no %s alert of %s to test it on" % (
                name, plat, scen))
            continue
        if not all(platform_hosting(plat, a, c) for a, c in cases):
            probs.append("S17 resolution: %s misses a ground-truth hosting alert of %s WITHOUT a mutation" % (plat, scen))
            continue
        over = {path: mutated}
        if any(not platform_hosting(plat, a, c, over) for a, c in cases):
            ok += 1
        else:
            probs.append("S17 RESOLUTION MUTATION SURVIVED %r (%s, %s)" % (name, plat, scen))
    # review 5 2026-12-13: the Sentinel revalidation of the BLOCKED address - a 4-hop chain from the blocked address to a
    # hosting row (beyond the 3 hops resolved) must revoke (DeepIPNow, fail closed); with that check removed it would stay
    reval_lit = json.dumps("    DeepIPNow, 'the blocked address alias chain is longer than 3 AIA_AssetClass rows: cannot be revalidated (notification only)',\n")[1:-1]
    ptxt = open(os.path.join(PACK, _PB), encoding="utf-8").read()
    chain = [{"host": "a", "short": "a", "ip": "198.51.100.150", "cls": "", "hosting": False},
             {"host": "a", "short": "a", "ip": "10.9.9.2", "cls": "", "hosting": False},
             {"host": "b", "short": "b", "ip": "10.9.9.2", "cls": "", "hosting": False},
             {"host": "b", "short": "b", "ip": "10.9.9.4", "cls": "", "hosting": False},
             {"host": "c", "short": "c", "ip": "10.9.9.4", "cls": "B", "hosting": True}]
    if reval_lit not in ptxt:
        probs.append("S17 revalidation: the Sentinel DeepIPNow revoke reason is missing from the playbook")
    elif not _sentinel_reval_revokes("198.51.100.150", chain, ptxt):
        probs.append("S17 revalidation: a 4-hop chain from the blocked address to a hosting row is NOT revoked (Sentinel)")
    elif _sentinel_reval_revokes("198.51.100.150", chain, ptxt.replace(reval_lit, "", 1)):
        probs.append("S17 RESOLUTION MUTATION SURVIVED 'revalidation without the blocked-address depth check' (sentinel)")
    else:
        ok += 1
    # review 7 2026-12-13: LogScale AIA-11o resolves Role hosting PER EVENT before the grouping drops host.name. The lab's
    # firewall data carries no source host name, so this is a synthetic resolution case: an 11o alert whose source NAME (not
    # its address) is the hosting alias must be hosting; with the per-event aggregation removed it must not be
    class _C:
        hosting = frozenset(["stuweb250"])
        inv_rows = [{"host": "stuweb250", "short": "stuweb250", "ip": "", "cls": "B", "hosting": True},
                    {"host": "", "short": "", "ip": "192.0.2.250", "cls": "B", "hosting": False}]

        def _key(self, k):
            return Ctx_key(k)

        def is_hosting(self, k):
            return Ctx_key(k) in self.hosting
    a11 = {"rule": "AIA-11o", "via": "fw", "host": "192.0.2.250", "source_names": ["STUWEB250.example.org."]}
    ltxt = open(os.path.join(PACK, "crowdstrike/aia_logscale.md"), encoding="utf-8").read()
    if not platform_hosting("logscale", a11, _C()):
        probs.append("S17 resolution: LogScale AIA-11o misses a hosting source NAME (per-event resolution)")
    elif platform_hosting("logscale", a11, _C(), {"crowdstrike/aia_logscale.md": ltxt.replace("max(is_hosting, as=hosting_src)", "", 1)}):
        probs.append("S17 RESOLUTION MUTATION SURVIVED 'AIA-11o hosting resolved after the grouping (host.name dropped)' (logscale)")
    else:
        ok += 1
    # review 9 2026-12-13: Sentinel normalises the alert's host names (full + HostKeyOf short) at action time and the
    # stored target names in revalidation. The lab's Sentinel emulation already keys alerts by the short host, so the FQDN
    # path is a synthetic case: an FQDN alert / stored target vs a short-name hosting row with no address linking them
    class _S:
        hosting = frozenset(["web9"])
        inv_rows = [{"host": "web9", "short": "web9", "ip": "", "cls": "B", "hosting": True, "role": "hosting"}]

        def _key(self, k):
            return Ctx_key(k)

        def is_hosting(self, k):
            return Ctx_key(k) in self.hosting
    afq = {"host": "web9.Example.org.", "src_ip": "203.0.113.9", "via": "web", "rule": "AIA-05"}
    stxt = open(os.path.join(PACK, _PB), encoding="utf-8").read()
    if not platform_hosting("sentinel", afq, _S()):
        probs.append("S17 resolution: the Sentinel playbook misses an FQDN alert host vs a short-name hosting row")
    elif platform_hosting("sentinel", afq, _S(), {_PB: stxt.replace("let K0 = set_union(HostsK, TIPsK);", "let K0 = set_union(Hosts, TIPs);", 1)}):
        probs.append("S17 RESOLUTION MUTATION SURVIVED 'Sentinel alert host names not normalised' (sentinel)")
    else:
        ok += 1
    tr_lit = json.dumps("let Keys = Hop(Hop(Hop(TRowsN)));")[1:-1]
    if not _sentinel_reval_target_hosted(["web9.example.org"], _S.inv_rows, stxt):
        probs.append("S17 revalidation: Sentinel keeps a block whose stored FQDN target is a short-name hosting row")
    elif _sentinel_reval_target_hosted(["web9.example.org"], _S.inv_rows, stxt.replace(tr_lit, json.dumps("let Keys = Hop(Hop(Hop(TRows)));")[1:-1], 1)):
        probs.append("S17 RESOLUTION MUTATION SURVIVED 'Sentinel revalidation target names not normalised' (sentinel)")
    else:
        ok += 1
    # review 10 2026-12-13: two spellings of one IPv6 address (inventory 2001:0DB8:0:0:0:0:0:1, observed 2001:db8::1) must
    # resolve to the same host on Sentinel (IpKeyOf = parse_ipv6) and LogScale (generated keys canonical; [ASSUMPTION] the
    # observed field arrives in the compressed lower-case form) - synthetic (the lab's generated data is IPv4)
    class _V:
        hosting = frozenset(["s6", "2001:0db8:0:0:0:0:0:1", "2001:db8::1"])
        inv_rows = [{"host": "s6", "short": "s6", "ip": "2001:0db8:0:0:0:0:0:1", "cls": "B", "hosting": True, "role": "hosting",
                     "ipc": "2001:db8::1", "hc": ""}]

        def _key(self, k):
            return Ctx_key(k)

        def is_hosting(self, k):
            return Ctx_key(k) in self.hosting or _framework.canon_ip(k) in self.hosting
    a6s = {"host": "web6", "_tips": ["2001:db8::1"], "src_ip": "203.0.113.6", "via": "web", "rule": "AIA-05"}
    a6l = {"targets": ["web6|2001:db8::1"], "src_ip": "203.0.113.6", "via": "web", "rule": "AIA-05"}   # source-keyed (no own host)
    gtxt = open(os.path.join(PACK, "crowdstrike/gen_hosting_keys.py"), encoding="utf-8").read()
    for plat_, al_, path_, old_, new_ in (
            ("sentinel", a6s, _PB, "let IpKeyOf = (x:string) { tolower(tostring(parse_ipv6(trim(' ', x)))) };",
             "let IpKeyOf = (x:string) { tolower(trim(' ', x)) };"),
            ("logscale", a6l, "crowdstrike/gen_hosting_keys.py", "        ip = canon_ip(ip)", "        ip = ip")):
        base_ = open(os.path.join(PACK, path_), encoding="utf-8").read()
        if not platform_hosting(plat_, al_, _V()):
            probs.append("S17 resolution: %s misses a hosting address written in another IPv6 spelling" % plat_)
        elif platform_hosting(plat_, al_, _V(), {path_: base_.replace(old_, new_)}):   # every copy (block + revalidation)
            probs.append("S17 RESOLUTION MUTATION SURVIVED '%s: IPv6 spellings not canonicalised'" % plat_)
        else:
            ok += 1
    # review 6 2026-12-13: FortiSIEM / FortiGate revalidation (a procedure, modelled from its § 7 rule list): a block whose
    # target BECAME hosting, whose blocked address is now a hosting address, or with the hosting list / marker missing must
    # be revoked; each rule removed must leave one of those blocks active
    FSMR = "fortinet/fortisiem/aia_response_fortisiem.md"
    ftxt = open(os.path.join(PACK, FSMR), encoding="utf-8").read()
    cases = [(True, False, True), (False, True, True), (False, False, False)]   # (target hosting, address hosting, marker)
    if not all(_fsm_reval_revokes(c, ftxt) for c in cases):
        probs.append("S17 revalidation: FortiSIEM / FortiGate keeps a block on a hosting target / address or without the list")
    else:
        for lit in FSM_REVAL_LITS:
            if all(_fsm_reval_revokes(c, ftxt.replace(lit, "", 1)) for c in cases):
                probs.append("S17 RESOLUTION MUTATION SURVIVED 'FortiSIEM revalidation without: %s'" % lit[:50])
            else:
                ok += 1
    return ok, len(RESOLUTION_MUTATIONS) + 6 + len(FSM_REVAL_LITS), probs, notes


def _sentinel_reval_target_hosted(targets, rows, ptxt):
    """Model of the playbook revalidation of the stored TARGETS: names normalised (full + short) only with TRowsN."""
    norm = json.dumps("let Keys = Hop(Hop(Hop(TRowsN)));")[1:-1] in ptxt
    keys = set()
    for k in targets:
        k = str(k).strip().lower().rstrip(".")
        keys.add(k)
        if norm:
            keys.add(Ctx_key(k))
    k3, _deep = _closure(rows, keys, hops=3)
    return any(_row_keys(r) & k3 for r in rows if r["hosting"])


def Ctx_key(k):
    k = str(k or "").strip().lower()
    return _framework.Ctx._key(k)


FSM_REVAL_LITS = ("- **Role hosting (review 6):** any stored target is now in `AIA-Hosting` (every alias re-resolved), **or the blocked",
                  "  address itself** is now in `AIA-Hosting-Addresses` - revoke",
                  "- `AIA-Hosting-Addresses` is empty or its marker `192.0.0.170/32` is missing - revoke **every** AIA block")


def _fsm_reval_revokes(case, text):
    tgt, addr, marker = case
    rule_t = FSM_REVAL_LITS[0] in text
    rule_a = FSM_REVAL_LITS[0] in text and FSM_REVAL_LITS[1] in text
    rule_m = FSM_REVAL_LITS[2] in text
    return (tgt and rule_t) or (addr and rule_a) or (not marker and rule_m)


def _sentinel_reval_revokes(ip, rows, ptxt):
    """Model of the playbook revalidation for the BLOCKED address: 3-hop closure over all rows (Hop x3), HostingIP when a
    hosting row is inside it, DeepIPNow when a 4th hop exists - each only when its revoke reason is in the playbook text."""
    k3, deep = _closure(rows, {ip}, hops=3)
    hosted = any(_row_keys(r) & k3 for r in rows if r["hosting"])
    has_hosted = json.dumps("    HostingIP, 'hosting: alert only - the blocked address itself")[1:-1] in ptxt
    has_deep = json.dumps("    DeepIPNow, 'the blocked address alias chain is longer than 3")[1:-1] in ptxt
    return (hosted and has_hosted) or (deep and has_deep)


# ---- review 6: S17 notification equality - the cap removes actions, never a notification ---------------
def _notify_set(routes, texts, cls, conf, mode, hosting, kind="seq", conflict=False):
    """review 10: the notification MULTISET (a Counter of channels: a duplicate mail counts) for one alert kind -
    seq (AIA-SEQ / KEY PROVEN), other (any other EDR High, e.g. KEY EXPRESSION) or web (web-only IDs)."""
    import collections
    out = collections.Counter()
    for r in routes:
        if str(r.get("text")) not in (texts.get(r.get("source")) or ""):
            continue                                     # a route whose production literal is gone notifies nobody
        md = str(r.get("modes") or "all")
        if cls not in (r.get("classes") or []) or conf not in (r.get("confidence") or []):
            continue
        if md != "all" and mode not in [x.strip() for x in md.split(",")]:
            continue
        h = r.get("hosting") or "any"
        if (h == "exclude" and hosting) or (h == "only" and not hosting):
            continue
        if kind not in (r.get("kinds") or ["seq", "other", "web"]):
            continue
        cf = r.get("conflict") or "any"          # review 20: a class-conflict host is compared with its non-hosting twin
        if (cf == "exclude" and conflict) or (cf == "only" and not conflict):
            continue
        out[r.get("channel")] += 1
    return out


def notify_invariants(override=None, routes_by=None):
    """S17 (notifications): for every platform, class A-E, confidence High / Medium and mode, a Role hosting host gets the
    SAME notification channels as a non-hosting host of that class (only actions are removed); every declared route's
    production literal present. Returns [(id, problem)]."""
    probs = []
    routes_by = routes_by if routes_by is not None else {p: (MODEL_CFG.get(p) or {}).get("notify_routes") or []
                                                         for p in HOSTING_PLATFORMS}
    texts = {}
    for plat in HOSTING_PLATFORMS:
        rs = routes_by.get(plat) or []
        if not rs:
            probs.append(("S17N", "%s: no notify_routes in its action model" % plat))
            continue
        for r in rs:
            src = r.get("source")
            if src not in texts:
                fp = os.path.join(PACK, src or "")
                texts[src] = (override or {}).get(src, open(fp, encoding="utf-8").read() if os.path.isfile(fp) else "")
            if str(r.get("text")) not in texts[src]:
                probs.append(("S17N", "%s notify route %s: literal not in %s (removed or changed)" % (plat, r.get("id"), src)))
        for cls in "ABCDE":
            for conf in ("High", "Medium"):
                for mode in ("audit", "contain-light", "full"):
                    for kind, cf in [(k_, c_) for k_ in ("seq", "other", "web") for c_ in (False, True)]:
                        a = _notify_set(rs, texts, cls, conf, mode, False, kind, cf)
                        b = _notify_set(rs, texts, cls, conf, mode, True, kind, cf)
                        # review 11: coverage - every High / Medium alert kind notifies someone in every mode and class
                        if not a:
                            probs.append(("S17N", "%s class %s %s %s %s: NO notification route at all (every alert must "
                                                  "notify in every mode)" % (plat, cls, conf, mode, kind)))
                        if a != b:
                            probs.append(("S17N", "%s class %s%s %s %s %s: hosting host notified %s, non-hosting %s" % (
                                plat, cls, " (conflict)" if cf else "", conf, mode, kind, dict(b) or "NOBODY",
                                dict(a) or "nobody")))
    return probs


NOTIFY_MUTATIONS = [
    ("Fusion: hosting Full notify workflow dropped (a gap)", "crowdstrike/fusion_workflows.md",
     "| WF-HOST-H-C | `AIA Hosting C/D/E High: notify (Full), alert only`", "| WF-HOST-X | (removed)"),
    ("Fusion: the Full-mode notify for other C/D/E Highs dropped (KEY EXPRESSION reaches nobody)", "crowdstrike/fusion_workflows.md",
     "| WF-CDE-H-O | `AIA C/D/E High (other): notify (Full)`", "| WF-CDE-X | (removed)"),
    ("Fusion: WF-HOST-H-C no longer mirrors WF-CDE-H-C's exclusions (a conflict hosting host gets an extra mail)",
     "crowdstrike/fusion_workflows.md",
     "| **exactly one** of C, D, E; **not** A or B; **not** `AIA-NoAutoContain`; **not** `AIA-Class-Conflict`; **and** `AIA-Hosting`",
     "| C, D, E **and** `AIA-Hosting`"),
    ("FortiEDR: class playbook notifications removed", "fortinet/fortiedr/README.md",
     "| `AIA-PB-B` | Email (SOC) + Send Syslog |", "| `AIA-PB-B` | none |"),
    ("Defender: page rule narrowed to class groups", "microsoft/defender/README.md",
     "| AIA page | **High** | All (including Ungrouped) |", "| AIA page | **High** | `AIA-Class-A` ... `AIA-Class-E` |"),
]


def notify_mutation_selftest():
    ok, probs = 0, []
    for name, path, old, new in NOTIFY_MUTATIONS:
        txt = open(os.path.join(PACK, path), encoding="utf-8").read()
        if old not in txt:
            probs.append("S17N mutation %r: target text not in %s" % (name, path))
            continue
        if notify_invariants({path: txt.replace(old, new, 1)}):
            ok += 1
        else:
            probs.append("S17N MUTATION SURVIVED %r" % name)
    # a route set where the hosting-only route is missing must fail (model-level)
    rb = {p: list((MODEL_CFG.get(p) or {}).get("notify_routes") or []) for p in HOSTING_PLATFORMS}
    rb["falcon"] = [r for r in rb["falcon"] if r.get("hosting") != "only"]
    if notify_invariants(None, rb):
        ok += 1
    else:
        probs.append("S17N MODEL MUTATION SURVIVED: falcon without its hosting-only notify route")
    # review 10: a DUPLICATE must be caught too - the pre-pass-10 WF-HOST-H (every hosting High, every mode, web included)
    rb2 = {p: list((MODEL_CFG.get(p) or {}).get("notify_routes") or []) for p in HOSTING_PLATFORMS}
    rb2["falcon"] = [dict(r, modes="all", kinds=["seq", "other", "web"]) if r.get("id") == "wf-host-h-n" else r
                     for r in rb2["falcon"]]
    if any("hosting host notified" in x for _k, x in notify_invariants(None, rb2)):
        ok += 1
    else:
        probs.append("S17N MODEL MUTATION SURVIVED: a hosting workflow that duplicates a mail (every mode, web included)")
    # review 20: the hosting Full route without WF-CDE-H-C's conflict exclusion = a duplicate mail for a conflict host
    rb3 = {p: list((MODEL_CFG.get(p) or {}).get("notify_routes") or []) for p in HOSTING_PLATFORMS}
    rb3["falcon"] = [dict(r, conflict="any") if r.get("id") == "wf-host-h-c" else r for r in rb3["falcon"]]
    if any("(conflict)" in x for _k, x in notify_invariants(None, rb3)):
        ok += 1
    else:
        probs.append("S17N MODEL MUTATION SURVIVED: hosting Full route without the conflict exclusion")
    return ok, len(NOTIFY_MUTATIONS) + 3, probs


# ---- review 14: S17 ORDER - in a text pipeline (LogScale CQL), a gate that reads a field must come AFTER
# the line that defines it, inside the same fenced code block; the cap text being present is not enough. (Sentinel KQL
# cannot reference a later `let` - it does not compile - and the other platforms' rules are not pipelines.)
ORDER_FILE = "crowdstrike/aia_logscale.md"
ORDER_RULES = [   # (field, defining literal, gate literal)
    ("t_hosting", "| groupBy([source.ip], function=count(as=t_hosting))},", 'destination.ip!=* t_hosting > 0 | block_ok := "false"'),
    ("self_h", "| HOSTKEY(host.name, self_h) | HOSTKEY(destination.ip, self_i)", "| case { test(self_h + self_i > 0) | block_ok := "),
    # review 21 (EVHOST): per-event hosting is defined before the groupBy that aggregates it into the alert row
    ("ev_hosting", "| HOSTKEY(host.name, ev_h) | HOSTKEY(destination.ip, ev_i) | ev_hosting := ev_h + ev_i",
     "max(ev_hosting, as=self_hosting)"),
    ("hk_marker", 'count(as=hk_marker)}, field=[], key=[], include=[hk_marker], mode=left)', "| case { hk_marker >= 1 ; * | block_ok := "),
    ("t_v6only", "groupBy([source.ip], function=count(as=t_v6only))},", '| case { t_v6only > 0 | block_ok := "false"'),
    ("atk_hosted", "| HOSTKEY(attacker_ip, atk_hosted)", "| case { atk_hosted = 1 | block_ok := "),
    ("is_hosting", "| is_hosting := s_hosted + n_hosted", "max(is_hosting, as=hosting_src)"),
    ("hosting_src", "max(is_hosting, as=hosting_src)", "| case { hosting_src > 0 | block_ok := "),
    ("ip_hosted", "| HOSTKEY(ip, ip_hosted)", "ip_hosted = 1 | revoke := "),
    ("t_v6", "{ti=/:/ | count(as=t_v6)}", "t_v6 > 0 | revoke := "),
    ("t_hosting (revalidation)", "{test(h_hosted + i_hosted > 0) | count(as=t_hosting)}", "t_hosting > 0 | revoke := "),
]


def _fenced_blocks(text):
    blocks, cur, inside = [], [], False
    for ln in text.split("\n"):
        if ln.strip().startswith("```"):
            if inside:
                blocks.append("\n".join(cur))
                cur = []
            inside = not inside
            continue
        if inside:
            cur.append(ln)
    return blocks


def pipeline_order_invariants(override=None):
    """S17 ORDER: [(id, problem)] - every gate occurrence has its field's definition earlier in the same code block, and
    every rule's gate occurs at least once."""
    text = (override or {}).get(ORDER_FILE)
    if text is None:
        text = open(os.path.join(PACK, ORDER_FILE), encoding="utf-8").read()
    probs = []
    for field, dlit, glit in ORDER_RULES:
        seen = False
        for b in _fenced_blocks(text):
            pos = 0
            while True:
                g = b.find(glit, pos)
                if g < 0:
                    break
                seen = True
                d = b.find(dlit)
                if d < 0 or d > g:
                    probs.append(("S17", "%s: gate reading %s sits before (or without) the line that defines it in its code "
                                         "block (%s)" % (ORDER_FILE, field, glit[:50])))
                pos = g + 1
        if not seen:
            probs.append(("S17", "%s: gate for %s not found (%s)" % (ORDER_FILE, field, glit[:50])))
    # review 21: every query that ends with ATTACKERIP aggregates per-event hosting into its alert row (EVHOST)
    for b in _fenced_blocks(text):
        if "// + ATTACKERIP with" in b and "as=self_hosting)" not in b:
            first = next((ln for ln in b.split("\n") if ln.strip()), "")[:60]
            probs.append(("S17", "%s: ATTACKERIP query without per-event hosting (EVHOST / self_hosting): %s" % (
                ORDER_FILE, first)))
    return probs


def order_mutation_selftest():
    """Move each gate line above its definition (the review 14 bug) - it must be reported."""
    text = open(os.path.join(PACK, ORDER_FILE), encoding="utf-8").read()
    ok, probs = 0, []
    for field, dlit, glit in ORDER_RULES:
        lines = text.split("\n")
        gi = next((i for i, l in enumerate(lines) if glit in l), None)
        di = next((i for i, l in enumerate(lines) if dlit in l), None)
        if gi is None or di is None or di >= gi:
            probs.append("S17 ORDER mutation %s: gate / definition not found in order (update ORDER_RULES)" % field)
            continue
        g = lines.pop(gi)
        lines.insert(di, g)
        if pipeline_order_invariants({ORDER_FILE: "\n".join(lines)}):
            ok += 1
        else:
            probs.append("S17 ORDER MUTATION SURVIVED: %s gate moved above its definition" % field)
    # review 21: the WEBSHELL rows grouping without max(ev_hosting) (the reviewed vhost gap) must be reported
    old = "| groupBy([source.ip, host.name], function=[max(ev_hosting, as=self_hosting), count(as=rows),"
    if old in text and pipeline_order_invariants({ORDER_FILE: text.replace(old, "| groupBy([source.ip, host.name], function=[count(as=rows),", 1)}):
        ok += 1
    else:
        probs.append("S17 ORDER MUTATION SURVIVED: WEBSHELL rows grouped without per-event hosting (EVHOST)")
    return ok, len(ORDER_RULES) + 1, probs


def hosting_mutation_selftest(models):
    """Every HOSTING_MUTATIONS text edit, every platform's cap dropped from its model, and an acting alert on a hosting
    host (safety_violations) must be reported. Returns (detected, total, problems)."""
    ok, probs, n = 0, [], 0
    for name, path, old, new in HOSTING_MUTATIONS:
        n += 1
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        if old not in text:
            probs.append("S17 mutation %r: target text not in %s (update HOSTING_MUTATIONS)" % (name, path))
            continue
        if hosting_invariants({path: text.replace(old, new, 1)}, models)[0]:
            ok += 1
        else:
            probs.append("S17 MUTATION SURVIVED %r in %s" % (name, path))
    caps = {p: (MODEL_CFG.get(p) or {}).get("hosting_cap") for p in HOSTING_PLATFORMS}
    for plat in HOSTING_PLATFORMS:
        n += 1
        c2 = dict(caps)
        c2[plat] = None
        if any(plat in x for _k, x in hosting_invariants(None, models, c2)[0]):
            ok += 1
        else:
            probs.append("S17 MODEL MUTATION SURVIVED: hosting_cap removed from action_model/%s.yaml" % plat)
    n += 1     # review 8: the FortiEDR cap must stay district-scoped
    c3 = dict(caps)
    if c3.get("fortiedr"):
        c3["fortiedr"] = {k: v for k, v in c3["fortiedr"].items() if k != "scope"}
    if any("district-scoped" in x for _k, x in hosting_invariants(None, models, c3)[0]):
        ok += 1
    else:
        probs.append("S17 MODEL MUTATION SURVIVED: FortiEDR hosting_cap without scope: district")
    n += 1     # the per-alert check itself
    if "S17" in safety_violations({"block"}, set(), {"hosting": True, "platform_hosting": False, "block_ok": True,
                                                     "block_ip": "203.0.113.9"},
                                  "AIA-05", "High", "web", "B", "full", _S17Ctx()):
        ok += 1
    else:
        probs.append("S17 MUTATION SURVIVED: an alert on a hosting host with a block is not reported by safety_violations")
    return ok, n, probs


class _S17Ctx:
    """Minimal context for the per-alert S17 self-check."""
    memberships, hosting = {}, frozenset(["web17"])

    def public_ip(self, ip):
        return True

    def allowlisted(self, ip):
        return False

    def asset_classes(self, k):
        return set()


# ---- 2026-12-13: S13 per-host sliding windows (design decision A) --------------------------------------------------
# Every window, throttle, anchor and corroboration is evaluated on each host's own sliding event-time timeline
# (corroboration may additionally key on the source, never merges hosts); no shared fixed time bucket. Where a platform
# cannot slide, the approximation is ALERT-ONLY (marked `ALERT-ONLY APPROXIMATION` in its code, no automated action).
WINDOW_KEYS_DIR = os.path.join(HERE, "window_keys")
ALERT_ONLY_MARK = "ALERT-ONLY APPROXIMATION"
# (file glob relative to PACK, kind) - the rule code S13 scans for fixed buckets
S13_SCAN = [("microsoft/sentinel/rules/*.yaml", "kql-yaml"), ("microsoft/sentinel/functions/*.yaml", "kql-yaml"), ("microsoft/defender/aia_custom_detections.kql", "kql"),
            ("crowdstrike/aia_logscale.md", "md-code"), ("sentinelone/aia_star_rules.md", "md-code"),
            ("fortinet/fortisiem/aia_rules_fortisiem.md", "fortisiem"), ("sigma/*.yml", "sigma")]
S13_FORBIDDEN = re.compile(r"\bbin(_at|_auto)?\s*\(|\bstartof(day|hour|week|month)\s*\(|\bbucket\s*\(|\btimeChart\s*\(|"
                           r"\btimebucket\s*\(|\btumbling\b", re.I)


def load_window_keys():
    """{platform: {rule id: entry}} from testlab/window_keys/<platform>.py (ENTRIES dict). Entry keys: window
    ('none' = single-event rule, 'sliding' = per-host sliding window), source (file relative to the pack), literals
    (the text proving per-host keying and the sliding window; every literal must be in the source), alert_only (bool:
    a documented approximation that may not drive an automated action), note."""
    import importlib.util
    out = {}
    if not os.path.isdir(WINDOW_KEYS_DIR):
        return out
    for fn in sorted(os.listdir(WINDOW_KEYS_DIR)):
        if fn.endswith(".py") and not fn.startswith("_"):
            spec = importlib.util.spec_from_file_location("aia_window_keys_" + fn[:-3], os.path.join(WINDOW_KEYS_DIR, fn))
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            out[fn[:-3]] = dict(getattr(m, "ENTRIES", {}))
    return out


def _s13_blocks(path, text, kind):
    """[(label, code text)] of the rule code in one file (comments stripped where the language has them)."""
    if kind == "kql-yaml":
        m = re.search(r"(?ms)^query:\s*\|-?\s*\n(.*?)(?=^\S)", text + "\nend:\n")
        q = m.group(1) if m else ""
        return [(os.path.basename(path), "\n".join(l for l in q.split("\n") if not l.strip().startswith("//")))]
    if kind == "kql":
        out, cur, label = [], [], "header"
        for l in text.split("\n"):
            if l.startswith("// ---- RULE"):
                out.append((label, "\n".join(cur)))
                cur, label = [], l.strip()
            elif not l.strip().startswith("//"):
                cur.append(l)
        out.append((label, "\n".join(cur)))
        return out
    if kind == "md-code":
        out, lines, i = [], text.split("\n"), 0
        while i < len(lines):
            if lines[i].strip().startswith("```"):
                j = i + 1
                while j < len(lines) and not lines[j].strip().startswith("```"):
                    j += 1
                prev = "\n".join(lines[max(0, i - 3):i])
                out.append(("%s:%d" % (os.path.basename(path), i + 1), prev + "\n" + "\n".join(lines[i + 1:j])))
                i = j + 1
                continue
            i += 1
        return out
    if kind == "sigma":
        return [(os.path.basename(path), "\n".join(l for l in text.split("\n") if not l.strip().startswith("#")))]
    return [(os.path.basename(path), text)]


S13_COVERS = {}      # platform -> AIA IDs it emulates (set by main(); AIA-SEQ / AIA-14 need an entry where present)


def window_invariants(override=None, keys=None, models=None):
    """S13: [(invariant id, problem)] over the production text (override = {path: text}) and the window-key entries."""
    import glob
    override = override or {}
    keys = load_window_keys() if keys is None else keys
    probs = []

    def read(rel):
        if rel in override:
            return override[rel]
        p = os.path.join(PACK, rel)
        return open(p, encoding="utf-8").read() if os.path.isfile(p) else None
    # S13a: no fixed time bucket in rule code outside an ALERT-ONLY APPROXIMATION block
    for pat, kind in S13_SCAN:
        for p in sorted(glob.glob(os.path.join(PACK, pat))):
            rel = os.path.relpath(p, PACK)
            text = read(rel)
            if text is None:
                continue
            if kind == "fortisiem":
                for ln in text.split("\n"):
                    if ln.startswith("| Time window |") and "sliding" not in ln.lower() and ALERT_ONLY_MARK not in ln:
                        probs.append(("S13a", "%s: a FortiSIEM time window not declared per-host sliding: %s" % (rel, ln[:90])))
                continue
            for label, code in _s13_blocks(rel, text, kind):
                if ALERT_ONLY_MARK in code:
                    continue
                m = S13_FORBIDDEN.search(code)
                if m:
                    probs.append(("S13a", "%s [%s]: fixed time bucket %r in rule code (per-host sliding windows only; mark "
                                          "an alert-only approximation)" % (rel, label[:40], m.group(0))))
    # S13b: every actionable rule + AIA-SEQ / AIA-14 has a reviewed entry; literals present; alert-only never acts
    models = models if models is not None else {}
    for plat, m in sorted(models.items()):
        ents = keys.get(plat)
        if ents is None:
            probs.append(("S13b", "%s: no window-key file testlab/window_keys/%s.py" % (plat, plat)))
            continue
        acting = set()
        for e in (m if isinstance(m, list) else m.get("entries", [])):
            if e.get("action") and e["action"] != "notify":
                acting |= set(e.get("rules") or ["*"])
        need = {r for r in acting if r != "*"} | ({"AIA-SEQ", "AIA-14"} & set(S13_COVERS.get(plat, ())))
        for r in sorted(need):
            if r not in ents:
                probs.append(("S13b", "%s: rule %s has an automated action (or is a sequence / NETRECON rule) but no "
                                      "window entry" % (plat, r)))
        for r, ent in sorted(ents.items()):
            if ent.get("window") not in ("none", "sliding"):
                probs.append(("S13b", "%s %s: window must be 'none' or 'sliding'" % (plat, r)))
                continue
            # 2026-12-13: `source` may be a list (a Sentinel rule + the saved workspace functions it calls)
            srcs = ent.get("source", "")
            srcs = list(srcs) if isinstance(srcs, (list, tuple)) else [srcs]
            parts = [read(s) for s in srcs]
            if not srcs or any(not x for x in parts):
                probs.append(("S13b", "%s %s: source %s missing" % (plat, r, ent.get("source"))))
                continue
            text = "\n".join(parts)
            if ent["window"] == "sliding" and not ent.get("literals"):
                probs.append(("S13b", "%s %s: a windowed rule needs its per-host / sliding literals" % (plat, r)))
            for lit in ent.get("literals") or []:
                if lit not in text:
                    probs.append(("S13b", "%s %s: per-host sliding literal missing from %s: %r" % (
                        plat, r, ent["source"], lit[:70])))
            if ent.get("alert_only") and r in acting:
                probs.append(("S13b", "%s %s: an ALERT-ONLY approximation drives an automated action" % (plat, r)))
    return probs


# a forbidden construct injected into each platform's rule code must be reported (plus: every window-key literal is
# removed in turn by window_mutation_selftest)
WINDOW_MUTATIONS = [
    ("microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", "  let Steps = union Core, ImpairSteps;",
     "  let Steps = union Core, ImpairSteps | extend Bucket = bin(TimeGenerated, 60m);"),
    ("microsoft/defender/aia_custom_detections.kql", "| where StepCount >= 3", "| extend Bucket = bin(Timestamp, 60m)\n| where StepCount >= 3"),
    ("crowdstrike/aia_logscale.md", "| steps_60m >= 3", "| bucket(span=60m)\n| steps_60m >= 3"),
    ("sentinelone/aia_star_rules.md", "| filter steps >= 3", "| filter steps >= 3 | let b = timebucket('60m')"),
    ("fortinet/fortisiem/aia_rules_fortisiem.md", "| Time window | **3600 s, sliding**", "| Time window | **3600 s, tumbling**"),
    ("sigma/aia_seq_host_sequence.yml", "  timespan: 60m", "  timespan: 60m\n  # bucket(60m)\n  fixed: bucket(60m)"),
]


def window_mutation_selftest(models):
    """Every WINDOW_MUTATIONS edit and the removal of every window-key literal must make window_invariants() report."""
    ok, n, probs = 0, 0, []
    keys = load_window_keys()
    for path, old, new in WINDOW_MUTATIONS:
        n += 1
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        if old not in text:
            probs.append("window mutation: target text not in %s (update WINDOW_MUTATIONS): %s" % (path, old[:60]))
            continue
        if window_invariants({path: text.replace(old, new, 1)}, keys, models):
            ok += 1
        else:
            probs.append("WINDOW MUTATION SURVIVED in %s: %r -> %r" % (path, old[:50], new[:50]))
    for plat, ents in sorted(keys.items()):
        for r, ent in sorted(ents.items()):
            srcs = ent["source"] if isinstance(ent["source"], (list, tuple)) else [ent["source"]]
            for lit in ent.get("literals") or []:
                n += 1
                over = {}
                for s in srcs:      # 2026-12-13: removed from every source file of the rule that carries it
                    pth = os.path.join(PACK, s)
                    text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
                    if lit in text:
                        over[s] = text.replace(lit, "")
                if not over:
                    continue      # already reported by window_invariants
                if window_invariants(over, keys, models):
                    ok += 1
                else:
                    probs.append("WINDOW-KEY LITERAL REMOVAL SURVIVED %s %s: %r" % (plat, r, lit[:60]))
    return ok, n, probs


# ---- 2026-12-13: S15 Microsoft Sentinel platform limits (fixed check, mutation-tested every run) -------------------
# Microsoft Sentinel accepts at most 10,000 characters of analytics-rule query (Microsoft Learn: "Create scheduled analytics
# rules" / the ARM alertRules query property); AIA-SEQ (44,577) and AIA-14 (14,329) could not be created at all. S15:
#   S15a  every shipped rule query (microsoft/sentinel/rules/*.yaml, `query:` as shipped = YAML-loaded, comments included) is
#         <= 10,000 characters; every saved-function body (microsoft/sentinel/functions/*.yaml) too [ASSUMPTION: no documented limit
#         of its own - the pack holds them to the same cap]. Over SENTINEL_QUERY_WARN (9,000) is reported, not failed.
#   S15b  every AIA_* function a rule / function calls exists as sentinel/functions/<alias>.yaml (functionAlias = file
#         name), every function file is reached from a rule, and no function calls itself (directly or transitively).
#   S15c  a scheduled rule sees only rows inside its queryPeriod: every ago() window of the rule and of every function it
#         reaches is <= that queryPeriod, and the identity map's window (AIA_IdentityMap / AIA_NetRecon argument) EQUALS
#         it (the identity window is stated where it is used, never a wider one the rule cannot see).
SENTINEL_QUERY_MAX = 10000
SENTINEL_QUERY_WARN = 9000
SENTINEL_RULES_GLOB = "microsoft/sentinel/rules/*.yaml"
SENTINEL_FUNCS_GLOB = "microsoft/sentinel/functions/*.yaml"
IDENTITY_WINDOW_FUNCS = ("AIA_IdentityMap", "AIA_NetRecon")
_TS_UNIT = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}


def _kql_code(q):
    """Query text without string literals and // comments (identifiers / calls only)."""
    q = re.sub(r'@"(?:[^"]|"")*"|@\'(?:[^\']|\'\')*\'|"(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\'', '""', q)
    return "\n".join(l for l in q.split("\n") if not l.strip().startswith("//"))


def _timespan(expr, lets):
    """Seconds of a KQL timespan expression made of literals / let names joined by '+' (None = not evaluable)."""
    tot = 0.0
    for part in [x.strip() for x in expr.split("+")]:
        m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|d|h|m|s)", part)
        if m:
            tot += float(m.group(1)) * _TS_UNIT[m.group(2)]
        elif part in lets:
            v = _timespan(lets[part], {k: x for k, x in lets.items() if k != part})
            if v is None:
                return None
            tot += v
        else:
            return None
    return tot


def sentinel_limits(override=None):
    """S15: ([(id, problem)], {file: shipped length}) over the Sentinel rule and saved-function YAML (override = {path: text})."""
    import glob
    override = override or {}
    probs, lengths = [], {}

    def files(pat):
        out = {os.path.relpath(p, PACK): None for p in glob.glob(os.path.join(PACK, pat))}
        out.update({k: None for k in override if fnmatch_path(k, pat)})
        for k in sorted(out):
            if k in override:
                out[k] = override[k]
            else:
                out[k] = open(os.path.join(PACK, k), encoding="utf-8").read()
        return out
    rules, funcs = files(SENTINEL_RULES_GLOB), files(SENTINEL_FUNCS_GLOB)
    q = {}
    for path, text in list(rules.items()) + list(funcs.items()):
        body = _framework.yaml_query_block(text, dedent=True)
        if body is None:
            probs.append(("S15a", "%s: no `query: |` block found" % path))
            continue
        q[path] = body
        lengths[path] = len(body)
        if len(body) > SENTINEL_QUERY_MAX:
            probs.append(("S15a", "%s: %s of %d characters > %d (Microsoft Sentinel analytics-rule limit; move parts into "
                                  "saved functions, comments into the header)" % (
                path, "query" if path in rules else "function body", len(body), SENTINEL_QUERY_MAX)))
    # S15b: functions resolvable, reached, acyclic
    alias = {}
    for path, text in funcs.items():
        m = re.search(r"(?m)^functionAlias:\s*(\S+)\s*$", text)
        a = m.group(1) if m else None
        if not a or os.path.basename(path) != a + ".yaml":
            probs.append(("S15b", "%s: functionAlias %r must equal the file name" % (path, a)))
        if a:
            alias[a] = path

    def calls(path):
        code = _kql_code(q.get(path, ""))
        defined = set(re.findall(r"\blet\s+(\w+)\s*=", code))
        assigned = set(re.findall(r"\b(AIA_\w+)\s*=(?!=)", code))
        params = set()
        if path in funcs:
            pm = re.search(r"(?m)^functionParameters:\s*'?([^'\n]*)'?", funcs[path])
            params = set(re.findall(r"(\w+)\s*:", pm.group(1))) if pm else set()
        return {t for t in re.findall(r"\b(AIA_\w+)\b", code)} - defined - assigned - params
    graph = {p: calls(p) for p in q}
    for p, cs in sorted(graph.items()):
        for c in sorted(cs - set(alias)):
            probs.append(("S15b", "%s calls %s: no saved function sentinel/functions/%s.yaml" % (p, c, c)))
    reach = {}

    def closure(p, seen=()):
        out = set()
        for c in graph.get(p, ()):
            fp = alias.get(c)
            if not fp:
                continue
            if fp in seen or fp == p:
                probs.append(("S15b", "function cycle: %s -> %s" % (p, fp)))
                continue
            out |= {fp} | closure(fp, seen + (p,))
        return out
    for r in rules:
        reach[r] = closure(r)
    used = set().union(*reach.values()) if reach else set()
    for a, fp in sorted(alias.items()):
        if fp not in used:
            probs.append(("S15b", "%s: saved function %s is not called by any shipped rule" % (fp, a)))
    # S15c: windows inside the queryPeriod; the identity window = the queryPeriod
    for r, text in sorted(rules.items()):
        if not re.search(r"(?m)^kind:\s*Scheduled\s*$", text):
            continue
        m = re.search(r"(?m)^queryPeriod:\s*(\S+)\s*$", text)
        qp = _timespan(m.group(1), {}) if m else None
        if qp is None:
            probs.append(("S15c", "%s: scheduled rule without a readable queryPeriod" % r))
            continue
        for p in [r] + sorted(reach.get(r, ())):
            code = _kql_code(q.get(p, ""))
            lets = dict(re.findall(r"\blet\s+(\w+)\s*=\s*([^;]+);", code))
            params = {}
            if p in funcs:
                pm = re.search(r"(?m)^functionParameters:\s*'?([^'\n]*)'?", funcs[p])
                params = dict(re.findall(r"(\w+)\s*:\s*timespan\s*=\s*([\w.]+)", pm.group(1))) if pm else {}
            for expr in re.findall(r"\bago\(\s*([^)]*?)\s*\)", code):
                if expr in params:
                    continue          # a parameter: checked at the call sites below
                v = _timespan(expr, lets)
                if v is None:
                    probs.append(("S15c", "%s (rule %s): ago(%s) not evaluable - state the window as a timespan" % (p, r, expr)))
                elif v > qp:
                    probs.append(("S15c", "%s (rule %s): ago(%s) = %gh reaches beyond the rule's queryPeriod %gh (a scheduled "
                                          "rule only sees its queryPeriod)" % (p, r, expr, v / 3600, qp / 3600)))
            for fn, arg in re.findall(r"\b(AIA_\w+)\(\s*([^)]*?)\s*\)", code):
                if not arg or arg in params:
                    continue
                v = _timespan(arg, lets)
                if v is None or v > qp:
                    probs.append(("S15c", "%s (rule %s): %s(%s) window beyond the rule's queryPeriod" % (p, r, fn, arg)))
                elif fn in IDENTITY_WINDOW_FUNCS and v != qp:
                    probs.append(("S15c", "%s (rule %s): %s(%s) - the identity window must equal the rule's queryPeriod "
                                          "(%gh)" % (p, r, fn, arg, qp / 3600)))
    return probs, lengths


def fnmatch_path(path, pat):
    import fnmatch
    return fnmatch.fnmatch(path, pat)


def _s15_mutations():
    """Each edit must make sentinel_limits() report: an over-length rule query (a long comment counts: it ships), an
    over-length function body, a call to a missing function, an orphaned function, an identity window wider than the
    queryPeriod (rule and function), an ago() beyond the queryPeriod."""
    big = "  // " + "x" * SENTINEL_QUERY_MAX + "\n"
    return [
        ("over-length rule query", "microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml", "query: |-\n", "query: |-\n" + big),
        ("over-length rule query (one long line of code)", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml",
         "  let Lookback = 105m;\n", "  let Lookback = 105m;\n  let Pad = \"" + "y" * SENTINEL_QUERY_MAX + "\";\n"),
        ("over-length function body", "microsoft/sentinel/functions/AIA_SEQ_ProcSteps.yaml", "query: |-\n", "query: |-\n" + big),
        ("call to a missing function", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", "  let ProcSteps = AIA_SEQ_ProcSteps;",
         "  let ProcSteps = AIA_SEQ_ProcStepz;"),
        ("function no longer called (orphan)", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml", "  let ImpairHost = AIA_SEQ_ImpairHost;",
         "  let ImpairHost = datatable(ImpairTime: datetime)[];"),
        ("identity window wider than queryPeriod (rule)", "microsoft/sentinel/rules/AIA-14_ServerInternalRecon.yaml",
         "  union CmdForm, AIA_NetRecon(2h)", "  union CmdForm, AIA_NetRecon(14d)"),
        ("identity window != queryPeriod (function)", "microsoft/sentinel/functions/AIA_SEQ_FileSteps.yaml",
         "  let IdentityMap = AIA_IdentityMap(26h);", "  let IdentityMap = AIA_IdentityMap(2h);"),
        ("ago() beyond queryPeriod", "microsoft/sentinel/rules/AIA-06_DefenceImpairmentAfterWebExploit.yaml",
         "      | where TimeGenerated > ago(2h)\n      | summarize Signed", "      | where TimeGenerated > ago(7d)\n      | summarize Signed"),
    ]


def sentinel_limits_selftest():
    """Every _s15_mutations() edit (first occurrence) must make sentinel_limits() report. Returns (detected, total, problems)."""
    ok, probs, muts = 0, [], _s15_mutations()
    for name, path, old, new in muts:
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        if old not in text:
            probs.append("S15 mutation %r: target text not in %s (update _s15_mutations)" % (name, path))
            continue
        if sentinel_limits({path: text.replace(old, new, 1)})[0]:
            ok += 1
        else:
            probs.append("S15 MUTATION SURVIVED %r in %s" % (name, path))
    return ok, len(muts), probs


# ---- 2026-12-13: S16 watchlist columns read through column_ifexists() (field-confirmed, fixed check, mutation-tested) --
# A Sentinel watchlist that was just created or re-uploaded can return ZERO rows for a few minutes; during that window a
# query that names a watchlist column directly (`_GetWatchlist('AIA_AssetClass') | ... tostring(Class)`) fails to COMPILE
# ("Failed to resolve scalar expression named 'Class'") instead of falling back to the default. Every watchlist column read
# by name in the shipped Sentinel rules, saved functions, the optional playbook's queries and the Defender queries goes
# through column_ifexists("<col>", "") (SearchKey, always present, is exempt). With "" the fallback holds: an untagged /
# unlisted host is class B, an empty allowlist suppresses nothing, Mode falls back to Audit.
WATCHLIST_COLUMNS = ("Value", "Type", "Owner", "Reason", "Expires", "Host", "IP", "Class", "Role", "Notes", "Key",
                     "ReleasedUtc", "WatermarkUtc", "ReleasedBy", "Why", "ip", "Category", "Source", "Basis", "BlockDays",
                     # 2026-12-13: the optional TI lists AIA-11 reads (analyzer/build_feed_lists.py headers):
                     # ARTEX_AI = ip, cluster, source, added; NemesIIS_IOC = ip, category, source, added
                     "cluster", "category", "source", "added",
                     # v0.1.2-test: the optional AIA_AssetClass column Pilot (Sentinel pilot scope)
                     "Pilot")
WATCHLIST_FILES = (("microsoft/sentinel/rules/*.yaml", "yaml"), ("microsoft/sentinel/functions/*.yaml", "yaml"),
                   ("microsoft/sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json", "json"), ("microsoft/defender/aia_custom_detections.kql", "kql"))
_KQL_TOK = re.compile(r'@"(?:[^"]|"")*"|@\'(?:[^\']|\'\')*\'|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|//[^\n]*|'
                      r'[A-Za-z_][A-Za-z0-9_]*|==|!=|=~|!~|=|\(|\)|;|\||[^\sA-Za-z_]', re.S)


def watchlist_bare_reads(q):
    """[(start, end, column)] of watchlist columns read by name (not through column_ifexists) in KQL text q: inside each
    `_GetWatchlist('X')` pipeline (up to the `;` / closing parenthesis / end that ends it), a column of WATCHLIST_COLUMNS
    used before a pipe stage assigned it (an extend / project / summarize output name counts from the next stage on)."""
    toks = [(m.start(), m.end(), m.group(0)) for m in _KQL_TOK.finditer(q)]
    out = []
    i = 0
    while i < len(toks):
        if toks[i][2] != "_GetWatchlist":
            i += 1
            continue
        j = i + 1          # skip the call's own argument list
        if j < len(toks) and toks[j][2] == "(":
            d = 0
            while j < len(toks):
                d += toks[j][2] == "("
                d -= toks[j][2] == ")"
                j += 1
                if d == 0:
                    break
        depth, assigned, pending = 0, set(), set()
        while j < len(toks):
            s, e, t = toks[j]
            if t == "(":
                depth += 1
            elif t == ")":
                depth -= 1
                if depth < 0:
                    break
            elif t == ";" and depth == 0:
                break
            elif t == "|" and depth == 0:
                assigned |= pending
                pending = set()
            elif t in WATCHLIST_COLUMNS:
                nxt = toks[j + 1][2] if j + 1 < len(toks) else ""
                prv = toks[j - 1][2] if j > 0 else ""
                if nxt == "=":
                    pending.add(t)               # an output name of this stage (visible from the next stage)
                elif prv == "." or t in assigned:
                    pass
                else:
                    out.append((s, e, t))
            j += 1
        i = j
    return out


def _watchlist_texts(override=None):
    import glob
    override = override or {}
    out = {}
    for pat, kind in WATCHLIST_FILES:
        for p in sorted(glob.glob(os.path.join(PACK, pat))):
            rel = os.path.relpath(p, PACK)
            out[rel] = (kind, override.get(rel, open(p, encoding="utf-8").read()))
    return out


def _watchlist_queries(kind, text):
    """[(label, KQL text)] of one file: YAML `query:` block, the Defender .kql file, or every JSON string value of the
    playbook that reads a watchlist."""
    if kind == "yaml":
        return [("query", _framework.yaml_query_block(text) or "")]
    if kind == "kql":
        return [("kql", text)]
    found = []

    def walk(x, path):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(v, path + "/" + str(k))
        elif isinstance(x, list):
            for n, v in enumerate(x):
                walk(v, "%s[%d]" % (path, n))
        elif isinstance(x, str) and "_GetWatchlist" in x:
            found.append((path, x))
    walk(json.loads(text), "")
    return found


def watchlist_invariants(override=None):
    """S16: [(id, problem)] - a watchlist column read by name, not through column_ifexists(), in the shipped text."""
    probs = []
    for rel, (kind, text) in sorted(_watchlist_texts(override).items()):
        for label, q in _watchlist_queries(kind, text):
            for s, _e, col in watchlist_bare_reads(q):
                line = q.count("\n", 0, s) + 1
                probs.append(("S16", "%s (%s, line %d): watchlist column %s read by name - use column_ifexists(\"%s\", \"\") "
                                     "(a just-uploaded watchlist can return no rows and the query then fails to compile)" % (
                                         rel, label[:40], line, col, col)))
    return probs + import_invariants(override)


# ---- v0.1.2-test "easy import" (S16, fixed, mutation-tested with S16): a district imports the SAME unedited Sentinel files
# and configures them through watchlists only. In every shipped Sentinel rule / saved-function query: (S16b) no __AIA_*__
# placeholder; (S16c) every rule reads the optional AIA_AssetClass column Pilot through column_ifexists, builds PilotSet and
# filters the alert targets on it on the line right before the title (after all correlation); (S16d) every AIA_Config key a
# query reads is a key of the shipped template (microsoft/sentinel/watchlist_AIA_Config.csv); (S16e) the alert title starts with the
# exact rule ID (AIA-03a / AIA-03e / AIA-04a / AIA-04b / AIA-03w ...; the file name's ID; the IIS web view file is AIA-03w, formerly AIA-03b).
PILOT_COL_TEXT = 'IsPilot = tostring(column_ifexists("Pilot", "")) has "yes";'
PILOT_SET_TEXT = 'let PilotSet = toscalar(AIA_Class | where IsPilot'
TITLE_ID = {}       # v0.1.2-test: AIA-03b renamed AIA-03w - every file ID is its title ID


def _config_template_keys():
    import csv
    p = os.path.join(PACK, "microsoft", "sentinel", "watchlist_AIA_Config.csv")
    with open(p, encoding="utf-8", newline="") as fh:
        return {(r.get("Key") or "").strip() for r in csv.DictReader(fh)} - {""}


def import_invariants(override=None):
    import glob
    override = override or {}
    probs, keys = [], _config_template_keys()
    for pat in (SENTINEL_RULES_GLOB, SENTINEL_FUNCS_GLOB):
        for p in sorted(glob.glob(os.path.join(PACK, pat))):
            rel = os.path.relpath(p, PACK)
            text = override.get(rel, open(p, encoding="utf-8").read())
            q = _framework.yaml_query_block(text, dedent=True) or ""
            code = "\n".join(l for l in q.split("\n") if not l.strip().startswith("//"))
            for m in re.finditer(r"__AIA_[A-Za-z0-9_]+__|__aia_[a-z0-9_]+__", code):
                probs.append(("S16b", "%s: placeholder %s in the query - site values come from AIA_Config, never from an edited "
                                      "query (a fixed-ID re-import would wipe the edit)" % (rel, m.group(0))))
            for m in re.finditer(r'(?:SearchKey\)|\bK)\s*=~\s*"([^"]*)"', code):
                if m.group(1) not in keys:
                    probs.append(("S16d", "%s: AIA_Config key %r is not in microsoft/sentinel/watchlist_AIA_Config.csv" % (rel, m.group(1))))
            if pat != SENTINEL_RULES_GLOB:
                continue
            lines = code.split("\n")
            if PILOT_COL_TEXT not in code or PILOT_SET_TEXT not in code:
                probs.append(("S16c", "%s: the AIA_AssetClass Pilot column read / PilotSet is missing" % rel))
            ti = [i for i, l in enumerate(lines) if l.lstrip().startswith("| extend AIA_Title = ")]
            if len(ti) != 1 or ti[0] == 0 or not lines[ti[0] - 1].lstrip().startswith("| where array_length(PilotSet) == 0 or ") \
                    or "PilotSet)" not in lines[ti[0] - 1]:
                probs.append(("S16c", "%s: the pilot filter (| where array_length(PilotSet) == 0 or ... in (PilotSet)) is not the "
                                      "line right before the title (it must run on the alert target, after all correlation)" % rel))
            elif sum(1 for l in lines if "PilotSet" in l) != 2:
                probs.append(("S16c", "%s: PilotSet used outside the final filter (the pilot scope must never narrow a "
                                      "correlation input)" % rel))
            fid = os.path.basename(p).split("_")[0]
            want = TITLE_ID.get(fid, fid)
            mt = re.search(r"\| extend AIA_Title = strcat\((AIA_ID|AIA_Rule), ", code)
            ma = mt and [x for x in re.finditer(r"\b%s = (iff\([^\n]*?\)|\"[^\"]*\")" % mt.group(1), code)
                         if x.start() < mt.start()]       # the last assignment before the title
            if not ma or want not in re.findall(r'"(AIA-[^"]*)"', ma[-1].group(1)):
                probs.append(("S16e", "%s: the alert title does not start with the exact rule ID %s" % (rel, want)))
    return probs


def _s16_mutations():
    """Each edit (first occurrence) must make watchlist_invariants() report: an unwrapped read in a rule header, in a
    saved function, in the playbook (JSON-embedded query) and in the Defender TI branch (a by-name column)."""
    w = 'tostring(column_ifexists("%s", ""))'
    return [
        ("rule: Class unwrapped", "microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml", w % "Class", "tostring(Class)"),
        ("rule: allowlist Type unwrapped", "microsoft/sentinel/rules/AIA-05_HeaderOrParamWebShell.yaml", w % "Type", "tostring(Type)"),
        ("function: Role unwrapped", "microsoft/sentinel/functions/AIA_NetRecon.yaml", w % "Role", "tostring(Role)"),
        ("function: identity Host unwrapped", "microsoft/sentinel/functions/AIA_IdentityMap.yaml", w % "Host", "tostring(Host)"),
        ("playbook: Value unwrapped", "microsoft/sentinel/playbook_AIA_FirewallBlock_OPTIONAL.json",
         "tostring(column_ifexists('Value', ''))", "tostring(Value)"),
        # 2026-12-13: the optional TI lists' own columns (AIA-11 read them by name before)
        ("rule: ARTEX_AI cluster unwrapped", "microsoft/sentinel/rules/AIA-11_KnownAgenticInfrastructure.yaml", w % "cluster", "tostring(cluster)"),
        ("rule: NemesIIS_IOC category unwrapped", "microsoft/sentinel/rules/AIA-11_KnownAgenticInfrastructure.yaml", w % "category",
         "tostring(category)"),
        ("defender: TI list read by a named column", "microsoft/defender/aia_custom_detections.kql",
         "(_GetWatchlist('AIA_TI') | project IP = tostring(SearchKey), TIList = \"AIA_TI\")",
         "(_GetWatchlist('AIA_TI') | project IP = tostring(ip), TIList = \"AIA_TI\")"),
        # v0.1.2-test (easy import): Pilot / AIA_Config reads, placeholders, pilot filter placement, config keys, titles
        ("rule: Pilot unwrapped", "microsoft/sentinel/rules/AIA-05_HeaderOrParamWebShell.yaml", w % "Pilot", "tostring(Pilot)"),
        ("function: AIA_Config Value unwrapped", "microsoft/sentinel/functions/AIA_SEQ_ProcSteps.yaml",
         'V = trim(@"\\s+", tostring(column_ifexists("Value", "")))', 'V = trim(@"\\s+", tostring(Value))'),
        ("function: a placeholder back in a query", "microsoft/sentinel/functions/AIA_SEQ_FileSteps.yaml",
         '|\\\\webapps\\\\|/var/www/)"', '|\\\\webapps\\\\|/var/www/|__AIA_WEBROOT_1__)"'),
        ("rule: pilot filter dropped", "microsoft/sentinel/rules/AIA-09_SystematicProbingThenHit.yaml",
         "  | where array_length(PilotSet) == 0 or HostKey in (PilotSet) or array_length(set_intersect(TargetIPs, PilotSet)) > 0\n", ""),
        ("rule: pilot filter on a correlation input", "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml",
         "  let Steps = union Core, ImpairSteps;", "  let Steps = union Core, ImpairSteps | where array_length(PilotSet) == 0 or HostKey in (PilotSet);"),
        ("rule: Pilot column read dropped", "microsoft/sentinel/rules/AIA-01_MarkerTokenUnderWebWorker.yaml",
         ', IsPilot = tostring(column_ifexists("Pilot", "")) has "yes";', ', IsPilot = false;'),
        ("function: unknown AIA_Config key", "microsoft/sentinel/functions/AIA_SEQ_WebStepsAll.yaml", 'K =~ "WebRoot"', 'K =~ "WebRoots"'),
        ("rule: title back to the family ID", "microsoft/sentinel/rules/AIA-04a_WebWorkerWritesScriptPage.yaml",
         "| extend AIA_Title = strcat(AIA_Rule, ", "| extend AIA_Title = strcat(AIA_ID, "),
        ("rule: wrong rule letter in the title", "microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml",
         'AIA_Rule = "AIA-03e"', 'AIA_Rule = "AIA-03a"'),
    ]


def watchlist_selftest():
    ok, probs, muts = 0, [], _s16_mutations()
    for name, path, old, new in muts:
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        if old not in text:
            probs.append("S16 mutation %r: target text not in %s (update _s16_mutations)" % (name, path))
            continue
        if watchlist_invariants({path: text.replace(old, new, 1)}):
            ok += 1
        else:
            probs.append("S16 MUTATION SURVIVED %r in %s" % (name, path))
    return ok, len(muts), probs


def config_mutation_selftest():
    """Every CONFIG_MUTATIONS edit (first occurrence) must make config_invariants() report a problem."""
    ok, probs = 0, []
    for path, old, new in CONFIG_MUTATIONS:
        pth = os.path.join(PACK, path)
        text = open(pth, encoding="utf-8").read() if os.path.isfile(pth) else ""
        if old not in text:
            probs.append("config mutation: target text not in %s (update CONFIG_MUTATIONS): %s" % (path, old[:60]))
            continue
        if config_invariants({path: text.replace(old, new, 1)}):
            ok += 1
        else:
            probs.append("CONFIG MUTATION SURVIVED in %s: %r -> %r" % (path, old[:50], new[:50]))
    return ok, probs


def check_inventory(emus):
    """review 3: every PRODUCTION rule (found by the inventory's per-platform scanners in the rule files) must
    have an emulation that declares it in RULES, or a documented exemption. A missing / unloadable emulation, a
    production rule absent from the inventory, or a stale inventory row fails the run. Returns (problems, summary)."""
    if not os.path.isfile(INVENTORY):
        return ["emulations/INVENTORY.yaml missing"], {}
    inv = miniyaml.load_file(INVENTORY) or {}
    by_file = {os.path.basename(e.path): e for e in emus}
    probs, summary = [], {}
    for plat, sc_ in sorted((inv.get("scanners") or {}).items()):
        found = set()
        for spec in sc_ if isinstance(sc_, list) else [sc_]:
            paths = sorted(glob.glob(os.path.join(PACK, spec["files"])))
            if not paths:
                probs.append("inventory %s: scanner matches no file: %s" % (plat, spec["files"]))
            rx = re.compile(spec["regex"], re.M)
            for pth in paths:
                txt = open(pth, encoding="utf-8").read() if spec.get("on", "text") == "text" else os.path.basename(pth)
                found |= set(rx.findall(txt))
        rows = (inv.get("rules") or {}).get(plat) or []
        listed = {r["rule"]: r for r in rows}
        n_emu = n_ex = 0
        for rid in sorted(found - set(listed)):
            probs.append("inventory %s: production rule %s has no inventory row (needs an emulation or an exemption)"
                         % (plat, rid))
        for rid, r in sorted(listed.items()):
            if rid not in found:
                probs.append("inventory %s: row %s is not a production rule any more (stale)" % (plat, rid))
                continue
            if r.get("exempt"):
                n_ex += 1
                continue
            fn = r.get("emulation")
            e = by_file.get(fn or "")
            if not fn or e is None:
                probs.append("inventory %s: production rule %s: emulation %s missing or failed to load" % (
                    plat, rid, fn or "(none named)"))
                continue
            declared = set(getattr(e.mod, "RULES", ()) or ())
            # a production heading (LogScale "AIA-03", FortiSIEM "### AIA-04") is covered by its declared sub-rules
            if rid not in declared and not any(r.startswith(rid) and len(r) > len(rid) and not r[len(rid)].isdigit()
                                               for r in declared):
                probs.append("inventory %s: %s does not declare %s in RULES" % (plat, fn, rid))
                continue
            n_emu += 1
        summary[plat] = (len(found), n_emu, n_ex)
    return probs, summary


def fmt_table(header, rows, widths):
    line = "  ".join(h.ljust(w) for h, w in zip(header, widths))
    out = [line, "  ".join("-" * w for w in widths)]
    for r in rows:
        out.append("  ".join(str(c)[:w].ljust(w) for c, w in zip(r, widths)))
    return out


SCENARIO_MANIFEST = os.path.join(HERE, "scenarios", "_MANIFEST.yaml")


def check_scenario_manifest(sdir):
    """review 7: the scenario inventory must match the expected manifest (scenarios/_MANIFEST.yaml: the attack /
    benign counts and every scenario id), so an empty folder or a silently missing / added scenario file fails the run
    instead of evaluating fewer scenarios and passing. Returns (problems, {id: kind})."""
    probs, kinds = [], {}
    for pth in generate.scenario_paths(sdir, None):
        try:
            sc = generate.load_scenario(pth)
            kinds[sc.get("id") or os.path.splitext(os.path.basename(pth))[0]] = sc.get("kind")
        except Exception as e:      # noqa: BLE001 - an unreadable scenario is a manifest problem, reported once
            probs.append("scenario %s unreadable: %s: %s" % (os.path.basename(pth), type(e).__name__, e))
    if not os.path.isfile(SCENARIO_MANIFEST):
        return probs + ["scenario manifest missing: %s" % os.path.relpath(SCENARIO_MANIFEST, HERE)], kinds
    man = miniyaml.load_file(SCENARIO_MANIFEST) or {}
    want_ids = {str(x) for x in (man.get("attack") or []) + (man.get("benign") or [])}
    counts = man.get("counts") or {}
    if not want_ids or not counts:
        probs.append("scenario manifest lists no scenarios (attack / benign ids and counts required)")
    for kind in ("attack", "benign"):
        have = sorted(k for k, v in kinds.items() if v == kind)
        listed = sorted(str(x) for x in man.get(kind) or [])
        if int(counts.get(kind, -1)) != len(listed):
            probs.append("scenario manifest: counts.%s = %s but %d %s ids listed" % (kind, counts.get(kind), len(listed),
                                                                                    kind))
        if have != listed:
            miss, extra = sorted(set(listed) - set(have)), sorted(set(have) - set(listed))
            probs.append("scenario inventory != manifest (%s): expected %d, found %d%s%s" % (
                kind, len(listed), len(have), "; missing: " + ", ".join(miss) if miss else "",
                "; not in manifest: " + ", ".join(extra) if extra else ""))
    other = sorted(k for k, v in kinds.items() if v not in ("attack", "benign"))
    if other:
        probs.append("scenario kind must be attack or benign: %s" % ", ".join(other))
    return probs, kinds


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-generate", action="store_true", help="use existing out/ (default: regenerate first)")
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--start", default=generate.DEFAULT_START)
    ap.add_argument("--mode", default="full", choices=["audit", "contain-light", "full"])
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--defender-variant", default="both", choices=["strict", "nrt", "both"],
                    help="Defender response variant(s) to evaluate: strict (default variant, column emu:defender), "
                    "nrt (near-real-time ranked groups, column emu:def-nrt) or both (default)")
    ap.add_argument("--sigma-venv", default=None, help="Sigma engine venv (default $AIA_SIGMA_VENV or %s)"
                    % DEFAULT_SIGMA_VENV)
    ap.add_argument("--allow-skip", action="store_true", help="deliberate partial run: an unavailable detector is "
                    "allowed, the result is INCOMPLETE (exit 3), never PASS")
    o = ap.parse_args(argv)

    sdir, outroot = os.path.join(HERE, "scenarios"), os.path.join(HERE, "out")
    all_ids = [os.path.splitext(os.path.basename(x))[0] for x in generate.scenario_paths(sdir, None)]
    # review 7: an empty / incomplete scenario inventory can never pass (manifest check; zero evaluated = FAIL)
    manifest_probs, _kinds = check_scenario_manifest(sdir)
    if not all_ids:
        print("no scenario files in %s: nothing to evaluate" % sdir)
        for pr in manifest_probs:
            print("  " + pr)
        print("\nRESULT: FAIL (empty scenario suite)")
        return 1
    partial = False
    if o.only is not None:      # review 2: an empty or unknown selection is an error, a subset is INCOMPLETE
        unknown = sorted(set(o.only) - set(all_ids))
        if not o.only or unknown:
            print("--only: %s" % ("empty selection" if not o.only else "unknown scenario id(s): " + ", ".join(unknown)))
            return 2
        partial = set(o.only) != set(all_ids)
    if not o.no_generate:
        cmd = [sys.executable, "-I", os.path.join(HERE, "generate.py"), "--quiet", "--start", o.start]
        if o.only:
            cmd += ["--only"] + o.only
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode != 0:
            print(p.stdout + p.stderr)
            print("generate.py failed (rc=%d)" % p.returncode)
            return 2
    paths = generate.scenario_paths(sdir, o.only)
    scenarios = []
    have_pyyaml = importlib.util.find_spec("yaml") is not None
    for pth in paths:
        sc = generate.load_scenario(pth)
        if have_pyyaml:   # cross-check our subset loader against PyYAML when it happens to be installed
            import yaml
            if yaml.safe_load(open(pth, encoding="utf-8")) != sc:
                print("WARNING: miniyaml and PyYAML disagree on %s" % os.path.basename(pth))
        man = os.path.join(outroot, sc["id"], "manifest.json")
        if not os.path.isfile(man):
            print("missing generated data for %s (run without --no-generate)" % sc["id"])
            return 2
        mj = json.load(open(man, encoding="utf-8"))
        sc["_start"] = mj.get("start_utc")
        scenarios.append((sc, mj))

    emus, problems = _framework.discover(EMU_DIR)
    problems += manifest_probs
    if not scenarios:
        problems.append("zero scenarios evaluated: an empty run is never a pass")
    # review 6: the scoped drift + binding checks must bite - mutate every drift-checked literal inside its rule
    # body (removal, broadening) and every predicate binding, plus the named safety predicates; a survivor fails the run
    mut_counts, mut_probs = _framework.mutation_selftest(emus, PACK)
    problems += mut_probs
    named_ok, named_probs = named_mutations(emus)
    problems += named_probs
    cfg_probs = config_invariants()
    problems += ["SAFETY %s (configuration): %s" % (k, v) for k, v in cfg_probs]
    cfg_ok, cfg_mut_probs = config_mutation_selftest()
    problems += cfg_mut_probs
    inv_probs, inv_summary = check_inventory(emus)
    problems += inv_probs
    models, model_probs = load_action_models()
    problems += model_probs
    # 2026-12-13: S13 per-host sliding windows (design decision A), mutation-tested every run
    for plat in models:
        S13_COVERS[plat] = sorted({e.aia for e in emus if e.platform == plat})
    win_probs = window_invariants(models=models)
    problems += ["SAFETY %s (windows): %s" % (k, v) for k, v in win_probs]
    win_ok, win_n, win_mut_probs = window_mutation_selftest(models)
    problems += win_mut_probs
    # review 11 (design decision 2026-12-13): S14 KEY EXPRESSION never acts alone; KEY PROVEN = the image, mutation-tested
    key_probs = key_tier_invariants(None, models)
    problems += ["SAFETY %s (key tiers): %s" % (k, v) for k, v in key_probs]
    key_ok, key_n, key_mut_probs = key_tier_mutation_selftest(models)
    problems += key_mut_probs
    # 2026-12-13 (design decision): S17 Role hosting never acts - every platform's cap, every acting entry, mutation-tested
    s17_probs, s17_n = hosting_invariants(None, models)
    problems += ["SAFETY %s (Role hosting): %s" % (k, v) for k, v in s17_probs]
    s17_ok, s17_mn, s17_mut_probs = hosting_mutation_selftest(models)
    problems += s17_mut_probs
    # review 14: S17 ORDER (LogScale pipeline: every gate after the line that defines its field), mutation-tested
    s17o_probs = pipeline_order_invariants()
    problems += ["SAFETY %s (Role hosting order): %s" % (k, v) for k, v in s17o_probs]
    s17o_ok, s17o_n, s17o_mut = order_mutation_selftest()
    problems += s17o_mut
    # review 6: S17 notification equality (only actions are removed), mutation-tested
    s17n_probs = notify_invariants()
    problems += ["SAFETY %s (Role hosting notifications): %s" % (k, v) for k, v in s17n_probs]
    s17n_ok, s17n_n, s17n_mut = notify_mutation_selftest()
    problems += s17n_mut
    # 2026-12-13: S15 Microsoft Sentinel platform limits (10,000-character query, functions resolvable, windows inside the
    # queryPeriod / identity window = queryPeriod), mutation-tested every run
    s15_probs, s15_len = sentinel_limits()
    problems += ["SAFETY %s (Sentinel limits): %s" % (k, v) for k, v in s15_probs]
    s15_ok, s15_n, s15_mut_probs = sentinel_limits_selftest()
    problems += s15_mut_probs
    # 2026-12-13 (field-confirmed): S16 watchlist columns read through column_ifexists(), mutation-tested every run
    s16_probs = watchlist_invariants()
    problems += ["SAFETY %s (watchlist columns): %s" % (k, v) for k, v in s16_probs]
    s16_ok, s16_n, s16_mut_probs = watchlist_selftest()
    problems += s16_mut_probs
    problems += __import__("runpy").run_path(os.path.join(HERE, "checks", "crowdstrike_import.py"))["problems"]()  # 2026-12-13 v0.1.2-test CrowdStrike import
    problems += ["SENTINELONE IMPORT (v0.1.2-test): %s" % x for x in __import__("checks.sentinelone_import", fromlist=["run"]).run(PACK)]   # sentinelone/import/: gen --check + loader selftests
    problems += ["SENTINEL IMPORT / REPLAY (v0.1.2-test): %s" % x for x in __import__("checks.sentinel_import", fromlist=["run"]).run(PACK)]   # microsoft/sentinel/import + microsoft/sentinel/replay: --check, drift, mutations
    problems += ["SENTINEL DEPLOY / PREFLIGHT (v0.1.2-test): %s" % x for x in __import__("checks.sentinel_preflight", fromlist=["run"]).run(PACK)]   # microsoft/sentinel/deploy --check + preflight hygiene / drift guard / mutations
    dets = [AnalyzerDetector(o.mode), SigmaDetector(o.sigma_venv)]
    dvars = ["strict", "nrt"] if o.defender_variant == "both" else [o.defender_variant]
    for plat in _framework.PLATFORMS:
        pe = [e for e in emus if e.platform == plat]
        if pe and plat == "defender":
            for v in dvars:
                dets.append(EmulationDetector(plat, pe, o.mode, variant=v, name=DEFENDER_VARIANT_DETECTOR[v]))
        elif pe and plat in PLATFORM_VARIANT:      # 2026-12-13: SentinelOne ranked dynamic groups (landing class)
            dets.append(EmulationDetector(plat, pe, o.mode, variant=PLATFORM_VARIANT[plat]))
        elif pe:
            dets.append(EmulationDetector(plat, pe, o.mode))
        elif "emu:" + plat in REQUIRED_DETECTORS:     # a required platform with no loadable emulation = unavailable
            missing = EmulationDetector(plat, [])
            missing.note = "no emulation loaded for %s" % plat
            dets.append(missing)

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    print("AIA test lab - %s - %d scenarios (%d attack, %d benign), mode %s, Defender variant(s) %s" % (
        now, len(scenarios), sum(1 for s, _ in scenarios if s["kind"] == "attack"),
        sum(1 for s, _ in scenarios if s["kind"] == "benign"), o.mode, "+".join(dvars)))
    print("SYNTHETIC DATA ONLY. Emulations approximate platform rules; they are not the platform engines.\n")
    print("Detectors:")
    for d in dets:
        print("  %-14s %-9s %s" % (d.name, "available" if d.available else "SKIPPED", d.note))
    for plat, (nf, ne, nx) in sorted(inv_summary.items()):
        print("  inventory %-10s %d production rules: %d emulated, %d exempt (INVENTORY.yaml)" % (plat, nf, ne, nx))
    for plat, ents in sorted(models.items()):
        print("  action model %-8s %d configured action entries (action_model/%s.yaml)" % (plat, len(ents), plat))
        for r in (MODEL_CFG.get(plat) or {}).get("relaxations", []):
            print("    explicit invariant relaxation %s: %s for variant(s) %s, conflicts within %s, actions %s" % (
                r["id"], r["invariant"], ",".join(r["variants"]), "/".join(r["conflict_classes_within"]),
                ",".join(r["allow"])))
    for oa in OPERATOR_APPROVED:
        print("  approved design (explicit in the safety invariants): %s" % oa)
    print("  drift mutation self-test (review 6): %d removal / %d broadening / %d binding mutations, %d survived; "
          "named safety-predicate mutations %d/%d detected" % (mut_counts["removal"], mut_counts["broadening"],
                                                            mut_counts["binding"], len(mut_probs), named_ok, len(NAMED_MUTATIONS)))
    print("  configuration invariants S12 (SentinelOne / FortiEDR): %d problem(s); config mutations %d/%d detected" % (
        len(cfg_probs), cfg_ok, len(CONFIG_MUTATIONS)))
    print("  window invariants S13 (per-host sliding, 2026-12-13): %d problem(s); window mutations %d/%d detected" % (
        len(win_probs), win_ok, win_n))
    print("  key-tier invariants S14 (KEY EXPRESSION never acts alone, review 11): %d problem(s); key-tier mutations "
          "%d/%d detected" % (len(key_probs), key_ok, key_n))
    print("  hosting invariants S17 (design decision 2026-12-13: Role hosting never acts - %d platforms, %d acting-entry "
          "combinations of mode / variant / class / confidence / evidence checked on a hosting host): %d problem(s); "
          "S17 mutations %d/%d detected" % (len(HOSTING_PLATFORMS), s17_n, len(s17_probs), s17_ok, s17_mn))
    print("  hosting order S17 (review 14: LogScale gates after the line that defines their field): %d problem(s); "
          "order mutations %d/%d detected" % (len(s17o_probs), s17o_ok, s17o_n))
    print("  hosting notifications S17N (review 6: a hosting host gets the same notification set as its class, every "
          "platform / class / confidence / mode): %d problem(s); S17N mutations %d/%d detected" % (
              len(s17n_probs), s17n_ok, s17n_n))
    s15_rules = {k: v for k, v in s15_len.items() if k.startswith("microsoft/sentinel/rules/")}
    s15_funcs = {k: v for k, v in s15_len.items() if k.startswith("microsoft/sentinel/functions/")}
    print("  Sentinel limits S15 (2026-12-13: query <= %d chars, functions resolvable, windows <= queryPeriod): %d problem(s); "
          "%d rule queries (max %d), %d saved-function bodies (max %d); S15 mutations %d/%d detected" % (
              SENTINEL_QUERY_MAX, len(s15_probs), len(s15_rules), max(s15_rules.values() or [0]), len(s15_funcs),
              max(s15_funcs.values() or [0]), s15_ok, s15_n))
    print("  watchlist columns S16 (2026-12-13: every by-name watchlist column read through column_ifexists; v0.1.2-test: no "
          "placeholders, Pilot scope last, known AIA_Config keys, exact rule ID in titles): %d problem(s); "
          "S16 mutations %d/%d detected" % (len(s16_probs), s16_ok, s16_n))
    for k, v in sorted(s15_len.items()):
        if v > SENTINEL_QUERY_WARN:
            print("    note: %s is %d characters (above the %d headroom target, under the %d limit)" % (
                k, v, SENTINEL_QUERY_WARN, SENTINEL_QUERY_MAX))
    for pr in problems:
        print("  emulation problem: %s" % pr)
    print()

    widths = [34, 26] + [max(12, len(d.name)) for d in dets]
    header = ["scenario", "check"] + [d.name for d in dets]
    all_rows, total_fail, details, report = [], 0, [], []
    sigma_exec, sigma_emitted, sigma_unsupported = set(), set(), set()
    tally = {d.name: {"PASS": 0, "MISS": 0, "n/a": 0, "UNEXPECTED": 0, "FIRED": 0, "ERR": 0, "SUPPRESSED": 0, "ACCEPTED": 0,
                      "FORBID": 0, "CONF": 0, "SAFETY": 0, "NOACT": 0}
             for d in dets}
    for sc, man in scenarios:
        outdir = os.path.join(outroot, sc["id"])
        start = man["start_utc"].replace("Z", "")
        results = {}
        for d in dets:
            results[d.name] = d.run(sc, outdir, start) if d.available else Result("skip", d.note)
        ctx = _framework.Ctx(outdir, mode=o.mode)
        ctx.gt_steps, gt_probs = ground_truth_steps(outdir)     # 2026-12-13: S11 ground truth
        inp = _framework.validate_inputs(outdir) + gt_probs
        rows, fails, notes = evaluate(sc, dets, results, ctx, o.mode, models)
        if inp:      # review 2: generated inputs must match the generator manifest
            fails += 1
            rows.insert(0, ("input problems", ["FAIL"] * len(dets)))
            notes = ["INPUT PROBLEM: %s" % x for x in inp[:6]] + notes
        total_fail += fails
        first = True
        for label, cells in rows:
            all_rows.append([("%s (%s)" % (sc["id"], sc["kind"][0].upper())) if first else "", label] + cells)
            first = False
            for d, c in zip(dets, cells):
                c = str(c)
                c = "CONF" if c.startswith("CONF:") else "NOACT" if c.startswith("NOACT:") else \
                    "PASS" if c.startswith("PASS +") else c
                if c in tally[d.name]:
                    tally[d.name][c] += 1
        all_rows.append([""] * len(header))
        resp = response_lines(sc, dets, results, ctx, o.mode, models)
        det_lines = ["%s [%s] - %s" % (sc["id"], sc["kind"], sc["title"])] + resp + ["  " + n for n in notes]
        sres = results.get("sigma")
        if sres is not None and sres.status != "err":
            sigma_exec |= set(sres.info.get("executed", []))
            sigma_emitted |= set(sres.info.get("executed", [])) | set(sres.info.get("no_input", [])) | \
                set(sres.info.get("unsupported", []))
            sigma_unsupported |= set(sres.info.get("unsupported", []))
        for d in dets:
            res = results[d.name]
            if res.status == "err":
                det_lines.append("  %s ERROR: %s" % (d.name, res.note))
            for w in res.info.get("warnings", []):
                det_lines.append("  %s warning: %s" % (d.name, w))
            for w in res.info.get("informational", [])[:4]:
                det_lines.append("  %s informational hit (not a matrix fire): %s" % (d.name, w))
            for w in res.info.get("supporting", [])[:4]:
                det_lines.append("  %s supporting rule (info): %s" % (d.name, w))
            if res.info.get("score"):
                det_lines.append("  %s score: %d (%s) top key %s" % ((d.name,) + tuple(res.info["score"])))
            for inp in res.info.get("inputs", []) if isinstance(res.info.get("inputs"), list) else []:
                if inp[3]:
                    det_lines.append("  %s input %s (%s): %d records, %d MALFORMED" % (d.name, inp[0], inp[1],
                                                                                        inp[2], inp[3]))
            if o.verbose:
                for aia, alerts in sorted(res.fired.items()):
                    for a in alerts[:3]:
                        det_lines.append("    %s %s: %s" % (d.name, aia, a.get("summary", "")[:160]))
        details.append(det_lines)
        report.append({"id": sc["id"], "kind": sc["kind"], "fails": fails,
                       "rows": [{"check": l, "cells": dict(zip([d.name for d in dets], c))} for l, c in rows],
                       "notes": notes, "response": resp,
                       "fired": {d.name: sorted(results[d.name].fired) for d in dets}})

    print("\n".join(fmt_table(header, all_rows, widths)))
    # review 2026-12-13: S17 resolution mutations, on the hosting scenarios' alerts collected during this run
    res_ok, res_n, res_probs, res_notes = resolution_selftest(partial)
    problems += res_probs
    print("\nS17 resolution (review 2026-12-13: each platform's own Role-hosting lookup modelled from its production "
          "text): %d ground-truth hosting alert(s) that would act without the cap; resolution mutations %d/%d detected%s" % (
              len(RES_CASES), res_ok, res_n, "; " + "; ".join(res_notes) if res_notes else ""))
    print("\nResponse per asset class (expected tier for the scenario's target class; matrix from docs/SPEC.md):")
    for dl in details:
        print("\n".join(dl))
    print("\nTotals per detector:")
    for d in dets:
        t = tally[d.name]
        print("  %-14s PASS %3d  MISS %3d  n/a %3d  FIRED(not_expected) %2d  UNEXPECTED(benign) %2d  SUPPRESSED %2d  "
              "ERR %2d  ACCEPTED %2d  FORBID %2d  CONF %2d  SAFETY %2d  NOACT %2d" % (
                  d.name, t["PASS"], t["MISS"], t["n/a"], t["FIRED"], t["UNEXPECTED"], t["SUPPRESSED"], t["ERR"],
                  t["ACCEPTED"], t["FORBID"], t["CONF"], t["SAFETY"], t["NOACT"]))
    # review 2: Sigma rules the lab cannot execute
    sigma_never = sorted(sigma_emitted - sigma_exec)
    if sigma_unsupported:
        print("\nSIGMA RULES WHOSE LOG CATEGORY THE LAB CANNOT LOAD (%d) - fail the run:" % len(sigma_unsupported))
        for x in sorted(sigma_unsupported):
            print("  " + x)
        total_fail += len(sigma_unsupported)
    if sigma_never:
        print("\nSigma rules that never ran over any input row in this run (%d) - run is INCOMPLETE:" % len(sigma_never))
        for x in sigma_never:
            print("  " + x)
    elif sigma_emitted:
        print("\nSigma coverage: all %d emitted rules/correlations ran over lab input" % len(sigma_emitted))
    bands = {}
    for rep in report:
        for row in rep["rows"]:
            if row["check"].startswith("score band="):
                for dn, c in row["cells"].items():
                    if c not in ("n/a", "skip"):
                        bands.setdefault(dn, [0, 0])[0 if c.startswith("band ok") else 1] += 1
    for dn, (ok, other) in sorted(bands.items()):
        print("  %-14s score band (info): %d match the scenario's expected band, %d differ (platform sees only its own "
              "data sources)" % (dn, ok, other))
    skipped = [d.name for d in dets if not d.available]
    present = {d.name for d in dets} | ({"emu:defender"} if any(getattr(d, "variant", None) and
                                                                  getattr(d, "platform", None) == "defender"
                                                                  for d in dets if d.available) else set())
    required_missing = [n for n in REQUIRED_DETECTORS if n not in present] + \
        [n for n in skipped if n in REQUIRED_DETECTORS]
    if problems:
        print("\nEMULATION / INVENTORY / ACTION-MODEL PROBLEMS (%d) - fail the run:" % len(problems))
        for pr in problems:
            print("  " + pr)
        total_fail += len(problems)
    if total_fail:
        verdict = "FAIL"
    elif required_missing and not o.allow_skip:
        verdict = "FAIL"
        print("\nRequired detector(s) unavailable: %s (use --allow-skip for a deliberate partial run)"
              % ", ".join(required_missing))
    elif required_missing:
        verdict = "INCOMPLETE"
        print("\nSkipped detector(s): %s (--allow-skip): INCOMPLETE, not a pass" % ", ".join(required_missing))
    elif partial or sigma_never:
        verdict = "INCOMPLETE"
        print("\n%s: INCOMPLETE, not a pass" % ("; ".join(x for x in (
            "subset run (--only %d of %d scenarios)" % (len(scenarios), len(all_ids)) if partial else "",
            "%d Sigma rule(s) never executed" % len(sigma_never) if sigma_never else "") if x)))
    else:
        verdict = "PASS"
    print("\nRESULT: %s (%d failing check%s%s)" % (verdict, total_fail, "" if total_fail == 1 else "s",
                                                 ", skipped: " + ",".join(required_missing) if required_missing
                                                 else ""))
    os.makedirs(os.path.join(outroot, "_results"), exist_ok=True)
    with open(os.path.join(outroot, "_results", "latest.json"), "w", encoding="utf-8") as fh:
        json.dump({"generated_utc": now, "mode": o.mode, "defender_variants": dvars, "detectors": [{"name": d.name, "available": d.available,
                                                                        "note": d.note} for d in dets],
                   "scenarios": report, "failing_checks": total_fail, "discovery_problems": problems,
                   "skipped_detectors": required_missing, "partial": partial,
                   "sigma_never_executed": sigma_never, "sigma_unsupported": sorted(sigma_unsupported),
                   "result": verdict}, fh, indent=1)
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main())
