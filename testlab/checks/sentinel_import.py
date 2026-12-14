"""v0.1.2-test easy import, part A: checks for microsoft/sentinel/import/ and microsoft/sentinel/replay/ (no network).

run(pack_dir) -> list of problems (empty = pass). Called from run_tests.py (one line). Also runnable alone:
  python3 -I testlab/checks/sentinel_import.py
1. gen_sentinel_import --check: the shipped ARM templates are byte-identical to a fresh generation (analyst description
   first line "AgenticDetect-Toolkit v<version>, rule <ID>", AIA_Version custom detail + version line, no placeholder,
   round trip to the YAML); a tampered shipped template is detected.
2. gen_replay --check: one replay per Sentinel rule, byte-identical to a fresh generation (the expected results are the
   lab emulation over the replay rows), each logic block equal to the shipped rule query and each carried saved function
   equal to its shipped body (drift, after reversing the three documented substitutions), no blank line, no now() /
   ago() / ingestion_time() left; >= 2 should-fire and >= 2 near-miss cases named in every header.
3. Drift mutations (every run): a changed logic line, a changed function line, a blank line, a raw ago(), a dropped
   function block and a changed ARM description must each be reported.
"""
import contextlib
import importlib.util
import io
import os
import re
import shutil
import sys
import tempfile


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _gen_check(gen, out_dir):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = gen.main(["--check", "--out", out_dir])
    return rc, [l[len("PROBLEM "):] for l in buf.getvalue().splitlines() if l.startswith("PROBLEM ")]


def run(pack):
    probs = []
    imp_dir = os.path.join(pack, "microsoft", "sentinel", "import")
    gen = _load(os.path.join(imp_dir, "gen_sentinel_import.py"), "aia_chk_gen_import")
    rc, p = _gen_check(gen, imp_dir)
    probs += ["gen_sentinel_import --check: %s" % x for x in p] + ([] if rc == 0 else ["gen_sentinel_import --check exit %d" % rc])
    # a tampered shipped template must be detected (description edited in a copy)
    tmp = tempfile.mkdtemp(prefix="aia_chk_imp_")
    try:
        for sub in ("rules", "functions"):
            shutil.copytree(os.path.join(imp_dir, sub), os.path.join(tmp, sub))
        victim = os.path.join(tmp, "rules", sorted(os.listdir(os.path.join(tmp, "rules")))[0])
        text = open(victim, encoding="utf-8").read()
        open(victim, "w", encoding="utf-8").write(text.replace("AgenticDetect-Toolkit v", "AgenticDetect-Toolkit x", 1))
        rc2, _p2 = _gen_check(gen, tmp)
        if rc2 == 0:
            probs.append("MUTATION SURVIVED: a tampered ARM description passed gen_sentinel_import --check")
        open(victim, "w", encoding="utf-8").write(text.replace(" AIA = AI-agent attack: ", " ", 1))
        rc3, _p3 = _gen_check(gen, tmp)
        if rc3 == 0 or text.count(" AIA = AI-agent attack: ") != 1:
            probs.append("MUTATION SURVIVED: an ARM description without the AIA definition passed gen_sentinel_import --check")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    rep = _load(os.path.join(pack, "microsoft", "sentinel", "replay", "gen_replay.py"), "aia_chk_gen_replay")
    try:
        probs += ["gen_replay --check: %s" % x for x in rep.check()]
    except SystemExit as e:        # the generator refuses (a fire case that no longer fires, ...): a problem, not an abort
        probs.append("gen_replay refused to generate: %s" % e)
    rules = {stem: y for stem, y in rep.rules()}
    funcs = rep.functions()
    qdir = rep.OUT
    shipped = {fn: open(os.path.join(qdir, fn), encoding="utf-8", newline="").read()
               for fn in sorted(os.listdir(qdir)) if fn.endswith(".kql")} if os.path.isdir(qdir) else {}
    for fn, text in shipped.items():
        head = text.split(rep.LOGIC_MARK)[0]
        nf = len(re.findall(r"(?m)^//   f\d SHOULD FIRE ", head))
        nm = len(re.findall(r"(?m)^//   n\d near miss ", head))
        if nf < 2 or nm < 2:
            probs.append("%s: %d should-fire / %d near-miss case(s) (>= 2 each)" % (fn, nf, nm))
        if re.search(r"\n[ \t]*\n", text):
            probs.append("%s: blank line (the query would be split there)" % fn)
        if rep.RUN_LINE not in head or rep.NOSPLIT_LINE not in head:
            probs.append("%s: run / no-split header lines missing" % fn)
        if "EXPECTED RESULT" not in head:
            probs.append("%s: no expected-result header" % fn)
    # drift mutations on one rule-only and one function-carrying replay
    seq = next((fn for fn in shipped if fn.startswith("AIA-SEQ_")), None)
    one = next((fn for fn in shipped if fn.startswith("AIA-04a_")), None)
    muts = []
    if one:
        t = shipped[one]
        lg = t.index(rep.LOGIC_MARK)
        muts += [("logic line changed", one, t[:lg] + t[lg:].replace("| where ", "| where true or ", 1)),
                 ("blank line", one, t.replace("\nlet AIA_Ingested", "\n\nlet AIA_Ingested", 1)),
                 ("run line dropped", one, t.replace("// " + rep.RUN_LINE + "\n", "", 1)),
                 ("raw ago() left", one, t.replace("let AIA_Ago = (d: timespan) { AIA_Now() - d };",
                                                   "let AIA_Ago = (d: timespan) { ago(d) };", 1))]
    if seq:
        t = shipped[seq]
        mark = rep.FUNC_MARK % "AIA_SEQ_ProcSteps"
        i = t.index(mark)
        muts += [("function line changed", seq, t[:i] + t[i:].replace("| where TimeGenerated > AIA_Ago(Lookback)",
                                                                       "| where TimeGenerated > AIA_Ago(Lookback * 10)", 1)),
                 ("function block dropped", seq, t.replace(mark, "// (dropped)", 1).replace("let AIA_SEQ_ProcSteps = () {", "let AIA_X = () {", 1))]
    if not muts:
        probs.append("replay drift mutations: no replay files to mutate")
    for name, fn, mtext in muts:
        if mtext == shipped[fn]:
            probs.append("replay drift mutation %r: target text not found in %s" % (name, fn))
        elif not rep.drift_problems(fn, mtext, rules, funcs):
            probs.append("MUTATION SURVIVED (replay drift) %r in %s" % (name, fn))
    return probs


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    ps = run(os.path.dirname(os.path.dirname(here)))
    for x in ps:
        print("PROBLEM " + x)
    print("sentinel import / replay checks: %s" % ("OK" if not ps else "FAIL"))
    sys.exit(1 if ps else 0)
