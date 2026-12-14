"""CrowdStrike import files (crowdstrike/import): generator --check / --selftest and loader --selftest (no network).

Called from run_tests.py: problems() returns a list of problem strings (empty = pass).
"""
import os
import subprocess
import sys

IMPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                          "crowdstrike", "import")
RUNS = [("gen_falcon_import.py", "--check"), ("gen_falcon_import.py", "--selftest"),
        ("falcon_loader.py", "--selftest")]


def problems():
    out = []
    for script, arg in RUNS:
        p = os.path.join(IMPORT_DIR, script)
        if not os.path.isfile(p):
            out.append("CROWDSTRIKE IMPORT: %s missing" % script)
            continue
        r = subprocess.run([sys.executable, "-I", p, arg], capture_output=True, text=True, timeout=300, cwd=IMPORT_DIR)
        if r.returncode != 0:
            tail = [ln for ln in (r.stdout + r.stderr).splitlines() if ln.strip()][-5:]
            out.append("CROWDSTRIKE IMPORT: %s %s failed (rc=%d): %s" % (script, arg, r.returncode, " | ".join(tail)))
    return out


if __name__ == "__main__":
    pr = problems()
    for x in pr:
        print(x)
    print("crowdstrike import: %s" % ("OK" if not pr else "FAIL"))
    sys.exit(1 if pr else 0)
