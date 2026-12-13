"""LogScale query "AIA-02 Medium: risky step under a web worker" (crowdstrike/aia_logscale.md, ## AIA-02), 2026-12-13.

SPEC "High = sequence": the old "3 kill-chain stages in 120 s = High" is superseded by AIA-SEQ. AIA-02 is now the
step-signal rule: one Medium row per web-worker-lineage ProcessRollup2 whose STEPCASE step (building blocks, case{}
order = SPEC precedence) is RECON / DOWNLOAD / PRIVESC / PERSIST / IMPAIR, or VERIFY by whoami / hostname (the marker
form is AIA-01; KEY is AIA-03; DECODE / WRITE are AIA-04). Throttle 30 min per aid and step: one alert per host and
step per 30 min. Never contains (Fusion names only AIA-SEQ and AIA-03).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["falcon:ProcessRollup2"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-02)"
RULES = ["AIA-02"]
STEPS02 = r'^(RECON|DOWNLOAD|PRIVESC|PERSIST|IMPAIR)$'
RULE_TEXT = ["| step=/" + STEPS02 + "/ or (step=\"KEY\" CommandLine!=/" + L.CREDKEY_READ + "/i) or (step=\"VERIFY\" (FileName=/" + L.STEP_VERIFY_IMG + "/i or CommandLine=/" +
             L.STEP_VERIFY + "/i))",
             '| aia_confidence := "Medium" | evidence := "endpoint"',
             "throttle 30 min per `aid` **and** `step`",
             # STEPCASE lives in the building blocks (shared definitions section)
             "| ParentBaseFileName!=/^(java|javaw)\\.exe$/i or JvmCommandLine=/" + L.JAVA_APPSERVER + "/",
             "CommandLine=/" + L.CREDKEY + "/i CommandLine!=/" + L.KEYLIT + "/i | step := \"KEY\" ;", "CommandLine=/" + L.STEP_PRIVESC + "/i | step := \"PRIVESC\" ;",
             "CommandLine=/" + L.STEP_PERSIST + "/i | step := \"PERSIST\" ;", "CommandLine=/" + L.STEP_IMPAIR + "/i | step := \"IMPAIR\" ;",
             "CommandLine=/" + L.STEP_DOWNLOAD + "/i | step := \"DOWNLOAD\" ;", "FileName=/" + L.STEP_RECON_IMG + "/i | step := \"RECON\" ;",
             "CommandLine=/" + L.STEP_RECON + "/i | step := \"RECON\" ;"]
SHARED_TEXT = RULE_TEXT[3:]
RS = L.ls_regex(STEPS02)
RVI, RVC = L.ls_regex(L.STEP_VERIFY_IMG, re.I), L.ls_regex(L.STEP_VERIFY, re.I)
RKR = L.ls_regex(L.CREDKEY_READ, re.I)     # review 10: a KEY SEARCH (not a READ) is this rule's alert-only KEY signal


def detect(tables, ctx):
    out, last = [], {}
    for e in L.falcon(tables, "ProcessRollup2"):
        if e.get("event_platform") != "Win" or not L.worker_lineage(tables, e):
            continue
        st = L.process_step(e)
        if not st:
            continue
        if not (RS.search(st) or (st == "KEY" and not RKR.search(e.get("CommandLine") or "")) or (st == "VERIFY" and (RVI.search(e.get("FileName") or "") or
                                                      RVC.search(e.get("CommandLine") or "")))):
            continue
        k = (e.get("aid"), st)
        if k in last and e["@t"] - last[k] < 1800:      # throttle 30 min per aid and step
            continue
        last[k] = e["@t"]
        out.append(L.alert("AIA-02 Medium", e["@t"], e.get("ComputerName"), ctx, "%s step: %s > %s: %s" % (
            st, e.get("ParentBaseFileName"), e.get("FileName"), (e.get("CommandLine") or "")[:100]),
            confidence="Medium", step=st))
    return out
