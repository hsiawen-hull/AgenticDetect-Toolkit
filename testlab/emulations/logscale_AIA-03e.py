"""LogScale query "AIA-03e High: machineKey / secret expression" (crowdstrike/aia_logscale.md, ### AIA-03e): KEY EXPRESSION
(review 11, design decision 2026-12-13) - 03a (process form: ProcessRollup2 CommandLine =~ KEY_EXPRESSION /i, not
KEYLIT, web-worker parent or grandparent) and 03b (ScriptControl* events with ScriptContent =~ the key expression, not
KEYLIT, worker-lineage script host). High severity, PAGE ONLY: never a Fusion containment trigger (notify_only in
action_model/logscale.yaml; S14). review 2: 03b needs WEB-WORKER LINEAGE - the script host (the ProcessRollup2 whose
TargetProcessId = the event's ContextProcessId, same aid) is the worker or has it as parent or grandparent; without
lineage it is the H-03b hunting query (no alert). The lab emits ScriptControlScanTelemetry for script_block events.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["falcon:ProcessRollup2", "falcon:ScriptControlScanTelemetry"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-03e)"
RULES = ["AIA-03e"]
SCRIPT = L.KEY_EXPR      # review 10: the executable key expression (call syntax), never a literal (KEYLIT)
RULE_TEXT = ["| CommandLine=/" + L.KEY_EXPRESSION + "/i\n| CommandLine!=/" + L.KEYLIT + "/i\n| join(",
             "| ScriptContent=/" + SCRIPT + "/i\n| ScriptContent!=/" + L.KEYLIT + "/i",
             "field=[aid, ContextProcessId], key=[aid, TargetProcessId], include=[ScriptHost, ScriptHostParent, ScriptHostGrandParent], mode=inner",
             "// H-03b (HUNTING ONLY, no alert)", "Label `AIA-High`, `AIA-PageOnly` (no containment)."]
RC, RS, RL = L.ls_regex(L.KEY_EXPRESSION, re.I), L.ls_regex(SCRIPT, re.I), L.ls_regex(L.KEYLIT, re.I)


def detect(tables, ctx):
    out = []
    for e in L.falcon(tables, "ProcessRollup2"):
        if e.get("event_platform") == "Win" and RC.search(e.get("CommandLine") or "") and not RL.search(e.get("CommandLine") or "") and L.worker_lineage(tables, e):
            out.append(L.alert("AIA-03e High", e["@t"], e.get("ComputerName"), ctx, "03a KEY EXPRESSION (page only) %s: %s" % (
                e.get("FileName"), (e.get("CommandLine") or "")[:100]), rule="AIA-03e", key_tier="expression",
                steps=[{"step": "KEY", "t": L.iso(e["@t"]), "via": "edr", "ev": (e.get("CommandLine") or "")[:120]}]))
    procs = {(p.get("aid"), p.get("TargetProcessId")): p for p in L.falcon(tables, "ProcessRollup2")}
    for e in L.falcon(tables):
        if not (e.get("event_simpleName") or "").startswith("ScriptControl") or not RS.search(e.get("ScriptContent") or "") or \
                RL.search(e.get("ScriptContent") or ""):
            continue
        host = procs.get((e.get("aid"), e.get("ContextProcessId")))       # join mode=inner
        if host is None:
            continue
        lineage = [host.get("FileName"), host.get("ParentBaseFileName"), host.get("GrandParentBaseFileName")]
        if any(L.RX_WORKER.search(x or "") for x in lineage):
            out.append(L.alert("AIA-03e High", e["@t"], e.get("ComputerName"), ctx, "03b KEY EXPRESSION script content in %s" % (
                " > ".join(x for x in reversed(lineage) if x)), rule="AIA-03e", key_tier="expression",
                steps=[{"step": "KEY", "t": L.iso(e["@t"]), "via": "edr", "ev": "script block"}]))
    return out
