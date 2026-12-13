"""Falcon custom IOA rules AIA-01a / 01b / 01c (crowdstrike/falcon_custom_ioa.md, ### AIA-01) as process-event matchers:
01a Process Creation (Win): Parent WEBWORKER, Image SHELL, Command line MARKER
01b Process Creation (Win): Grandparent WEBWORKER, Parent SHELL, Image .*, Command line MARKER
01c Process Creation (Linux): Parent WEBWORKER (Linux), Image SHELL (Linux), Command line MARKER
Whole-field, case-insensitive matching (see _falcon_ioa.py). The split MARKER_NAMED / MARKER_HEX variant is the same
alternation in two rules, so it fires on exactly the same events.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _falcon_ioa as F  # noqa: E402

PLATFORM = "falcon"
AIA = "AIA-01"
CONFIDENCE = "Medium"   # 2026-12-13: VERIFY step signal, Detect only (no Kill)
VIA = ["edr"]
TABLES = ["falcon:ProcessRollup2"]
RULE_REF = "crowdstrike/falcon_custom_ioa.md (AIA-01a/01b/01c)"
RULES = ["AIA-01a", "AIA-01b", "AIA-01c"]
RULE_TEXT = [F.WEBWORKER, F.SHELL, F.MARKER, F.WEBWORKER_LIN, F.SHELL_LIN,
             "`AIA-01a Medium: web worker shell echoes marker` | Process Creation (Win) | — | WEBWORKER (Win) | SHELL (Win) | MARKER, **exclude** STEPS_ABOVE_VERIFY | Detect (step signal",
             F.STEPS_ABOVE_VERIFY]
# review 6: these literals live in the file's shared definitions section (referenced from the rule body by name);
# every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1, 2, 3, 4, 6)]


def _above(e):
    """review 9: CommandLine exclude STEPS_ABOVE_VERIFY (SPEC precedence; IOA regex case-insensitive)."""
    return F.full(F.STEPS_ABOVE_VERIFY, (e.get("CommandLine") or "").lower())


def detect(tables, ctx):
    out = []
    for e in F.match_proc(tables, parent=F.WEBWORKER, image=F.SHELL, cmd=F.MARKER):
        if _above(e):
            continue
        out.append(F.alert("AIA-01a Medium: web worker shell echoes marker", e, ctx, e.get("CommandLine", "")[:100], confidence="Medium", step="VERIFY"))
    for e in F.match_proc(tables, gp=F.WEBWORKER, parent=F.SHELL, cmd=F.MARKER):
        if _above(e):
            continue
        out.append(F.alert("AIA-01b Medium: shell under web worker echoes marker", e, ctx, e.get("CommandLine", "")[:100], confidence="Medium", step="VERIFY"))
    for e in F.match_proc(tables, parent=F.WEBWORKER_LIN, image=F.SHELL_LIN, cmd=F.MARKER, platform="Lin"):
        if _above(e):
            continue
        out.append(F.alert("AIA-01c Medium: Linux web worker shell echoes marker", e, ctx, e.get("CommandLine", "")[:100], confidence="Medium", step="VERIFY"))
    return out
