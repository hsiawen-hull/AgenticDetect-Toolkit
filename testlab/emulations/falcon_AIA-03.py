r"""Falcon custom IOA rules AIA-03 (crowdstrike/falcon_custom_ioa.md, ### AIA-03) as process-event matchers.

review 11 (design decision 2026-12-13): KEY tiers.
  03r1 / 03r2  KEY PROVEN: Image `.*\\aspnet_regiis\.exe` (the process image, never a command-line string), Parent
               WEBWORKER_PAGE (03r1) or Grandparent WEBWORKER_PAGE + Parent SHELL (03r2), Command line KEY_PROVEN_SW. Kill
               Process; the only IOA Fusion containment triggers.
  03a / 03a2 / 03b / 03b2  KEY EXPRESSION: Command line CREDKEY_EXPR (CREDKEY_READ without the aspnet_regiis string),
               exclude KEY_LITERAL. Detect at High (page); never Kill, never containment.
  03j1 / 03j2  unverified Java lineage, CREDKEY, Detect, Medium (review 9).
  03c1 / 03c2  KEY SEARCH, Detect, Medium (review 10).
Alerts of the High rules carry steps [{step: KEY}] for run_tests.py S11 / S14.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _falcon_ioa as F  # noqa: E402

PLATFORM = "falcon"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["falcon:ProcessRollup2"]
RULE_REF = "crowdstrike/falcon_custom_ioa.md (AIA-03a/03b)"
RULES = ["AIA-03r1", "AIA-03r2", "AIA-03a", "AIA-03a2", "AIA-03j1", "AIA-03b", "AIA-03b2", "AIA-03j2", "AIA-03c1", "AIA-03c2"]
IMG_A = r'.*\\(cmd|powershell|pwsh|findstr|reg|csc)\.exe'
IMG_J = r'.*\\(cmd|powershell|pwsh|findstr|reg|csc|aspnet_regiis)\.exe'
IMG_B = r'.*\\(powershell|pwsh|findstr|reg|cmd|type|more)\.exe'
IMG_C1 = r'.*\\(cmd|powershell|pwsh|findstr)\.exe'
IMG_C2 = r'.*\\(powershell|pwsh|findstr|cmd)\.exe'
# review 11: Kill only on KEY PROVEN (the aspnet_regiis.exe image); KEY EXPRESSION = Detect at High
KILL_P = "| KEY_PROVEN_SW | Kill Process | A–D |"
DET_E = ("| CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never containment - "
         "review 11) | A–D |")
RULE_TEXT = [F.CREDKEY_READ, F.CREDKEY_SEARCH, F.KEY_LITERAL, F.READ_OR_LITERAL, F.CREDKEY, F.JAVA_APPSERVER, F.CREDKEY_EXPR,
             F.KEY_PROVEN_SW, IMG_A, IMG_B,
             "| — | WEBWORKER_PAGE (Win) | `" + F.REGIIS_IMAGE + "` " + KILL_P,
             "| WEBWORKER_PAGE (Win) | SHELL (Win) | `" + F.REGIIS_IMAGE + "` " + KILL_P,
             "| — | WEBWORKER_PAGE (Win) | `" + IMG_A + "` " + DET_E,
             "| — | JAVA_WORKER (Win), parent command line JAVA_APPSERVER | `" + IMG_A + "` " + DET_E,
             "| — | JAVA_WORKER (Win), parent command line **exclude** JAVA_APPSERVER | `" + IMG_J + "` | CREDKEY, **exclude** KEY_LITERAL | Detect (unverified Java lineage: never Kill, never containment) |",
             "| WEBWORKER_PAGE (Win) | SHELL (Win) | `" + IMG_B + "`",
             "| JAVA_WORKER (Win), grandparent command line JAVA_APPSERVER | SHELL (Win) | `" + IMG_B + "`",
             "| JAVA_WORKER (Win), grandparent command line **exclude** JAVA_APPSERVER | SHELL (Win) | `" + IMG_B + "`",
             "(type is a cmd built-in, so `cmd /c type web.config` shows as image cmd)* " + DET_E,
             "| — | WEBWORKER (Win) | `" + IMG_C1 + "` | CREDKEY_SEARCH, **exclude** READ_OR_LITERAL | Detect (KEY search: ambiguous alone - never Kill, never containment) |",
             "| WEBWORKER (Win) | SHELL (Win) | `" + IMG_C2 + "` | CREDKEY_SEARCH, **exclude** READ_OR_LITERAL | Detect (KEY search: ambiguous alone - never Kill, never containment) |"]
# review 6: these literals live in the file's shared definitions section (referenced from the rule body by name);
# every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = RULE_TEXT[:8]


def _steps(e):
    return [{"step": "KEY", "t": F.iso(F.ts(e.get("timestamp"))), "via": "edr", "ev": e.get("CommandLine", "")[:120]}]


def detect(tables, ctx):
    """review 11: Kill only on KEY PROVEN (03r1 / 03r2: the aspnet_regiis.exe image under the native worker, directly
    or under a shell); the KEY EXPRESSION rules (03a / 03a2 / 03b / 03b2) are Detect at High. review 9: verified
    web-worker lineage (a native worker, or a Java parent / grandparent whose own command line proves an app server);
    unverified Java = 03j1 / 03j2, Medium, Detect."""
    out = []
    cl = lambda e: e.get("CommandLine", "")[:100]  # noqa: E731
    for e in F.match_proc(tables, parent=F.WEBWORKER_PAGE, image=F.REGIIS_IMAGE, cmd=F.KEY_PROVEN_SW):
        out.append(F.alert("AIA-03r1 High: web worker child aspnet_regiis decrypts config (KEY PROVEN)", e, ctx, cl(e),
                           steps=_steps(e), key_tier="proven"))
    for e in F.match_proc(tables, gp=F.WEBWORKER_PAGE, parent=F.SHELL, image=F.REGIIS_IMAGE, cmd=F.KEY_PROVEN_SW):
        out.append(F.alert("AIA-03r2 High: aspnet_regiis under a shell under the web worker decrypts config (KEY PROVEN)", e,
                           ctx, cl(e), steps=_steps(e), key_tier="proven"))
    for e in F.match_proc(tables, parent=F.WEBWORKER_PAGE, image=IMG_A, cmd=F.CREDKEY_EXPR, cmd_ex=F.KEY_LITERAL):
        out.append(F.alert("AIA-03a High: web worker child runs a machine key expression (KEY EXPRESSION, detect only)", e,
                           ctx, cl(e), steps=_steps(e), key_tier="expression"))
    for e in F.match_proc(tables, parent=F.JAVA_WORKER, pcmd=F.JAVA_APPSERVER, image=IMG_A, cmd=F.CREDKEY_EXPR, cmd_ex=F.KEY_LITERAL):
        out.append(F.alert("AIA-03a2 High: Java app server child runs a machine key expression (KEY EXPRESSION, detect only)",
                           e, ctx, cl(e), steps=_steps(e), key_tier="expression"))
    for e in F.match_proc(tables, parent=F.JAVA_WORKER, pcmd_ex=F.JAVA_APPSERVER, image=IMG_J, cmd=F.CREDKEY, cmd_ex=F.KEY_LITERAL):
        out.append(F.alert("AIA-03j1 Medium: unverified Java process child reads machine key (detect only)", e, ctx, cl(e),
                           confidence="Medium"))
    for e in F.match_proc(tables, gp=F.WEBWORKER_PAGE, parent=F.SHELL, image=IMG_B, cmd=F.CREDKEY_EXPR, cmd_ex=F.KEY_LITERAL):
        out.append(F.alert("AIA-03b High: shell under web worker runs a machine key expression (KEY EXPRESSION, detect only)",
                           e, ctx, cl(e), steps=_steps(e), key_tier="expression"))
    for e in F.match_proc(tables, gp=F.JAVA_WORKER, gpcmd=F.JAVA_APPSERVER, parent=F.SHELL, image=IMG_B, cmd=F.CREDKEY_EXPR, cmd_ex=F.KEY_LITERAL):
        out.append(F.alert("AIA-03b2 High: shell under Java app server runs a machine key expression (KEY EXPRESSION, detect only)",
                           e, ctx, cl(e), steps=_steps(e), key_tier="expression"))
    for e in F.match_proc(tables, gp=F.JAVA_WORKER, gpcmd_ex=F.JAVA_APPSERVER, parent=F.SHELL, image=IMG_B, cmd=F.CREDKEY, cmd_ex=F.KEY_LITERAL):
        out.append(F.alert("AIA-03j2 Medium: shell under unverified Java process reads machine key (detect only)", e, ctx, cl(e),
                           confidence="Medium"))
    for e in F.match_proc(tables, parent=F.WEBWORKER, image=IMG_C1, cmd=F.CREDKEY_SEARCH, cmd_ex=F.READ_OR_LITERAL):
        out.append(F.alert("AIA-03c1 Medium: web worker child searches a config for key elements (detect only)", e, ctx, cl(e),
                           confidence="Medium", step="KEY"))
    for e in F.match_proc(tables, gp=F.WEBWORKER, parent=F.SHELL, image=IMG_C2, cmd=F.CREDKEY_SEARCH, cmd_ex=F.READ_OR_LITERAL):
        out.append(F.alert("AIA-03c2 Medium: shell under web worker searches a config for key elements (detect only)", e, ctx,
                           cl(e), confidence="Medium", step="KEY"))
    return out
