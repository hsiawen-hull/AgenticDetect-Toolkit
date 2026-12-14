"""Sentinel scheduled rule AIA-02 (microsoft/sentinel/rules/AIA-02_KillChainStagesUnderWebWorker.yaml, every 5 min over 10 min):
2026-12-13 (SPEC "High = sequence") the STEP-SIGNAL rule "risky step under a web worker" - one Medium alert per step
event (VERIFY by whoami/hostname, RECON, DOWNLOAD, PRIVESC, PERSIST, lineage IMPAIR), SPEC precedence via case();
KEY events (AIA-03) and page writes / decodes (AIA-04) are not raised here. Step regexes verbatim in _kql.py (STEP_*),
on tolower(ProcessCommandLine) / tolower(FileName). The old >= 3 stages in 120 s High is superseded by AIA-SEQ.
Not mirrored: the 5-min schedule.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, ts  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-02_KillChainStagesUnderWebWorker.yaml"
RULES = ["AIA-02"]
SIGNAL_STEPS = ("PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "RECON", "VERIFY")
RULE_TEXT = [_kql.STEP_KEY, _kql.STEP_PRIVESC, _kql.STEP_PRIVESC_FN, _kql.SPERSIST, _kql.STEP_IMPAIR_CMD, _kql.SDL,
             _kql.STEP_NETRECON_FN, _kql.STEP_NETRECON_CMD, 'Cmd matches regex @"' + _kql.STEP_NETRECON_CMD + '", "NETRECON",', _kql.STEP_RECON_FN, _kql.STEP_RECON_CMD, _kql.STEP_VERIFY_FN, _kql.STEP_VERIFY_CMD,
             '| where Step in ("PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "RECON", "VERIFY") or (Step == "KEY" and not(Cmd matches regex @"'
             + _kql.STEP_KEY_READ + '"))',
             'case(Cmd matches regex @"' + _kql.STEP_KEY + '" and not(Cmd matches regex @"' + _kql.KEY_LITERAL + '"), "KEY",',
             '| where FileName !in~ ("vbc.exe", "csc.exe", "conhost.exe", "cvtres.exe", "VBCSCompiler.exe", "WerFault.exe")',
             '| where not(FileName =~ "where.exe" and ProcessCommandLine has "dotnet")',
             '| extend AIA_ID = "AIA-02", Confidence = "Medium"']
X = _kql._SRX


def signal_step(r):
    """case() of the rule: the one step of the event, or None (KEY / no step)."""
    cmd, fn = (r.get("ProcessCommandLine") or "").lower(), (r.get("FileName") or "").lower()
    if X["key"].search(cmd) and not X["key_lit"].search(cmd):     # review 10: never a literal
        return "KEY"
    if X["privesc"].search(cmd) or X["privesc_fn"].search(fn):
        return "PRIVESC"
    if X["persist"].search(cmd):
        return "PERSIST"
    if X["impair"].search(cmd):
        return "IMPAIR"
    if X["dl"].search(cmd):
        return "DOWNLOAD"
    if X["netrecon_fn"].search(fn) or X["netrecon"].search(cmd):
        return "NETRECON"       # 2026-12-13: the NETRECON command form is AIA-14's signal, never also RECON here
    if X["recon_fn"].search(fn) or X["recon"].search(cmd):
        return "RECON"
    if X["verify_fn"].search(fn) or X["verify"].search(cmd):
        return "VERIFY"
    return None


def worker_child(r):
    fn = (r.get("FileName") or "").lower()
    if not worker_context(r) or fn in _kql.COMPILERS:
        return False
    return not (fn == "where.exe" and "dotnet" in (r.get("ProcessCommandLine") or "").lower())


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not worker_child(r):
            continue
        st = signal_step(r)
        if st not in SIGNAL_STEPS:
            continue
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-02", ts(r.get("TimeGenerated")), hk, ctx, "risky step %s: %s" % (
            st, (r.get("ProcessCommandLine") or "")[:120]), step=st))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("endpoint")
ALERT_FILTER = S.pilot_ok
