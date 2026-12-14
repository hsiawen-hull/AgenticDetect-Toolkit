"""Sentinel NRT rule AIA-03e (microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml): KEY EXPRESSION (review 11,
design decision 2026-12-13) - the key expression inside a PowerShell invocation (_kql.KEY_EXPRESSION), never an output-only
literal (KEY_LITERAL), web-worker lineage, plus AllowHosts / ClassByHost. High severity, PAGE ONLY: notify_only in
action_model/sentinel.yaml; S14 fails any automated action keyed on it. A KEY step for AIA-SEQ.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex, ts, iso  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml"
RULES = ['AIA-03e']
RULE_TEXT = [_kql.KEY_EXPRESSION, _kql.KEY_LITERAL, "| extend Cmd = tolower(ProcessCommandLine)",
             '| where Cmd matches regex @"' + _kql.KEY_EXPRESSION + '"\n  | where not(Cmd matches regex @"' + _kql.KEY_LITERAL + '")',
             S.LINEAGE_LINE,
             'AIA_Rule = "AIA-03e", KeyTier = "EXPRESSION", Response = "page only (no automated action)"']
RK = kql_regex(_kql.KEY_EXPRESSION)
RL = kql_regex(_kql.KEY_LITERAL)


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        cmd = r.get("ProcessCommandLine") or ""
        if not (worker_context(r) and RK.search(cmd.lower()) and not RL.search(cmd.lower())):
            continue
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        t = ts(r.get("TimeGenerated"))
        out.append(S.alert("AIA-03e", t, hk, ctx, "KEY EXPRESSION (page only): %s" % cmd[:120], rule="AIA-03e",
                           key_tier="expression", steps=[{"step": "KEY", "t": iso(t), "via": "edr", "ev": cmd[:120]}]))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("endpoint") + ['| extend AIA_Title = strcat(AIA_Rule, ']
ALERT_FILTER = S.pilot_ok
