"""Defender XDR custom detection AIA-03e (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-03e"): KEY EXPRESSION,
over DeviceProcessEvents, NRT. review 11 (design decision 2026-12-13): the key expression inside a PowerShell
invocation (_kql.KEY_EXPRESSION = STEP_KEY_READ minus the aspnet_regiis command-position string), never an output-only
literal (KEY_LITERAL), worker lineage. High severity, PAGE ONLY: notify_only in action_model/defender.yaml, and S14 fails
any automated action keyed on it. AIA ID AIA-03; alerts carry steps [{step: KEY}].
Approximation: has_any of the java branch = substring (see _kql.py).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-03e)"
RULES = ['AIA-03e']
KEY_LINE = '| where tolower(ProcessCommandLine) matches regex @"' + _kql.KEY_EXPRESSION + '"'
LIT_LINE = '| where not(tolower(ProcessCommandLine) matches regex @"' + _kql.KEY_LITERAL + '")'
PAGE_ONLY = ("// Response:      HIGH severity, PAGE ONLY: no device action in any variant (KEY EXPRESSION never acts alone, "
             "review 11).")
PAGE_VARIANT = "// Variant:       both variants: alert only (KEY EXPRESSION; device actions only on AIA-SEQ / AIA-03 KEY PROVEN)."
RULE_TEXT = [KEY_LINE + "\n" + LIT_LINE, "review 2: every branch needs web-worker lineage", PAGE_ONLY, PAGE_VARIANT]
RKEY = kql_regex(KEY_LINE.split('@"', 1)[1][:-1])
RLIT = kql_regex(LIT_LINE.split('@"', 1)[1][:-2])


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        cmd = r.get("ProcessCommandLine") or ""
        if not (worker_context(r) and RKEY.search(cmd.lower()) and not RLIT.search(cmd.lower())):
            continue
        hk = host_key(r.get("DeviceName"))
        a = _kql.alert(r, "Timestamp", hk, ctx, "KEY EXPRESSION (page only): %s" % cmd[:120], rule="AIA-03e", via="edr",
                       step="KEY", key_tier="expression")
        a["steps"] = [{"step": "KEY", "t": a["Timestamp"], "via": "edr", "ev": cmd[:120]}]
        out.append(a)
    return out
