"""Sentinel NRT rule AIA-01 (microsoft/sentinel/rules/AIA-01_MarkerTokenUnderWebWorker.yaml): marker-token command under a web
worker, over DeviceProcessEvents (unified schema). Same where-clauses as the Defender rule (MARKER verbatim, _kql.py)
plus the Sentinel watchlist tail: HostKey !in AllowHosts, ClassByHost (untagged B).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, worker_context, kql_regex, ts  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-01"
CONFIDENCE = "Medium"     # 2026-12-13: VERIFY step signal (SPEC "High = sequence")
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-01_MarkerTokenUnderWebWorker.yaml"
RULES = ['AIA-01']
RULE_TEXT = [_kql.ABOVE_VERIFY, _kql.MARKER, '| extend AIA_ID = "AIA-01", Step = "VERIFY", Confidence = "Medium"']
RX = kql_regex(_kql.MARKER)


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        cmd = r.get("ProcessCommandLine") or ""
        if not worker_context(r) or not RX.search(cmd) or _kql.above_verify(r):     # review 9: ABOVE_VERIFY
            continue
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-01", ts(r.get("TimeGenerated")), hk, ctx, "marker under %s: %s" % (
            r.get("InitiatingProcessFileName"), cmd[:120]), step="VERIFY"))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("endpoint")
ALERT_FILTER = S.pilot_ok
