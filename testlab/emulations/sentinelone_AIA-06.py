"""SentinelOne STAR correlation rules AIA-06a / AIA-06b (sentinelone/aia_star_rules.md, ### AIA-06): defence impairment
within 30 min AFTER a step signal on the same endpoint (IMPAIR step signal, Medium, alert only).

correlationParams: entity custom [["agent.uuid"]] (the endpoint), matchInOrder true (the anchor before the impairment),
window 30 min, two sub-queries: (1) the anchor = a step of the endpoint (06a: a worker-lineage process step other than a
page step; 06b: a page step - the AIA-04b parsed destination or an AIA-04a page write; split in two so each sub-query
stays under 8,192 characters), (2) host-scoped impairment (tamper command or EDR-killer image on Process Creation, driver
from a temp / ProgramData path or a known-vulnerable / killer name on Driver Load). The anchor carries every exclusion of
its step rule (review 6). Not expressible: the unsigned-service branch (no service-install event type is documented
for S1 Deep Visibility) and Defender's TamperingAttempt (S1's own anti-tamper protects the agent).
Emulation: _s1.correlation (an anchor event at or before the impairment, inside 30 min; the same event may be both when a
lineage tamper command is itself the step), one alert per endpoint per 30 min."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _s1  # noqa: E402

PLATFORM = "sentinelone"
AIA = "AIA-06"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents", "DeviceEvents"]
RULE_REF = "sentinelone/aia_star_rules.md (AIA-06)"
RULES = ["AIA-06a", "AIA-06b"]
SUB_06A, SUB_06B = _s1.r_aia06("AIA-06a"), _s1.r_aia06("AIA-06b")
WINDOW = '"timeWindow": {"windowMinutes": 30}'
ORDER = '"matchInOrder": true'
ENTITY = '"entity": "custom", "customEntity": [["agent.uuid"]]'
RULE_TEXT = [SUB_06A[0], SUB_06A[1], SUB_06B[0], SUB_06B[1], WINDOW, ORDER, ENTITY]
EMU_ONLY = {"ENTITY": "the endpoint key [[\"agent.uuid\"]] - the correlation groups by e['agent.uuid'] (bound literal)",
            "ORDER": "matchInOrder true - correlation(in_order=True) (bound literal)",
            "WINDOW": "the 30-min window - parsed from this literal (bound)"}


def detect(tables, ctx):
    evs = _s1.events(tables)
    win = int(WINDOW.rsplit(" ", 1)[1].rstrip("}"))
    out = []
    for rid, subs in (("AIA-06a", SUB_06A), ("AIA-06b", SUB_06B)):
        for key, t_fire, got in _s1.correlation(evs, [_s1.fill(q, ctx) for q in subs], win, lambda e: e["agent.uuid"], in_order="true" in ORDER):
            imp = dict(got)[1]
            anc = dict(got)[0]
            hk = imp["endpoint.name"]
            out.append({"Timestamp": iso(t_fire), "host": hk, "asset_class": ctx.asset_class(hk), "rule": rid, "via": "edr",
                        "step": "IMPAIR", "title": "%s Medium: defence impairment after a step on %s" % (rid, hk),
                        "summary": "impairment %s, %.0f s after anchor %s" % (
                            (imp.get("tgt.process.cmdline") or imp.get("tgt.file.path") or "")[:80], imp["t"] - anc["t"],
                            (anc.get("tgt.process.cmdline") or anc.get("tgt.file.path") or "")[:60])})
    return out
