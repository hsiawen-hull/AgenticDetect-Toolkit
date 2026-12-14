"""Sentinel scheduled rule AIA-03w (microsoft/sentinel/rules/AIA-03w_MachineKeyExtraction_IIS.yaml, every 10 min over 40 min):
in-process machineKey / config read via a web request.

Mirrors the review 2 form: the shared qualifying-request block (_sentinel.qualifying; secret-bearing = inline code
shape + secret token, answered 200 - code shape required on EVERY request) and the shared corroboration
(_sentinel.corroborated: secret- and command-bearing requests from one source together, consecutive gap <= 30 min).
Alerts per (cIP, Computer) with >= 1 secret-bearing request; High when corroborated, else Medium. AllowNets on cIP,
AllowHosts, class by host then sIP.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-03w"
CONFIDENCE = "High"
VIA = ["web"]
TABLES = ["W3CIISLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-03w_MachineKeyExtraction_IIS.yaml"
RULES = ["AIA-03w"]   # v0.1.2-test: file renamed from AIA-03b (formerly AIA-03b)
RULE_TEXT = S.Q_RULE_TEXT + S.BLOCK_RULE_TEXT + ["| where Secret", "by SrcIP = cIP, TargetHost = Computer, Corroborated"]


def detect(tables, ctx):
    rc = S.request_corroborated(tables)
    groups = {}
    for r, f, req in S.qualifying(tables):
        if not f["secret"]:
            continue
        g = groups.setdefault((r.get("cIP"), r.get("Computer"), rc.get(id(r), False)), {"rows": [], "sip": set()})
        g["rows"].append(r)
        if r.get("sIP"):
            g["sip"].add(r.get("sIP"))
    out = []
    for (src, comp, ok), g in groups.items():
        hk = host_key(comp)
        if S.suppressed(ctx, src, hk):
            continue
        n = len(g["rows"])
        conf = "High" if ok else "Medium"
        out.append(S.alert("AIA-03w", max(r["_t"] for r in g["rows"]), hk, ctx, "%s key/config read via request from %s (%d secret, %d in this result): %s" % (
            conf, src, len(g["rows"]), n, (g["rows"][0].get("csUriStem") or "")[:80]), src_ip=src,
            target_ip=sorted(g["sip"]), confidence=conf, attacker_ip=src, via="web"))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
