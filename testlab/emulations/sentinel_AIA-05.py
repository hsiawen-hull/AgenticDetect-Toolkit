"""Sentinel scheduled rule AIA-05 (microsoft/sentinel/rules/AIA-05_HeaderOrParamWebShell.yaml, every 10 min, lookback 40 min,
baseline 1 d): command-parameter / inline-exec web shell traffic in W3CIISLog.

Mirrors the review 2 form: the shared qualifying-request block (_sentinel.qualifying: one row per request; command-
bearing = inline code shape + exec token, or a command parameter on a script page, or a base64 parameter that DECODES to
command content) and the shared corroboration (_sentinel.corroborated: >= 2 distinct secret- or command-bearing requests
from one source with a consecutive gap <= 30 min). Alerts group per (Computer, sSiteName, cIP, stem, Corroborated) with inline
rows under "<inline page code>"; review 3: Corroborated is per request (another qualifying request of the source
within 30 min of it), so High only for the corroborated requests' result, Medium for isolated ones. AllowNets / AllowHosts.
Not expressible in W3CIISLog: custom request headers (X-C / X-Cmd) - the header variant is LogScale / FortiSIEM / the
analyzer / Sigma.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, gaps, percentile  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-05"
CONFIDENCE = "High"
VIA = ["web"]
TABLES = ["W3CIISLog"]
RULE_REF = "microsoft/sentinel/rules/AIA-05_HeaderOrParamWebShell.yaml"
RULES = ["AIA-05"]
RULE_TEXT = S.Q_RULE_TEXT + S.BLOCK_RULE_TEXT + ["| where CmdReq", "by TargetHost = Computer, sSiteName, SrcIP = cIP, csUriStem, Corroborated",
                                                 '| extend csUriStem = iff(InlineExec, "<inline page code>", csUriStem)']


def detect(tables, ctx):
    rc = S.request_corroborated(tables)
    groups = {}
    for r, f, req in S.qualifying(tables):
        if not f["cmdreq"]:
            continue
        stem = "<inline page code>" if f["inline"] else (r.get("csUriStem") or "")
        k = (r.get("Computer"), r.get("sSiteName"), r.get("cIP"), stem, rc.get(id(r), False))
        g = groups.setdefault(k, {"t": [], "b64": 0, "cmd": 0, "inline": 0, "sip": set()})
        g["t"].append(r["_t"])
        if r.get("sIP"):
            g["sip"].add(r.get("sIP"))
        g["b64"] += f["b64cmd"]
        g["cmd"] += f["cmdparam"]
        g["inline"] += f["inline"]
    out = []
    for (comp, site, src, stem, ok), g in groups.items():
        hk = host_key(comp)
        if S.suppressed(ctx, src, hk):
            continue
        gp = gaps(g["t"])
        med = percentile(gp, 50) if gp else None
        tempo = len(g["t"]) >= 10 and med is not None and med <= 3.0
        n = len(g["t"])
        conf = "High" if ok else "Medium"
        out.append(S.alert("AIA-05", max(g["t"]), hk, ctx, "%s %s -> %s n=%d cmd=%d b64cmd=%d inline=%d tempo=%s own_requests=%d" % (
            conf, src, stem[:60], len(g["t"]), g["cmd"], g["b64"], g["inline"], tempo, n), src_ip=src,
            target_ip=sorted(g["sip"]), first_ts=S.iso(min(g["t"])), confidence=conf, attacker_ip=src, via="web"))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
