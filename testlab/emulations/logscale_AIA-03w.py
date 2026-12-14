"""LogScale query "AIA-03w Medium / High: machineKey / connection-string code in a web request, answered 200"
(crowdstrike/aia_logscale.md, ### AIA-03w), revised in review 1: the WEBSHELL rows block (decoded request) with
n_secret >= 1. review 2: each request counted once, per source, sliding 30 min, secret and command requests
together: High when a 30-min span holds this secret request and >= 2 qualifying requests (high_secret), else Medium.
review 4: high_secret = a secret request that is itself corroborated (another qualifying request from the same
source within 30 min of it, either side); flags never move between rows.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-03w"
CONFIDENCE = "High"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-03w)"
RULES = ["AIA-03w"]
RULE_TEXT = ["{hi_cmd = 1 | max(@timestamp, as=last_high_cmd)}, {hi_sec = 1 | max(@timestamp, as=last_high_sec)}, {is_cmd = 1 | max(@timestamp, as=last_cmd)}, {is_secret = 1 | max(@timestamp, as=last_secret)}",
             L.CODESHAPE, L.SECRETTOK, "AIA-03w = WEBSHELL rows `| n_secret >= 1`", "**window 35 min**",
             "`| high_secret = 1` as **AIA-03w High**",
             "neighbor(include=[source.ip, host.name, @timestamp], prefix=next, direction=succeeding)", "prev.source.ip == source.ip and prev.host.name == host.name and @timestamp - prev.@timestamp <= 1800000",
             "| hi_cmd := if(is_cmd = 1 and corr = 1, then=1, else=0) | hi_sec := if(is_secret = 1 and corr = 1, then=1, else=0)"]


def detect(tables, ctx):
    out = []
    for (src, host), g in L.webshell_groups(tables).items():
        if g["n_secret"] >= 1:
            conf = "High" if g["high_secret"] else "Medium"
            out.append(L.alert("AIA-03w " + conf, g["first"], host, ctx, "%s %d key/config request(s) from %s (n30=%d)" % (
                conf, g["n_secret"], src, g["n_corr"]), src_ip=src, confidence=conf, tables=tables,
                block_from=(g["last_high_sec"] if g["high_secret"] else g["last_secret"]), rule="AIA-03w",
                _ev_ips=sorted(x for x in g.get("_ev_ips", ()) if x)))
    return out
