"""LogScale query "AIA-05 Medium / High: header- or parameter-command web shell" (crowdstrike/aia_logscale.md, ## AIA-05),
revised in review 1: the WEBSHELL rows block (decoded request, WEBNORM) with n_cmd >= 1, saved twice: n >= 2
(command- or secret-bearing requests from the source in 30 min) = High, n = 1 = Medium. Branches: 05a header
(HDRCMD on every logged custom header; IIS writes spaces as '+', matched as logged), 05d inline code + exec token
(200/500), 05p command-token parameter (decoded), 05b base64 parameter / base64 header whose DECODED value is a
command (review 2). Each request counted once; per source, sliding 30 min, command + secret requests together. The old 05c (upload-folder page
answered 200, path only) is hunting only and is not emulated as an alert; 05a-alt (FortiGate IPS rows) has no lab rows.
Alert: Standard, interval 5 min, window 30 min (simulated runs).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-05"
CONFIDENCE = "High"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-05)"
RULES = ["AIA-05"]
RULE_TEXT = ['| tgt := format("%s|%s", field=[host.name, destination.ip])', '| case { t_hosts > 50 | block_ok := "false"',
             "{hi_cmd = 1 | max(@timestamp, as=last_high_cmd)}, {hi_sec = 1 | max(@timestamp, as=last_high_sec)}, {is_cmd = 1 | max(@timestamp, as=last_cmd)}, {is_secret = 1 | max(@timestamp, as=last_secret)}",
             "attacker_ip=/" + L.IPV4_STRICT + "/ cidr(attacker_ip, subnet=[\"0.0.0.0/0\"])", L.HDRCMD, L.HDRB64, L.CODESHAPE, L.EXECTOK, L.CMDPARAM, L.B64PARAM, L.DECCMD, L.SECRETTOK,
             "| is_cmd=1 or is_secret=1", "base64Decode(field=b64p, as=b64p_dec)", "base64Decode(field=b64h, as=b64h_dec)",
             "| hi_cmd := if(is_cmd = 1 and corr = 1, then=1, else=0) | hi_sec := if(is_secret = 1 and corr = 1, then=1, else=0)", "`| high_cmd = 1` as **AIA-05 High**",
             "AIA-05 = the **WEBSHELL rows** block (under AIA-03w) `| n_cmd >= 1`",
             'replace("\\\\+", with=" ", field=url.path, as=upath)', "urlDecode(field=upath, as=upath)",
             # 2026-12-13 (design decision A): corroboration per source AND host
             "prev.source.ip == source.ip and prev.host.name == host.name and @timestamp - prev.@timestamp <= 1800000"]
# review 6 (scoped drift): AIA-05's body includes the WEBSHELL rows block under AIA-03w (shared with AIA-03w);
# the paste-in building blocks and the ATTACKERIP / TARGETS conventions live in the definitions sections
RULE_ALSO = ["AIA-03w"]
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1, 3, 4, 5, 6, 7, 8, 10, 11, 13, 14, 18, 19)]


def detect(tables, ctx):
    out = []
    for (src, host), g in L.webshell_groups(tables).items():
        if g["n_cmd"] >= 1:
            conf = "High" if g["high_cmd"] else "Medium"
            out.append(L.alert("AIA-05 " + conf, g["first"], host, ctx, "%s %s n30=%d cmd=%d secret=%d" % (
                conf, src, g["n_corr"], g["n_cmd"], g["n_secret"]), src_ip=src, confidence=conf, tables=tables,
                block_from=(g["last_high_cmd"] if g["high_cmd"] else g["last_cmd"]), rule="AIA-05",
                _ev_ips=sorted(x for x in g.get("_ev_ips", ()) if x)))
    return out
