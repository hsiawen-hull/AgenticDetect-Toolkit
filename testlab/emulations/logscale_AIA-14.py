"""LogScale queries "AIA-14 Medium: the server conducts internal network / identity reconnaissance" (crowdstrike/aia_logscale.md,
## AIA-14), design addition 2026-12-13 (SPEC "Host kill chain + per-host windows", NETRECON).

Mirrors:
  14n  Falcon NetworkConnectIP4 (via edr) and FortiGate east-west sessions whose source is an inventory host (via fw) to an
       internal destination (not the host's own address); per host AND evidence source, sliding 5 min (_seq.scan_bursts):
       >= 20 distinct destination IPs, or >= 15 distinct ports on one destination, or >= 30 LDAP connections from a CHILD
       of the web worker (the connecting process's parent is the verified worker; the worker's own binds never count).
  14s  Falcon UserLogonFailed2 on the DC whose RemoteAddressIP4 is an inventory host (via auth); per host, sliding 10 min:
       >= 10 distinct accounts (_seq.spray_bursts).
  14c  STEPCASE step NETRECON under the web-worker lineage (via edr).
Exclusions: inventory role scanner / management / dc and aia_netrecon_exclusions.csv (ctx.netrecon_excluded: the lab's
allowlist + the assets.csv Role column). Throttle 30 min per host and form. Medium, notify only: no attacker_ip, no
block, never a Fusion containment trigger. Not mirrored: the 5-min alert schedule (the lab reports the crossing event).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _logscale as L  # noqa: E402
import _seq  # noqa: E402

PLATFORM = "logscale"
AIA = "AIA-14"
CONFIDENCE = "Medium"
VIA = ["edr", "fw", "auth"]
TABLES = ["falcon", "fw_fortigate"]
RULE_REF = "crowdstrike/aia_logscale.md (AIA-14)"
RULES = ["AIA-14"]
RULE_TEXT = ['| cidr(nr_dst, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "<INTERNAL_NETS>"])',
             "| nr_dst != nr_ip",
             "| role!=/(^|;)\\s*(scanner|management|dc)\\s*(;|$)/i",
             "| match(file=\"aia_netrecon_exclusions.csv\", field=nr_host, column=host, include=[reason], strict=false) | reason!=*",
             "| match(file=\"aia_netrecon_exclusions.csv\", field=nr_ip, column=host, include=[reason_ip], strict=false) | reason_ip!=*",
             "| case { nr_port=/^(389|636|3268|3269)$/ worker_child=1 | ldap := 1 ; * | ldap := 0 ; }",
             "| groupBy([nr_host, via], function=slidingTimeWindow([count(nr_dst, distinct=true, as=ips_5m), sum(ldap, as=ldap_5m)], span=5m), limit=max)",
             "| groupBy([nr_host, via, nr_dst], function=slidingTimeWindow([count(nr_port, distinct=true, as=ports_5m)], span=5m), limit=max)",
             "| ips_5m >= 20 or ports_5m >= 15 or ldap_5m >= 30",
             "| groupBy([nr_host], function=slidingTimeWindow([count(UserName, distinct=true, as=accts_10m)], span=10m), limit=max)",
             "| accts_10m >= 10",
             '| step := "NETRECON" | via := "auth" | aia_confidence := "Medium" | evidence := "auth"',
             "throttle 30 min per `nr_host` and form",
             "FileName=/" + L.STEP_NETRECON_IMG + "/i | step := \"NETRECON\" ;",
             "CommandLine=/" + L.STEP_NETRECON + "/i | step := \"NETRECON\" ;"]
SHARED_TEXT = RULE_TEXT[13:]
EMU_ONLY = {"WIN": "span=5m (RULE_TEXT) passed to _logscale.netrecon_events", "SPRAY_WIN": "span=10m (RULE_TEXT)",
            "THROTTLE": "throttle 30 min (RULE_TEXT)"}
WIN, SPRAY_WIN, THROTTLE = 300, 600, 1800
N_IPS, N_PORTS, N_LDAP, N_ACCTS = 20, 15, 30, 10
EMU_ONLY.update({"N_IPS": "ips_5m >= 20 (RULE_TEXT)", "N_PORTS": "ports_5m >= 15 (RULE_TEXT)",
                 "N_LDAP": "ldap_5m >= 30 (RULE_TEXT)", "N_ACCTS": "accts_10m >= 10 (RULE_TEXT)"})


def resolver(tables, ctx):
    return _seq.identity_resolver(getattr(ctx, "inventory_names", ()),
                                  {L._edr_full(e) for e in L.falcon(tables) if e.get("MachineDomain")})


def step_events(tables, ctx, resolve=None):
    """NETRECON step events of every form (14n edr / fw, 14s auth, 14c command) with the full-name ident."""
    resolve = resolve or resolver(tables, ctx)
    evs = L.netrecon_events(tables, ctx, resolve, window=WIN, n_ips=N_IPS, n_ports=N_PORTS, ldap=N_LDAP,
                            spray_window=SPRAY_WIN, n_accts=N_ACCTS)
    for e in L.falcon(tables, "ProcessRollup2"):
        if e.get("event_platform") != "Win" or not L.worker_lineage(tables, e) or ctx.netrecon_excluded(e.get("ComputerName")):
            continue
        if L.process_step(e) == "NETRECON":
            evs.append({"host": L.host_key(e.get("ComputerName")), "ident": L._edr_full(e), "t": e["@t"], "step": "NETRECON",
                        "via": "edr", "ev": "command: %s" % (e.get("CommandLine") or "")[:100], "form": "14c"})
    return evs


def detect(tables, ctx):
    out, last = [], {}
    for ev in sorted(step_events(tables, ctx), key=lambda x: x["t"]):
        form = ev.get("form") or ("14s" if ev["via"] == "auth" else "14n")
        k = (ev["ident"], form, ev["via"])
        if k in last and ev["t"] - last[k] < THROTTLE:
            continue
        last[k] = ev["t"]
        host = ev["host"] or (ev["ident"] or "").split(".")[0]
        out.append(L.alert("AIA-14 Medium", ev["t"], host, ctx, "%s %s: %s" % (form, ev["via"], ev["ev"]),
                           confidence="Medium", via=ev["via"], evidence=ev["via"], rule="AIA-14", step="NETRECON",
                           block_ok=False))
    return out
