"""Sentinel scheduled rule AIA-14 (microsoft/sentinel/rules/AIA-14_ServerInternalRecon.yaml, every 15 min over 2h): the server conducts
internal network / identity reconnaissance - the NETRECON step signal (design addition 2026-12-13). Medium, notify only,
BlockOK false (the source is our own server).

Mirrors: CmdForm = the AIA-02 case() with Step == "NETRECON" (sentinel_AIA-02.step_of + lineage / compiler exclusions); the
shared NETRECON block (_sentinel.net_steps): DeviceNetworkEvents (EDR) and CommonSecurityLog east-west (firewall, source ->
the one inventory host of that IP) bursts per HostKey AND Via in a sliding 5 min (>= 20 internal IPs / >= 15 ports on one /
>= 30 LDAP from a worker child), SecurityEvent 4625 / 4771 spray (>= 10 distinct accounts in a sliding 10 min, auth log);
HostKey through the identity map; AIA_Allowlist + Role scanner / management / dc excluded (ctx.netrecon_excluded). One alert per
burst here (the rule: arg_min per HostKey, Via over newly ingested rows). Not mirrored: ingestion slices, LLM-free.
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _framework import host_key, ts  # noqa: E402
import _kql  # noqa: E402
import _seq  # noqa: E402
import _sentinel as S  # noqa: E402


def _load(name):
    sp = importlib.util.spec_from_file_location("aia14s_" + name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


_S02 = _load("sentinel_AIA-02")

PLATFORM = "sentinel"
AIA = "AIA-14"
CONFIDENCE = "Medium"
VIA = ["edr", "fw", "auth"]
TABLES = ["DeviceProcessEvents", "DeviceNetworkEvents", "CommonSecurityLog", "SecurityEvent", "DeviceInfo"]
RULE_REF = "microsoft/sentinel/rules/AIA-14_ServerInternalRecon.yaml"
RULES = ["AIA-14"]
RULE_TEXT = [_kql.STEP_NETRECON_FN, _kql.STEP_NETRECON_CMD, '  | where Step == "NETRECON"', "| summarize arg_min(TimeGenerated, *) by HostKey, Via",
             '| extend AIA_ID = "AIA-14", Confidence = "Medium", AgentScore = tostring(20), AIA_Mode = Mode, BlockOK = false, AttackerIP = ""'] + \
    S.NET_RULE_TEXT


def detect(tables, ctx):
    res = _seq.identity_resolver(getattr(ctx, "inventory_names", ()),
                                 [r.get("DeviceName") for r in tables.get("DeviceInfo", [])])
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not _S02.worker_child(r):
            continue
        if _S02.signal_step(r) != "NETRECON":
            continue
        hk = host_key(r.get("DeviceName"))
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-14", ts(r.get("TimeGenerated")), hk, ctx, "NETRECON command: %s" % (
            (r.get("ProcessCommandLine") or "")[:110]), confidence="Medium", via="edr", rule="AIA-14", block_ok=False))
    for e in S.net_steps(tables, ctx, res, _seq.edr_ident):
        hk = host_key(e["host"])
        if S.suppressed(ctx, None, hk):
            continue
        out.append(S.alert("AIA-14", e["t"], hk, ctx, e["ev"], confidence="Medium", via=e["via"], rule="AIA-14",
                           block_ok=False))
    return out
