"""Defender XDR custom detection AIA-14 (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-14"): the server conducts internal
network / identity reconnaissance - the NETRECON step signal (design addition 2026-12-13; SPEC steps table). Medium, notify
only, never an IP block (the source is our own server).

Mirrors: (a) command form = the AIA-02 case() (defender_AIA-02.step_of) with Step == "NETRECON" under the worker lineage
(compiler / where-dotnet exclusions, host allowlist); (b) NetConn / NetBurst (_kql.device_conns + _seq.scan_bursts: >= 20
distinct internal IPs, >= 15 ports on one internal IP, or >= 30 LDAP connections from a child of the worker, sliding 5 min
per device); (c) Fails / Spray (_kql.identity_fails + _seq.spray_bursts: >= 10 distinct accounts, sliding 10 min per source
device). One alert per device and evidence source per newly eligible run (arg_min by DeviceId, Via); the emulation reports
each burst once. Not mirrored: the ingestion slice; the __AIA_INTERNAL_NET_n__ placeholders; device tags (ctx inventory roles).
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _framework import host_key, iso, ts, worker_context  # noqa: E402
import _kql  # noqa: E402
import _seq  # noqa: E402


def _load(name):
    sp = importlib.util.spec_from_file_location("aia14dep_" + name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


_D02 = _load("defender_AIA-02")

PLATFORM = "defender"
AIA = "AIA-14"
CONFIDENCE = "Medium"
VIA = ["edr", "auth"]
TABLES = ["DeviceProcessEvents", "DeviceNetworkEvents", "IdentityLogonEvents", "DeviceInfo"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-14)"
RULES = ["AIA-14"]
RULE_TEXT = [_kql.STEP_NETRECON_FN, _kql.STEP_NETRECON_CMD, '| where Step == "NETRECON"',
             '| where not(FileName =~ "where.exe" and ProcessCommandLine has "dotnet")',
             "| summarize arg_min(Timestamp, *) by DeviceId, Via"] + _kql.DEF_NET_TEXT
EMU_ONLY = {"thresholds": "_seq.NET_IPS / NET_PORTS / LDAP_BURST / SPRAY_ACCOUNTS and the 5 / 10-min windows = the rule's "
                          "'| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30', '| where Accounts >= 10' and T2 between lines (RULE_TEXT)"}


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not worker_context(r):
            continue
        fn = (r.get("FileName") or "").lower()
        if fn in _kql.COMPILERS or (fn == "where.exe" and "dotnet" in (r.get("ProcessCommandLine") or "").lower()):
            continue
        if _D02.step_of(r) != "NETRECON":
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):
            continue
        out.append({"Timestamp": iso(ts(r["Timestamp"])), "host": hk, "asset_class": ctx.asset_class(hk), "rule": "AIA-14",
                    "via": "edr", "step": "NETRECON", "block_ok": False, "DeviceId": r.get("DeviceId"),
                    "summary": "NETRECON command under %s: %s" % (r.get("InitiatingProcessFileName"),
                                                                  (r.get("ProcessCommandLine") or "")[:110])})
    ids = {host_key(r.get("DeviceName")): r.get("DeviceId") for r in tables.get("DeviceInfo", [])}
    ev = _seq.scan_bursts(_kql.device_conns(tables, ctx, lambda r: r.get("DeviceId")))
    ev += _seq.spray_bursts(_kql.identity_fails(tables, ctx, lambda r: ids.get(host_key(r.get("DeviceName")))))
    for e in ev:
        out.append({"Timestamp": iso(e["t"]), "host": e["host"], "asset_class": ctx.asset_class(e["host"]), "rule": "AIA-14",
                    "via": e["via"], "step": "NETRECON", "block_ok": False, "summary": e["ev"]})
    return out
