"""Defender XDR custom detection AIA-11o (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-11o"): a server opens
a connection TO a listed agentic-infrastructure IP = Medium.

Mirrors: RemoteIP (IPv4-mapped "::ffff:" prefix stripped, rule fix 2026-12-12) in TI (ctx.ti); ActionType in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed",
"ConnectionRequest"). review 1: POSITIVE server class required - the DeviceInfo join keeps devices whose
MachineGroup or manual tag is AIA-Class(-)A..D (an untagged / ungrouped device is not a server; it stays AIA-11 Low).
Matrix ID AIA-11o.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-11o"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceNetworkEvents", "DeviceInfo"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-11o)"
RULES = ['AIA-11o']
OUTBOUND = ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed", "ConnectionRequest")
POSGROUP = r'(?i)^AIA-Class-?[ABCD]$'
POSTAG = r'(?i)AIA-Class-?[ABCD]\b'
RULE_TEXT = ['| where MachineGroup matches regex @"%s" or tostring(DeviceManualTags) matches regex @"%s"' % (POSGROUP, POSTAG), '| extend RemoteIP = iff(RemoteIP startswith "::ffff:", substring(RemoteIP, 7), RemoteIP)', '| where ActionType in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed", "ConnectionRequest")']


def v4(ip):
    """iff(RemoteIP startswith "::ffff:", substring(RemoteIP, 7), RemoteIP) - added to the rule 2026-12-12."""
    ip = ip or ""
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def positive_servers(tables):
    import re
    last = {}
    for r in tables.get("DeviceInfo", []):
        last[r.get("DeviceId")] = r
    return {d for d, r in last.items() if re.search(POSGROUP, r.get("MachineGroup") or "")
            or re.search(POSTAG, str(r.get("DeviceManualTags") or ""))}


def detect(tables, ctx):
    out = []
    servers = positive_servers(tables)
    for r in tables.get("DeviceNetworkEvents", []):
        if not ctx.is_ti(v4(r.get("RemoteIP"))) or r.get("ActionType") not in OUTBOUND:
            continue
        hk = host_key(r.get("DeviceName"))
        if r.get("DeviceId") not in servers:
            continue
        out.append(_kql.alert(r, "Timestamp", hk, ctx, "server %s -> listed IP %s:%s by %s" % (
            hk, v4(r.get("RemoteIP")), r.get("RemotePort"), r.get("InitiatingProcessFileName")),
            dst_ip=v4(r.get("RemoteIP")), title="AIA-11o", confidence="Medium"))
    return out
