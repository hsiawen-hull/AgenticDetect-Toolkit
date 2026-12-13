"""Defender XDR custom detection AIA-11 (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-11"): a listed
agentic-infrastructure IP seen by a device, NOT device-initiated (inbound accepted, listening, other) = Low.

Mirrors: RemoteIP (IPv4-mapped "::ffff:" prefix stripped, rule fix 2026-12-12) in TI (watchlists ARTEX_AI / NemesIIS_IOC / AIA_TI -> ctx.ti); ActionType !in
("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed", "ConnectionRequest"); Direction inbound/other.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-11"
CONFIDENCE = "Low"
VIA = ["edr"]
TABLES = ["DeviceNetworkEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-11)"
RULES = ['AIA-11']
OUTBOUND = ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed", "ConnectionRequest")
RULE_TEXT = ['| extend RemoteIP = iff(RemoteIP startswith "::ffff:", substring(RemoteIP, 7), RemoteIP)', '| where ActionType !in ("ConnectionSuccess", "ConnectionAttempt", "ConnectionFailed", "ConnectionRequest")']


def v4(ip):
    """iff(RemoteIP startswith "::ffff:", substring(RemoteIP, 7), RemoteIP) - added to the rule 2026-12-12."""
    ip = ip or ""
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceNetworkEvents", []):
        if not ctx.is_ti(v4(r.get("RemoteIP"))) or r.get("ActionType") in OUTBOUND:
            continue
        hk = host_key(r.get("DeviceName"))
        d = "inbound" if r.get("ActionType") == "InboundConnectionAccepted" else "other"
        out.append(_kql.alert(r, "Timestamp", hk, ctx, "listed IP %s (%s, %s)" % (v4(r.get("RemoteIP")), d,
                                                                                  r.get("ActionType")),
                              src_ip=v4(r.get("RemoteIP")), title="AIA-11"))
    return out
