"""Worked example 1: AIA-01 marker-token command under a web worker, over Defender XDR DeviceProcessEvents.

Emulates the `where` clauses of the Defender custom detection AIA-01 (microsoft/defender/aia_custom_detections.kql, "---- RULE
AIA-01"); the Sentinel copy (microsoft/sentinel/rules/AIA-01_MarkerTokenUnderWebWorker.yaml) is sentinel_AIA-01.py. Watchlist lookups are replaced by ctx (asset class, allowlist).
KQL `matches regex` is RE2; the patterns below use only constructs Python `re` treats the same way.
Approximations: `in~` -> lower-case compare; `has` -> case-insensitive substring (KQL `has` is term-based).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import worker_context, host_key  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-01"
CONFIDENCE = "Medium"     # 2026-12-13: VERIFY step signal (High only through AIA-SEQ)
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_TEXT = ['| where tolower(tostring(split(DeviceName, ".")[0])) !in ("__aia_allow_host_1__", "__aia_allow_host_2__")']   # host allowlist (review 1 parity)
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-01)"
RULES = ['AIA-01']

# Revised 2026-12-12 (integration pass): the cross-platform AIA-01 MARKER pattern, verbatim from the Sentinel/Defender
# rule (KQL verbatim "" -> "). Only sentinel-like tokens count; the old generic echo-sandwich clause fired on bn11.
# ../aia01_marker_check.py checks this copy and every platform copy against the same attack/benign vectors.
MARKER = re.compile(r"""\b([Ee][Cc][Hh][Oo]|[Ww][Rr][Ii][Tt][Ee]-([Oo][Uu][Tt][Pp][Uu][Tt]|[Hh][Oo][Ss][Tt]))\s+["']?([A-Z0-9_][A-Z0-9_-]{3,}(-END|_END|:OK|:FAIL)|[A-Za-z0-9_-]*END-[0-9A-Fa-f]{4,}|ENDNMSS|[Nn][Ee][Mm][Ee][Ss][Ii][Ii][Ss][A-Za-z0-9_:-]*|__[A-Z0-9_]{3,}_(DONE|END|START|BEGIN)__|([0-9A-Fa-f]{2,}([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]*|[0-9A-Fa-f]([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]+|([0-9][A-Fa-f]|[A-Fa-f][0-9])[0-9A-Fa-f]{2,}))["']?\s*([&;|"')]|$)|[Ww][Hh][Oo][Aa][Mm][Ii]\s*&\s*[Ee][Cc][Hh][Oo]\s+\S*\s*&\s*[Ss][Ee][Tt]\s+/[Aa]""")
# review 6: the marker regex is drift-checked inside the AIA-01 rule body as written there (KQL "" quotes)
RULE_TEXT = RULE_TEXT + [MARKER.pattern.replace('"', '""'), _kql.ABOVE_VERIFY]


def marker_hit(cmd):
    m = MARKER.search(cmd)
    return m.group(0)[:40] if m else None


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not worker_context(r):
            continue
        cmd = r.get("ProcessCommandLine") or ""
        hit = marker_hit(cmd)
        if not hit or _kql.above_verify(r):     # review 9: SPEC precedence (ABOVE_VERIFY)
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):
            continue
        out.append({"Timestamp": r["Timestamp"], "host": hk, "asset_class": ctx.asset_class(hk),
                    "step": "VERIFY", "rule": "AIA-01", "via": "edr",
                    "summary": "marker-token command under %s: %s" % (r.get("InitiatingProcessFileName"), cmd[:120]),
                    "evidence": {"pattern": hit, "ReportId": r.get("ReportId")}})
    return out
