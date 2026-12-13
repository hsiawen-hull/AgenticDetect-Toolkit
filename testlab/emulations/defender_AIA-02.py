"""Defender XDR custom detection AIA-02 (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-02"): risky step under a web
worker - the STEP SIGNAL rule (2026-12-13, SPEC "High = sequence"; the old 3-stages-in-120 s High is superseded by
AIA-SEQ). Medium, one alert per worker-lineage process event whose ONE step (SPEC precedence, case() order) is VERIFY
(whoami / hostname), RECON, DOWNLOAD, PRIVESC, PERSIST or lineage IMPAIR.

Mirrors: the shared web-worker predicate (initiating process or its parent), the compiler / where-dotnet exclusions,
the case() step regexes verbatim (_kql.STEP_*), the step filter and the host allowlist. Not mirrored: NRT timing.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, iso, ts, worker_context, kql_regex  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-02)"
RULES = ["AIA-02"]
KEPT = ('| where Step in ("VERIFY", "RECON", "DOWNLOAD", "PRIVESC", "PERSIST", "IMPAIR") or (Step == "KEY" and not(Cmd '
        'matches regex @"' + _kql.STEP_KEY_READ + '"))')
# review 10: the KEY case is never a literal (KEY_LITERAL); a KEY SEARCH (targeted .config element search) is this
# rule's alert-only KEY signal, a KEY READ is AIA-03's
KEYCASE = 'case(Cmd matches regex @"' + _kql.STEP_KEY + '" and not(Cmd matches regex @"' + _kql.KEY_LITERAL + '"), "KEY",'
COMP = '| where FileName !in~ ("vbc.exe", "csc.exe", "conhost.exe", "cvtres.exe", "VBCSCompiler.exe", "WerFault.exe")'
ALLOW = '| where tolower(tostring(split(DeviceName, ".")[0])) !in ("__aia_allow_host_1__", "__aia_allow_host_2__")'
RULE_TEXT = [_kql.STEP_KEY, _kql.STEP_PRIVESC, _kql.STEP_PRIVESC_FN, _kql.SPERSIST, _kql.STEP_IMPAIR_CMD, _kql.SDL,
             _kql.STEP_NETRECON_FN, _kql.STEP_NETRECON_CMD, 'Cmd matches regex @"' + _kql.STEP_NETRECON_CMD + '", "NETRECON",', _kql.STEP_RECON_FN, _kql.STEP_RECON_CMD, _kql.STEP_VERIFY_FN,
             _kql.STEP_VERIFY_CMD, KEPT, KEYCASE, COMP, ALLOW,
             '| where not(FileName =~ "where.exe" and ProcessCommandLine has "dotnet")']
STEPS_KEPT = ("VERIFY", "RECON", "DOWNLOAD", "PRIVESC", "PERSIST", "IMPAIR")
def cmd_l(r):
    return (r.get("ProcessCommandLine") or "").lower()


EMU_ONLY = {"STEPS_KEPT": "the KEPT step filter line (RULE_TEXT) as a tuple"}
_RV = kql_regex(_kql.STEP_VERIFY_CMD)


def step_of(r):
    """case() order of the rule: no MARKER, no page destination (those are AIA-01 / AIA-04b)."""
    cmd, fn = (r.get("ProcessCommandLine") or "").lower(), (r.get("FileName") or "").lower()
    m = _kql._SRX
    for name, hit in (("KEY", m["key"].search(cmd) and not m["key_lit"].search(cmd)),
                      ("PRIVESC", m["privesc"].search(cmd) or m["privesc_fn"].search(fn)),
                      ("PERSIST", m["persist"].search(cmd)), ("IMPAIR", m["impair"].search(cmd)),
                      ("DOWNLOAD", m["dl"].search(cmd)),
                      ("NETRECON", m["netrecon_fn"].search(fn) or m["netrecon"].search(cmd)),   # 2026-12-13: AIA-14's signal
                      ("RECON", m["recon_fn"].search(fn) or m["recon"].search(cmd)),
                      ("VERIFY", m["verify_fn"].search(fn) or _RV.search(cmd))):
        if hit:
            return name
    return None


def detect(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not worker_context(r):
            continue
        fn = (r.get("FileName") or "").lower()
        if fn in _kql.COMPILERS or (fn == "where.exe" and "dotnet" in (r.get("ProcessCommandLine") or "").lower()):
            continue
        st = step_of(r)
        if st not in STEPS_KEPT and not (st == "KEY" and not _kql._SRX["key_read"].search(cmd_l(r))):
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):
            continue
        out.append({"Timestamp": iso(ts(r["Timestamp"])), "host": hk, "asset_class": ctx.asset_class(hk),
                    "DeviceId": r.get("DeviceId"), "rule": "AIA-02", "via": "edr", "step": st,
                    "summary": "%s step under %s: %s" % (st, r.get("InitiatingProcessFileName"),
                                                         (r.get("ProcessCommandLine") or "")[:110])})
    return out
