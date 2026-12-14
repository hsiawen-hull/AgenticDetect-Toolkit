"""Sentinel scheduled rule AIA-11 / AIA-11o (microsoft/sentinel/rules/AIA-11_KnownAgenticInfrastructure.yaml, hourly): a listed
agentic-infrastructure IP in CommonSecurityLog (source or destination), W3CIISLog (cIP) or DeviceNetworkEvents
(RemoteIP, "::ffff:" prefix stripped since the 2026-12-12 fix).

Mirrors: TI = ARTEX_AI / NemesIIS_IOC / AIA_TI watchlists -> ctx.ti; per-branch Direction (CEF: inbound when the TI IP
is the source; IIS: inbound; MDE: inbound only for InboundConnectionAccepted); summarize per (TI IP, TargetHost,
Direction); AllowNets on the TI IP, AllowHosts; class by host then TargetIP; Outbound = Direction == "outbound" and
a POSITIVE A-D watchlist class (review 1; untagged is not a server) -> AIA-11o (Medium), else AIA-11 (Low). Both count as AIA-11 in the matrix.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, ts  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-11"
EMITS = ["AIA-11", "AIA-11o"]   # titles "AIA-11o" for the server-outbound branch
RULES = ["AIA-11", "AIA-11o"]
CONFIDENCE = "Low"
VIA = ["fw", "web", "edr"]
TABLES = ["CommonSecurityLog", "W3CIISLog", "DeviceNetworkEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-11_KnownAgenticInfrastructure.yaml"
RULE_TEXT = S.BLOCK_RULE_TEXT + ['                     and Outbound\n  | extend AttackerIP = iff(BlockOK, SrcIP, "")', '| extend RemoteIP = iff(RemoteIP startswith "::ffff:", substring(RemoteIP, 7), RemoteIP), LocalIP = iff(LocalIP startswith "::ffff:", substring(LocalIP, 7), LocalIP)', '| extend Outbound = Direction == "outbound" and array_length(set_intersect(AllClasses, dynamic(["A", "B", "C", "D"]))) > 0',
             'Direction = iff(ActionType == "InboundConnectionAccepted", "inbound", "outbound")']


def v4(ip):
    """iff(RemoteIP startswith "::ffff:", substring(RemoteIP, 7), RemoteIP) - added to the rule 2026-12-12."""
    ip = ip or ""
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def detect(tables, ctx):
    ev = []
    for r in tables.get("CommonSecurityLog", []):
        s, d = r.get("SourceIP"), r.get("DestinationIP")
        if not (ctx.is_ti(s) or ctx.is_ti(d)):
            continue
        inb = ctx.is_ti(s)
        ev.append((ts(r.get("TimeGenerated")), s if inb else d, "inbound" if inb else "outbound", d if inb else s,
                   (r.get("DestinationHostName") if inb else r.get("SourceHostName")) or "", "CEF"))
    for r in S.iis(tables):
        if ctx.is_ti(r.get("cIP")):
            ev.append((r["_t"], r.get("cIP"), "inbound", r.get("sIP"), r.get("Computer") or "", "W3CIISLog"))
    for r in tables.get("DeviceNetworkEvents", []):
        if ctx.is_ti(v4(r.get("RemoteIP"))):
            ev.append((ts(r.get("TimeGenerated")), v4(r.get("RemoteIP")),
                       "inbound" if r.get("ActionType") == "InboundConnectionAccepted" else "outbound", v4(r.get("LocalIP")),
                       r.get("DeviceName") or "", "DeviceNetworkEvents"))
    groups = {}
    for t, ti, d, tip, host, src in ev:
        groups.setdefault((ti, host, d), []).append((t, tip, src))
    out = []
    for (ti, host, d), xs in groups.items():
        hk = host_key(host)
        if S.suppressed(ctx, ti, hk):
            continue
        tip = sorted({x[1] for x in xs if x[1]})   # review 4: every target IP of the group
        # review 1: positive watchlist class only (no untagged = B default); review 2: any A-D membership of the
        # host or its IP (aliases resolved; a conflict is still a server)
        outbound = d == "outbound" and bool((ctx.asset_classes(hk or "") | set().union(*[ctx.asset_classes(x) for x in tip])) & set("ABCD"))
        out.append(S.alert("AIA-11o" if outbound else "AIA-11", max(x[0] for x in xs), hk, ctx, "%s %s %s (%d events, %s)" % (
            "server->listed" if outbound else "listed IP", ti, d, len(xs), ",".join(sorted({x[2] for x in xs}))),
            src_ip=ti, target_ip=tip, confidence="Medium" if outbound else "Low", attacker_ip=ti,
            direction="outbound" if outbound else "inbound",
            # review 3: inbound AIA-11 (Low) is never blockable; AIA-11o needs the same validation as a web attacker
            block_ok=outbound and S.block_ok(ctx, ti, S.klass(ctx, hk, tip))))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("web")
ALERT_FILTER = S.pilot_ok
