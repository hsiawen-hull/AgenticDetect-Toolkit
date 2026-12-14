"""2026-12-13: IMPAIR step signal, always Medium, anchored on any step signal of the host.
Sentinel scheduled rule AIA-06 (microsoft/sentinel/rules/AIA-06_DefenceImpairmentAfterWebExploit.yaml, every 10 min over
2 h): defence impairment within 30 min of an AIA-01..05 alert on the same host.

Anchors = SecurityAlert rows with AlertName ^AIA-0[1-5][a-z]?\\b and their Host entity: in the lab these are the
alerts of the Sentinel AIA-01..05 emulations (titles "AIA-0n" / "AIA-03w", host = HostKey). StartTime = alert time.
Impair = the four union branches verbatim (tamper command / EDR-killer binary; DriverLoad from temp/ProgramData or a
vulnerable / killer driver; ServiceInstalled from temp/ProgramData or a killer ServiceName; TamperingAttempt or an
AntivirusDetection whose ThreatName names an EDR killer). Join on HostKey, every anchor row (no min()), ImpairTime
between AnchorTime .. AnchorTime + 30m; one alert per device.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, ts, run_platform  # noqa: E402
import _kql  # noqa: E402
import _sentinel as S  # noqa: E402

PLATFORM = "sentinel"
AIA = "AIA-06"
CONFIDENCE = "Medium"     # 2026-12-13: IMPAIR step signal (SPEC "High = sequence")
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceEvents"]
RULE_REF = "microsoft/sentinel/rules/AIA-06_DefenceImpairmentAfterWebExploit.yaml"
RULES = ['AIA-06']
TAMPER = r'(?i)(set-mppreference\b.*-disable|add-mppreference\b.*-exclusion|disablerealtimemonitoring|disableantispyware|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot|wdnissvc|mssense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(windefend|sense)|uninstall-windowsfeature\b.*defender|mpcmdrun(\.exe)?\b.*-removedefinitions)'
KILLER = r'(?i)^(edrsandblast|backstab|aukill|terminator|realblindingedr|edrkillshifter|killav|blackout|ghostdriver|spyboy|poortry|stonestop|edrsilencer)[^\\/]*\.(exe|dll|sys)$'
TEMPDIR = r'(?i)(\\windows\\temp\\|\\appdata\\local\\temp\\|\\programdata\\|\\users\\public\\|/tmp/|/var/tmp/|/dev/shm/)'
VULNDRV = r'(?i)^(rtcore64|gmer64|aswarpot|zam64|zamguard64|iqvw64e|dbutil_2_3|truesight|wsftprm|procexp152|kprocesshacker|viragt64|mhyprot2)\.sys$'
AVKILL = r'(?i)(edrkill|killav|terminator|backstab|aukill|blackout|sandblast|poortry)'
ANCHOR = r'^AIA-0[1-5][a-z]?\b'
RULE_TEXT = [TAMPER, KILLER, TEMPDIR, VULNDRV, AVKILL, ANCHOR, "| where ImpairTime between (AnchorTime .. AnchorTime + 30m)",
             '| extend AnchorSource = iff(AnchorId in ("AIA-03w", "AIA-05"), "web", "edr")',
             'EndpointAnchors = countif(AnchorSource == "edr"),',
             '| extend Confidence = "Medium", Step = "IMPAIR", EvidenceSource = iff(EndpointAnchors > 0, "edr", "web")',
             "and SHA1 in ((Unsigned | project SHA1))"]
WEB_ANCHORS = ("AIA-03w", "AIA-05")
RT, RK, RD, RV, RAV, RA = (kql_regex(x) for x in (TAMPER, KILLER, TEMPDIR, VULNDRV, AVKILL, ANCHOR))


def impair_events(tables):
    """The four Impair union branches (verbatim predicates); reused by AIA-SEQ (host-scoped IMPAIR)."""
    unsigned = {}
    for c in tables.get("DeviceFileCertificateInfo", []):
        unsigned[c.get("SHA1")] = min(unsigned.get(c.get("SHA1"), 1), 1 if str(c.get("IsSigned")).lower() in ("true", "1") else 0)
    unsigned = {k for k, v in unsigned.items() if v == 0}
    imp = []
    for r in tables.get("DeviceProcessEvents", []):
        if RT.search(r.get("ProcessCommandLine") or "") or RK.search(r.get("FileName") or ""):
            imp.append((r, "tamper-command-or-edr-killer", r.get("ProcessCommandLine") or ""))
    for r in tables.get("DeviceEvents", []):
        at, fp, fn, add = r.get("ActionType"), r.get("FolderPath") or "", r.get("FileName") or "", _kql.additional(r)
        if at == "DriverLoad" and (RD.search(fp) or RV.search(fn) or RK.search(fn)):
            imp.append((r, "driver-load", fp + " " + fn))
        elif at == "ServiceInstalled" and ((RD.search(fp) and (r.get("SHA1") or "") in unsigned) or
                                            RK.search(str(add.get("ServiceName") or ""))):
            # review 2: unsigned evidence required (the lab has no certificate table: only the EDR-killer name fires)
            imp.append((r, "unsigned-service-from-temp-or-programdata-or-edr-killer", fp + " " + fn))
        elif at == "TamperingAttempt" or (at == "AntivirusDetection" and RAV.search(str(add.get("ThreatName") or ""))):
            imp.append((r, at, str(add)[:80]))
    return imp


def detect(tables, ctx):
    anchors = {}
    for a in run_platform(PLATFORM, tables, ctx, only={"AIA-01", "AIA-02", "AIA-03", "AIA-04", "AIA-05"}):
        if RA.search(a.get("title") or a["AIA"]):
            src = "web" if a["AIA"] in WEB_ANCHORS else "edr"
            anchors.setdefault(a["host"], []).append((ts(a["Timestamp"]), a["AIA"], a.get("confidence", "High"), src))
    imp = impair_events(tables)
    by_dev = {}
    for r, kind, detail in imp:
        hk = host_key(r.get("DeviceName"))
        t = ts(r.get("TimeGenerated"))
        hit = [a for a in anchors.get(hk, []) if a[0] <= t <= a[0] + 1800]
        if hit:
            by_dev.setdefault(hk, []).append((t, kind, detail, hit))
    out = []
    for hk, items in by_dev.items():
        if S.suppressed(ctx, None, hk):
            continue
        anc = {a for it in items for a in it[3]}
        endpoint = any(a[3] == "edr" for a in anc)      # 2026-12-13: any anchor confidence; always Medium (IMPAIR step)
        conf = "Medium"
        out.append(S.alert("AIA-06", min(it[0] for it in items), hk, ctx, "%s impairment after anchors %s: %s" % (
            conf, ",".join(sorted("%s:%s:%s" % (a[1], a[2], a[3]) for a in anc)), ", ".join(sorted({it[1] for it in items}))),
            confidence=conf, via="edr" if endpoint else "web", step="IMPAIR"))
    return out


# v0.1.2-test (easy import): the AIA_AssetClass Pilot scope, applied to the final alerts (production: the PilotSet line
# right before the title, after all correlation)
RULE_TEXT = RULE_TEXT + S.pilot_text("endpoint")
ALERT_FILTER = S.pilot_ok
