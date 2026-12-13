"""Defender XDR custom detection AIA-06 (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-06"): defence impairment
within 30 min of web exploitation.

review 2: anchors are ENDPOINT evidence of High confidence only (AIA-01..04 [High]; Defender for Endpoint web-shell
alerts with ServiceSource MDE); the service branch needs unsigned evidence (DeviceFileCertificateInfo IsSigned false).

Anchors (let Anchors = AlertEvidence ...): AlertEvidence rows whose Title matches ^AIA-0[1-5] or has "web shell" /
"webshell". In the lab the AIA-01..05 custom detections have not written AlertEvidence, so the anchors are the alerts
of the Defender AIA-01..05 emulations (titles "AIA-0n ...", as the rule headers require) PLUS any AlertEvidence row in
the data that matches the Title clause. Impair = union of the four branches verbatim: tamper command or EDR-killer
binary (DeviceProcessEvents), DriverLoad from temp/ProgramData or a known-vulnerable / killer driver name,
ServiceInstalled from temp/ProgramData, TamperingAttempt. Join: per scheduled run (every 1 h, 4 h lookback), EVERY
anchor row is joined (review 1; was min(anchor) per device, which missed a second exploitation hours later),
impair between AnchorTime .. AnchorTime + 30m (_kql.any_anchor_runs).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, kql_regex, ts, iso, run_platform  # noqa: E402
import _kql  # noqa: E402

PLATFORM = "defender"
AIA = "AIA-06"
CONFIDENCE = "Medium"     # 2026-12-13: IMPAIR step signal (High only through AIA-SEQ)
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceEvents", "AlertEvidence"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-06)"
RULES = ['AIA-06']
TAMPER = r'(?i)(set-mppreference\b.*-disable|add-mppreference\b.*-exclusion|disablerealtimemonitoring|disableantispyware|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot|wdnissvc|mssense)|fltmc(\.exe)?\s+unload|net\s+stop\s+(windefend|sense)|uninstall-windowsfeature\b.*defender|mpcmdrun(\.exe)?\b.*-removedefinitions)'
KILLER = r'(?i)^(edrsandblast|backstab|aukill|terminator|realblindingedr|edrkillshifter|killav|blackout|ghostdriver|spyboy|poortry|stonestop|edrsilencer)[^\\/]*\.(exe|dll|sys)$'
TEMPDIR = r'(?i)(\\windows\\temp\\|\\appdata\\local\\temp\\|\\programdata\\|\\users\\public\\|/tmp/|/var/tmp/|/dev/shm/)'
VULNDRV = r'(?i)^(rtcore64|gmer64|aswarpot|zam64|zamguard64|iqvw64e|dbutil_2_3|truesight|wsftprm|procexp152|kprocesshacker|viragt64|mhyprot2)\.sys$'
ANCHOR = r'^AIA-0[1-4][ab]?\s+\[Class[A-EX]\]\[(High|Medium)\]'
ENDPOINT_IDS = {"AIA-01", "AIA-02", "AIA-03", "AIA-04"}     # Defender's endpoint rules (no web views on Defender)
NATIVE_CATS = ("execution", "persistence")
ANCHOR_CONFS = ("High", "Medium")
RPOSSIBLE = kql_regex(r"(?i)^\s*(possible|potential)\b")
EMU_ONLY = {"ANCHOR_CONFS": "the [(High|Medium)] confidence token of the ANCHOR title regex (RULE_TEXT), applied to the emulated alerts' confidence",
            "ENDPOINT_IDS": "the emulated Defender rules whose alerts stand in for AlertEvidence titles matched by the ANCHOR regex ^AIA-0[1-4][ab]? (RULE_TEXT)",
            "NATIVE_CATS": "Category in~ (\"Execution\", \"Persistence\") (RULE_TEXT) compared lower-case; the lab writes Categories as a JSON list"}
RULE_TEXT = [TAMPER, KILLER, TEMPDIR, VULNDRV,
             r'| where Title matches regex @"^AIA-0[1-4][ab]?\s+\[Class[A-EX]\]\[(High|Medium)\]"',
             r'| extend AnchorConf = extract(@"\]\[(High|Medium)\]", 1, AnchorTitle), AnchorProv = strcat("aia-step | ", AnchorTitle)),',
             # review 6: the native web-shell anchor only as High-severity execution / persistence evidence (AlertInfo)
             '| where ServiceSource =~ "Microsoft Defender for Endpoint" and Severity =~ "High" and Category in~ ("Execution", "Persistence")',
             r'| where Title has_any ("web shell", "webshell") and not(Title matches regex @"(?i)^\s*(possible|potential)\b")',
             '| join kind=inner NativeHigh on AlertId',
             'AnchorProvenance = make_set(AnchorProv, 5), AnchorConfidence = make_set(AnchorConf, 2)',
             "| where SHA1 in ((Unsigned | project SHA1))", "| where Signed == 0;",
             "| where Timestamp between (AnchorTime .. AnchorTime + 30m)",
             "| distinct AnchorTime = Timestamp, AnchorTitle = Title, DeviceId"]
RT, RK, RD, RV, RA = (kql_regex(x) for x in (TAMPER, KILLER, TEMPDIR, VULNDRV, ANCHOR))


def anchors(tables, ctx, platform=PLATFORM):
    """review 2: only ENDPOINT anchors of High confidence (Defender AIA-01..04 alerts at High; Defender for
    Endpoint's own web-shell alerts). The emulated Defender alerts stand in for AlertEvidence titles
    'AIA-0n [ClassX][High] ...'."""
    by_host = {}
    for a in run_platform(platform, tables, ctx, only=ENDPOINT_IDS):
        # 2026-12-13: any step signal of the device anchors (AIA-01..04 at Medium or High), endpoint evidence only
        if a["AIA"] in ENDPOINT_IDS and a.get("confidence") in ANCHOR_CONFS and a.get("via", "edr") == "edr":
            by_host.setdefault(a["host"], []).append((ts(a["Timestamp"]), a["AIA"]))
    for r in tables.get("AlertEvidence", []):
        title = r.get("Title") or ""
        if RA.search(title):
            by_host.setdefault(host_key(r.get("DeviceName")), []).append((ts(r.get("Timestamp")), "aia-endpoint | " + title[:40]))
        elif native_high(r):
            by_host.setdefault(host_key(r.get("DeviceName")), []).append(
                (ts(r.get("Timestamp")), "mde-native | High | %s | %s" % (r.get("AlertId"), title[:40])))
    return by_host


def native_high(r):
    """review 6: Defender for Endpoint's own web-shell alert anchors only as High-severity execution / persistence
    evidence (AlertInfo Severity / Category, joined on AlertId; the lab's AlertEvidence rows carry both columns), never a
    'Possible ...' / 'Potential ...' title. A low-confidence web-shell alert no longer makes AIA-06 High."""
    title = r.get("Title") or ""
    if not ("web shell" in title.lower() or "webshell" in title.lower()):
        return False
    if (r.get("ServiceSource") or "").lower() != "microsoft defender for endpoint" or RPOSSIBLE.search(title):
        return False
    if (r.get("Severity") or "").lower() != "high":
        return False
    try:
        cats = [str(c).lower() for c in json.loads(r.get("Categories") or "[]")]
    except (TypeError, ValueError):
        cats = [str(r.get("Categories") or "").lower()]
    return any(c in NATIVE_CATS for c in cats)


def impair_rows(tables):
    unsigned = {}
    for c in tables.get("DeviceFileCertificateInfo", []):
        unsigned[c.get("SHA1")] = min(unsigned.get(c.get("SHA1"), 1), 1 if str(c.get("IsSigned")).lower() in ("true", "1") else 0)
    unsigned = {k for k, v in unsigned.items() if v == 0}
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if RT.search(r.get("ProcessCommandLine") or "") or RK.search(r.get("FileName") or ""):
            kind = "edr-killer-binary" if RK.search(r.get("FileName") or "") else "tamper-command"
            out.append((r, kind, r.get("ProcessCommandLine") or ""))
    for r in tables.get("DeviceEvents", []):
        at, fp, fn = r.get("ActionType"), r.get("FolderPath") or "", r.get("FileName") or ""
        if at == "DriverLoad" and (RD.search(fp) or RV.search(fn) or RK.search(fn)):
            out.append((r, "driver-load", fp + " " + fn))
        elif at == "ServiceInstalled" and RD.search(fp) and (r.get("SHA1") or "") in unsigned:
            # review 2: unsigned evidence required (DeviceFileCertificateInfo IsSigned == false); the lab generates no
            # certificate table, so this branch cannot fire here - the other branches carry the lab's AIA-06 scenarios
            out.append((r, "unsigned-service-from-temp-or-programdata", fp + " " + fn))
        elif at == "TamperingAttempt":
            out.append((r, "tampering-attempt", str(r.get("AdditionalFields"))))
    return out


def detect(tables, ctx):
    out = []
    anc = anchors(tables, ctx)
    for r, kind, detail in impair_rows(tables):
        hk = host_key(r.get("DeviceName"))
        t = ts(r.get("Timestamp"))
        a0 = _kql.any_anchor_runs(t, [a for a, _ in anc.get(hk, [])], 3600, 4 * 3600, 1800)
        if a0 is None:
            continue
        out.append(_kql.alert(r, "Timestamp", hk, ctx, "%s %.0f s after a step-signal anchor: %s" % (
            kind, t - a0, detail[:100]), confidence="Medium", via="edr", kind=kind, rule="AIA-06", step="IMPAIR"))
    return out
