"""Defender XDR custom detection AIA-SEQ (microsoft/defender/aia_custom_detections.kql, "---- RULE AIA-SEQ"): >= 3 DISTINCT risky
steps on one device inside a sliding 60 min (design decision 2026-12-13, was 30; SPEC "High = sequence (2026-12-13)"). Hourly, union + self-join.

Mirrors the rule body:
  ProcSteps  worker-lineage DeviceProcessEvents (compiler / where-dotnet exclusions, host allowlist), ONE step per event by
             the case() order (KEY > PRIVESC > PERSIST > IMPAIR > DOWNLOAD > DECODE > WRITE > RECON > VERIFY): the _kql.STEP_*
             regexes, PageDest = the AIA-04b branches + parsed page destination + deployment exclusions (DECODE when the
             line carries a decode verb, else WRITE), MARKER for VERIFY;
  FileSteps  the AIA-04a page-write predicate (same literals as defender_AIA-04.py) = WRITE, minus writers whose own command
             line decodes or downloads (that action is its DECODE / DOWNLOAD step), PageSHA1 = the page's SHA1;
  Anchored   the AIA-06 impairment predicate (same literals as defender_AIA-06.py, host-scoped) = IMPAIR only when a
             non-IMPAIR step of the device lies in the 30 min before it (_seq.ANCHOR: AIA-06's own
             anchor window, not the sequence window);
  window     self-join T2 between (Timestamp - 60m .. Timestamp), dcount(Step) >= 3 (_seq.sequence_alerts, _seq.WINDOW);
             hourly, 4h lookback = the full 60-min window for every event of the last 3 h.
review 9: once per device per ROLLING 60 min (no fixed buckets): the rule reports only newly eligible window ends
(ingestion_time) and suppresses ends within 60 min after the device's last AIA-SEQ alert = _seq's rolling dedupe; host
identity = DeviceId (never a short name); the host IMPAIR branch drops process events ProcSteps classified (ReportId); file
events are classified by the writer's command line (writer_above). Ingestion time is not modelled (one lookback).
Defender has no web log: EDR steps only (an all-EDR sequence; the >= 1 EDR step condition always holds).
"""
import importlib.util
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, ts, iso, worker_context, WEB_WORKERS, cms_folder_excluded as _framework_cms  # noqa: E402
import _kql  # noqa: E402
import _seq  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    sp = importlib.util.spec_from_file_location("aia_seqdep_" + name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


_B = _load("defender_AIA-04b")      # AIA-04b branches + parsed destination (PageDest)
_A = _load("defender_AIA-04")       # AIA-04a page-write predicate (FileSteps)
_I = _load("defender_AIA-06")       # AIA-06 impairment predicate (HostImpair)

PLATFORM = "defender"
AIA = "AIA-SEQ"
CONFIDENCE = "High"
VIA = ["edr", "auth"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents", "DeviceEvents", "DeviceNetworkEvents", "IdentityLogonEvents", "DeviceInfo"]
RULE_REF = "microsoft/defender/aia_custom_detections.kql (RULE AIA-SEQ)"
RULES = ["AIA-SEQ"]
RULE_TEXT = ['case(Cmd matches regex @"' + _kql.STEP_KEY + '" and not(Cmd matches regex @"' + _kql.KEY_LITERAL + '"), "KEY",',
             _kql.STEP_KEY, _kql.STEP_PRIVESC, _kql.STEP_PRIVESC_FN, _kql.SPERSIST, _kql.STEP_IMPAIR_CMD, _kql.SDL,
             _kql.STEP_DECODE_VERB, _kql.STEP_NETRECON_FN, _kql.STEP_NETRECON_CMD, _kql.STEP_RECON_FN, _kql.STEP_RECON_CMD, _kql.STEP_VERIFY_FN, _kql.STEP_VERIFY_CMD,
             _kql.MARKER,
             '        PageDest and Cmd matches regex @"' + _kql.STEP_DECODE_VERB + '", "DECODE",',
             '        PageDest, "WRITE",',
             _B.CERTUTIL, _B.DECODE, _B.WRITE, _B.DEST, _B.DEPLOY.split("| where ", 1)[1],
             _A.ACTIONS, _A.EXT_LINE, _A.TEMP_LINE, _A.JWORK_LINE, _A.WRITERS_LINE, _A.WRITER_PARENT, _A.WRITER_ROOT,
             _A.WEBROOT_ONLY, _A.CMS_KEY, _A.CMS_LINE,
             '| where not(tolower(InitiatingProcessCommandLine) matches regex @"' + _kql.STEP_DECODE_VERB +
             '" or tolower(InitiatingProcessCommandLine) matches regex @"' + _kql.SDL + '")',
             _I.TAMPER, _I.KILLER, _I.TEMPDIR, _I.VULNDRV, "| where SHA1 in ((Unsigned | project SHA1))",
             '| join kind=inner (Base | where Step != "IMPAIR" | project DeviceId, AnchorTime = Timestamp) on DeviceId',
             "| where AnchorTime between ((Timestamp - 30m) .. Timestamp)",
             "| where T2 between ((Timestamp - 60m) .. Timestamp)",
             "| summarize StepCount = dcount(S2), Steps = make_set(S2), FirstStepTime = min(T2), PageSHA1 = take_anyif(P2, isnotempty(P2)),",
             "| where StepCount >= 3", "| where EdrSteps >= 1",
             '        Fn matches regex @"' + _kql.STEP_NETRECON_FN + '" or Cmd matches regex @"' + _kql.STEP_NETRECON_CMD + '", "NETRECON",', "EdrSteps = countif(V2 == \"edr\")",
             "let Base = union ProcSteps, FileSteps, NetBurst, Spray;",
             '| join kind=inner (Steps | project DeviceId, T2 = Timestamp, S2 = Step, V2 = Via, P2 = PageSHA1, I2 = Ingested) on DeviceId'] + \
    _kql.DEF_NET_TEXT + [
             _kql.WRITER_ABOVE,
             "| join kind=leftanti (ProcSteps | project DeviceId, ReportId) on DeviceId, ReportId",
             "| where WindowIngested > ago(1h)",
             "| summarize arg_min(Timestamp, *) by DeviceId\n| join kind=leftouter (AlertInfo",
             '| join kind=leftouter (AlertInfo | where Timestamp > ago(1d) and Title startswith "AIA-SEQ"',
             "| where isnull(LastSeqAlert) or Timestamp >= LastSeqAlert + 60m",
             '| where not(FileName =~ "where.exe" and ProcessCommandLine has "dotnet")',
             '| where FileName !in~ ("vbc.exe", "csc.exe", "conhost.exe", "cvtres.exe", "VBCSCompiler.exe", "WerFault.exe")',
             '| where tolower(tostring(split(DeviceName, ".")[0])) !in ("__aia_allow_host_1__", "__aia_allow_host_2__")']


def page_dest(r):
    """PageDest of the rule = the AIA-04b predicate (branches, parsed destination, deployment exclusions)."""
    cmd = r.get("ProcessCommandLine") or ""
    hit = ((r.get("FileName") or "").lower() == "certutil.exe" and _B.RC.search(cmd)) or _B.RD.search(cmd) or _B.RW.search(cmd)
    if not hit or not _B.RWR.search(cmd):
        return False
    if (r.get("InitiatingProcessFileName") or "").lower() in _B.DEPLOY_TOOLS or any(x in cmd.lower() for x in _B.DEPLOY_FOLDERS):
        return False
    return True


def proc_steps(tables, ctx):
    out = []
    for r in tables.get("DeviceProcessEvents", []):
        if not worker_context(r):
            continue
        fn = (r.get("FileName") or "").lower()
        if fn in _kql.COMPILERS or (fn == "where.exe" and "dotnet" in (r.get("ProcessCommandLine") or "").lower()):
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):
            continue
        st = _kql.process_step(r, page_dest)
        if st:
            out.append({"host": hk, "t": ts(r["Timestamp"]), "step": st, "via": "edr", "ident": r.get("DeviceId") or hk,
                        "rid": (r.get("DeviceId"), r.get("ReportId")), "ev": (r.get("ProcessCommandLine") or "")[:120]})
    return out


def file_steps(tables, ctx):
    out = []
    for r in tables.get("DeviceFileEvents", []):
        if r.get("ActionType") not in ("FileCreated", "FileModified", "FileRenamed"):
            continue
        if not _A.SCRIPT_EXT.search(r.get("FileName") or ""):
            continue
        fp = r.get("FolderPath") or ""
        if "\\temporary asp.net files\\" in fp.lower() or _A.RJWORK.search(fp):
            continue
        par = (r.get("InitiatingProcessParentFileName") or "").lower()
        by_writer = (r.get("InitiatingProcessFileName") or "").lower() in _A.WRITERS and _A.WEB_ROOT.search(fp) and \
            (par in WEB_WORKERS or par.startswith("php-fpm"))
        if not (worker_context(r) or by_writer) or not _A.RWO.search(fp):
            continue
        if _framework_cms(fp, _A.CMS_EXCLUDES, ctx):     # 2026-12-13: bounded folder prefix
            continue
        hk = host_key(r.get("DeviceName"))
        if ctx.allowlisted(hk):
            continue
        icmd = (r.get("InitiatingProcessCommandLine") or "").lower()
        if _kql._SRX["decode_verb"].search(icmd) or _kql._SRX["dl"].search(icmd):
            continue        # the writer's own action is its DECODE / DOWNLOAD step (each action counted once)
        if _kql.writer_above(r):
            continue        # review 9: a writer that is itself a KEY / PRIVESC / PERSIST / IMPAIR step
        out.append({"host": hk, "t": ts(r["Timestamp"]), "step": "WRITE", "via": "edr", "ev": fp[:120], "ident": r.get("DeviceId") or hk,
                    "sha1": r.get("SHA1") or ""})
    return out


def detect(tables, ctx):
    ps = proc_steps(tables, ctx)
    base = ps + file_steps(tables, ctx)
    seen = {e["rid"] for e in ps}
    # review 9: leftanti join on (DeviceId, ReportId) - a process event ProcSteps classified is never also IMPAIR
    impair = [{"host": host_key(r.get("DeviceName")), "t": ts(r.get("Timestamp")), "step": "IMPAIR", "via": "edr",
               "ident": r.get("DeviceId") or host_key(r.get("DeviceName")), "ev": "%s: %s" % (kind, detail[:100])}
              for r, kind, detail in _I.impair_rows(tables)
              if not (kind in ("tamper-command", "edr-killer-binary") and (r.get("DeviceId"), r.get("ReportId")) in seen)]
    anchored = _seq.impair_anchored([e for e in base if e["step"] != "IMPAIR"], impair, window=_seq.ANCHOR)
    # 2026-12-13: NETRECON network burst (EDR) and identity spray (auth-log) steps, per device (DeviceId)
    ids = {host_key(r.get("DeviceName")): r.get("DeviceId") for r in tables.get("DeviceInfo", [])}
    net = _seq.scan_bursts(_kql.device_conns(tables, ctx, lambda r: r.get("DeviceId")))
    net += _seq.spray_bursts(_kql.identity_fails(tables, ctx, lambda r: ids.get(host_key(r.get("DeviceName")))))
    events = base + net + anchored
    out = _seq.sequence_alerts(events, ctx, title_prefix="AIA-SEQ")
    for a in out:
        t0, t1 = ts(a["first_ts"]), ts(a["Timestamp"])
        sha = [e["sha1"] for e in events if e.get("sha1") and e["host"] == a["host"] and t1 - _seq.WINDOW <= e["t"] <= t1]
        a["SHA1"] = sha[0] if sha else ""          # FILE-SAFE quarantine only when a page was written in the sequence
        a["file_safe"] = bool(sha)
        a["title"] = "AIA-SEQ [Class%s][High] %d distinct risky steps within 60 min on %s" % (
            a.get("asset_class", "?"), a["distinct"], a["host"])
    return out
