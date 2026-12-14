#!/usr/bin/env python3
"""gen_replay.py - read-only IN-TENANT replay queries for the AIA Microsoft Sentinel rules (v0.1.2-test).

Usage (standard-library Python; always run with `python3 -I`):
    python3 -I gen_replay.py            # (re)write sentinel/replay/queries/<rule>_replay.kql
    python3 -I gen_replay.py --check    # regenerate in memory: shipped files identical, logic blocks = shipped rules (exit 1)

For each Sentinel rule, one .kql file that an analyst pastes into Logs of the Sentinel workspace (read-only: it only
reads; it never writes, alerts or changes anything). It runs the rule's EXACT shipped logic (the query as the import
templates carry it, microsoft/sentinel/import/gen_sentinel_import.py shipped_query) over a `datatable` of synthetic events instead of
the real tables, against the tenant's REAL watchlists (_GetWatchlist is not replaced), and says in its header which rows
the run should return. Saved functions the rule calls are carried as `let` functions with their verbatim bodies (a `let`
shadows the workspace function of the same name; each table `let` shadows the real table).

Only three textual substitutions are made, all reversible (the --check drift test reverses them and compares the block
with the shipped rule / function text): ago(x) -> AIA_Ago(x), now() -> AIA_Now(), ingestion_time() -> AIA_Ingested()
(a replay's rows are "ingested now": AIA_Now()). Every time in the file is a datetime() literal; the file has no blank line
(Logs treats a blank line as the end of a query).

The synthetic events come from the test lab scenarios (testlab/scenarios, rendered with testlab/generate.py into a temporary
folder - documentation addresses, generic hosts): per rule >= 2 should-fire cases and >= 2 near-miss cases (CASES; an
empty entry = picked automatically). Each case's hosts are renamed (f1-web01, n2-cms01 ...), its addresses moved to a
case-specific documentation address, its times shifted so that every case ends at the replay end (a fire case is cut at the
rule's first alert). The expected result is the test lab emulation of that rule over exactly the replay rows with EMPTY
inventory / allowlist / AIA_Config / Pilot (testlab/emulations, the same code the lab's mutation-tested matrix runs); the
generator fails when a fire case does not fire or a near-miss case does.
"""
import argparse
import csv
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PACK = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TESTLAB = os.path.join(PACK, "testlab")
RULES = os.path.join(PACK, "microsoft", "sentinel", "rules")
FUNCS = os.path.join(PACK, "microsoft", "sentinel", "functions")
OUT = os.path.join(HERE, "queries")
START = "2026-03-02T17:00:00Z"
T_END = dt.datetime(2026, 3, 2, 18, 0, 0, tzinfo=dt.timezone.utc).timestamp()
NOW = T_END + 120
RUN_LINE = "Run in Sentinel Logs or in Defender Advanced hunting (set the time picker to 'Set in query'). Read-only; changes nothing."
NOSPLIT_LINE = "Paste and run the whole file as ONE query: it contains no blank line and must never be split at blank lines."
LOGIC_MARK = "// ---- rule logic: the shipped query, verbatim except ago() -> AIA_Ago(), now() -> AIA_Now(), ingestion_time() -> AIA_Ingested() ----"
FUNC_MARK = "// ---- saved function %s (verbatim body, same substitutions) ----"
SUBST = [(re.compile(r"\bago\("), "ago(", "AIA_Ago("), (re.compile(r"\bnow\(\)"), "now()", "AIA_Now()"),
         (re.compile(r"\bingestion_time\(\)"), "ingestion_time()", "AIA_Ingested()")]
TABLES = ("DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceEvents", "DeviceInfo",
          "DeviceFileCertificateInfo", "W3CIISLog", "CommonSecurityLog", "SecurityEvent", "SecurityAlert")
# Column types (everything else is string). The lab writes IIS status as a string; the AMA column is an int.
DATETIME_COLS = re.compile(r"^(TimeGenerated|Timestamp|StartTime|EndTime|.*CreationTime)$")
LONG_COLS = {"ProcessId", "LogonId", "InitiatingProcessId", "InitiatingProcessParentId", "ReportId", "RemotePort", "LocalPort",
             "FileSize", "sPort", "scBytes", "csBytes", "TimeTaken", "scStatus", "scSubStatus", "scWin32Status", "SourcePort",
             "DestinationPort", "SentBytes", "ReceivedBytes", "EventID", "LogonType"}
BOOL_COLS = {"IsSigned"}
# Columns of the real Microsoft tables a rule may name without the lab writing them; a referenced one is added (empty).
KNOWN = {
    "Device*": ["TimeGenerated", "Timestamp", "DeviceId", "DeviceName", "ActionType", "FileName", "FolderPath", "SHA1", "SHA256",
                "MD5", "FileSize", "ProcessId", "ProcessCommandLine", "ProcessIntegrityLevel", "ProcessCreationTime",
                "AccountDomain", "AccountName", "AccountSid", "AccountUpn", "LogonId", "RemoteIP", "RemotePort", "RemoteUrl",
                "RemoteIPType", "LocalIP", "LocalPort", "LocalIPType", "Protocol", "AdditionalFields", "ReportId",
                "InitiatingProcessAccountDomain", "InitiatingProcessAccountName", "InitiatingProcessAccountSid",
                "InitiatingProcessFileName", "InitiatingProcessFolderPath", "InitiatingProcessId", "InitiatingProcessCommandLine",
                "InitiatingProcessCreationTime", "InitiatingProcessIntegrityLevel", "InitiatingProcessSHA1",
                "InitiatingProcessSHA256", "InitiatingProcessMD5", "InitiatingProcessParentId", "InitiatingProcessParentFileName",
                "InitiatingProcessParentCreationTime", "FileOriginUrl", "RequestAccountName", "RequestProtocol",
                "OSPlatform", "DeviceType", "DeviceCategory", "MachineGroup", "PublicIP", "OnboardingStatus",
                "DeviceManualTags", "AssetValue", "OSDistribution", "OSVersion", "IsSigned", "Signer", "SignatureType",
                "IsTrusted", "IsRootSignerMicrosoft", "CertificateSerialNumber", "Issuer"],
    "W3CIISLog": ["TimeGenerated", "Computer", "sSiteName", "sComputerName", "sIP", "csMethod", "csUriStem", "csUriQuery",
                  "sPort", "csUserName", "cIP", "csUserAgent", "csReferer", "csHost", "scStatus", "scSubStatus", "scWin32Status",
                  "scBytes", "csBytes", "TimeTaken"],
    "CommonSecurityLog": ["TimeGenerated", "DeviceVendor", "DeviceProduct", "Activity", "DeviceAction", "SourceIP", "SourcePort",
                          "DestinationIP", "DestinationPort", "Protocol", "ApplicationProtocol", "DestinationHostName",
                          "RequestURL", "SentBytes", "ReceivedBytes", "DeviceName", "CommunicationDirection",
                          "AdditionalExtensions", "SourceHostName", "DeviceEventClassID"],
    "SecurityEvent": ["TimeGenerated", "EventID", "Channel", "Computer", "TargetUserName", "TargetDomainName", "IpAddress",
                      "WorkstationName", "LogonType", "Status", "SubStatus", "AuthenticationPackageName", "Account", "Activity"],
    "SecurityAlert": ["TimeGenerated", "StartTime", "EndTime", "AlertName", "AlertSeverity", "ProviderName", "ProductName",
                      "Entities", "ExtendedProperties", "SystemAlertId", "CompromisedEntity"],
}
# Curated cases per rule file ID (scenario ids); missing / short = filled automatically (smallest verified scenarios).
CASES = {
    "AIA-01": {"miss": ["bn11_app_spawns_helper", "bn29_quoted_redirect_text_not_a_write"]},
    "AIA-02": {"miss": ["bn01_admin_interactive_recon", "bn17_shared_identity_non_worker"]},
    "AIA-03a": {"miss": ["bn14_admin_deploy_decode_and_key_script", "bn31_machinekey_named_helper"]},
    "AIA-03w": {"miss": ["bn15_benign_base64_token_app", "bn25_referer_exploit_words_at_tempo"]},
    "AIA-03e": {"miss": ["bn35_worker_echo_key_literal", "bn37_admin_findstr_key_not_worker"]},
    "AIA-04a": {"miss": ["bn22_java_build_writes_jsp", "bn27_tomcat_compile_output_then_admin_tamper"]},
    "AIA-04b": {"miss": ["bn26_worker_names_page_not_destination", "bn29_quoted_redirect_text_not_a_write"]},
    "AIA-05": {"miss": ["bn20_base64_token_other_param", "bn30_app_param_values_and_path_header"]},
    "AIA-06": {"miss": ["bn28_low_severity_native_webshell_alert_driver", "bn27_tomcat_compile_output_then_admin_tamper"]},
    "AIA-07": {"miss": ["bn23_same_build_different_params", "bn25_referer_exploit_words_at_tempo"]},
    "AIA-08": {"miss": ["bn03_apppool_recycle_compile", "bn11_app_spawns_helper"]},
    "AIA-08w": {"miss": ["bn15_benign_base64_token_app", "bn25_referer_exploit_words_at_tempo"]},
    "AIA-09": {"miss": ["bn16_page_visit_then_sweep", "bn19_404_200_then_49_404s"]},
    "AIA-10": {"miss": ["bn05_uptime_monitor_health", "bn12_new_health_page_and_app_pages"]},
    "AIA-11": {"miss": ["bn05_uptime_monitor_health", "bn06_search_crawler"]},
    "AIA-12": {"miss": ["bn34_web_server_db_ad_normal", "bn05_uptime_monitor_health"]},
    "AIA-14": {"miss": ["bn34_web_server_db_ad_normal", "bn57_ldap_same_timestamp_worker_child"]},
    "AIA-SCORE": {"fire": ["atk40_key_read_alone_high", "atk61_aspnet_regiis_decrypt_under_worker"],
                  "miss": ["atk82_cms_neighbour_folder_page_write", "atk29_class_e_web_medium_no_block"]},
    "AIA-SEQ": {"fire": ["atk41_three_steps_40min_high", "atk25_stage_chain_121s"],
                "miss": ["atk42_three_steps_70min_medium", "atk83_two_steps_same_ts_ldap_medium"]},
}
IP_ENTITY = ("AIA-03w", "AIA-05", "AIA-07", "AIA-08w", "AIA-09", "AIA-10", "AIA-11", "AIA-11o")
IPV4 = re.compile(r"(?<![\w.])(192\.0\.2|198\.51\.100|203\.0\.113)\.(\d{1,3})(?![\w.])")


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GEN = _load(os.path.join(PACK, "microsoft", "sentinel", "import", "gen_sentinel_import.py"), "aia_gen_import")
sys.path.insert(0, os.path.join(TESTLAB, "emulations"))
sys.path.insert(0, TESTLAB)
LAB = _load(os.path.join(TESTLAB, "generate.py"), "aia_lab_generate")
import _framework as F  # noqa: E402  (the module the emulations import, so run_platform / Ctx are shared)
LOAD, _HOW = GEN._loader()


def iso_lit(t):
    return "datetime(%s)" % dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ").replace("000Z", "Z")


def subst(text):
    for rx, _old, new in SUBST:
        text = rx.sub(new, text)
    return text


def unsubst(text):
    for _rx, old, new in SUBST:
        text = text.replace(new, old)
    return text


# ---- the rules and functions as shipped ---------------------------------------------------------------------------
def rules():
    out = []
    for fn in sorted(os.listdir(RULES)):
        if fn.endswith(".yaml"):
            out.append((fn[:-5], LOAD(open(os.path.join(RULES, fn), encoding="utf-8").read())))
    return out


def functions():
    out = {}
    for fn in sorted(os.listdir(FUNCS)):
        if fn.endswith(".yaml"):
            y = LOAD(open(os.path.join(FUNCS, fn), encoding="utf-8").read())
            out[y["functionAlias"]] = (GEN.strip_comment_lines(y["query"]).rstrip("\n"), str(y.get("functionParameters") or "").strip())
    return out


def called(text, funcs, seen=None):
    """Functions a query calls, transitively, in dependency order (callees first)."""
    seen = [] if seen is None else seen
    for a in sorted(funcs):
        if a not in seen and re.search(r"\b%s\b" % re.escape(a), text):
            called(funcs[a][0], funcs, seen)
            if a not in seen:
                seen.append(a)
    return seen


# ---- synthetic cases from the test lab -------------------------------------------------------------------------------
class Lab:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="aia_replay_")
        self.start = dt.datetime.fromisoformat(START.replace("Z", "+00:00"))
        self.paths = {os.path.splitext(os.path.basename(p))[0]: p for p in LAB.scenario_paths(os.path.join(TESTLAB, "scenarios"))}
        self.cache = {}
        emus = F.discover(os.path.join(TESTLAB, "emulations"))[0]
        self.emus = {e.name: e for e in emus if e.platform == "sentinel"}

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scenario(self, sid):
        if sid not in self.cache:
            sc = LAB.load_scenario(self.paths[sid])
            LAB.render(sc, self.tmp, self.start)
            self.cache[sid] = (sc, F.load_tables(os.path.join(self.tmp, sid)))
        return self.cache[sid]

    def windows(self, kind):
        out = []
        for sid, p in sorted(self.paths.items()):
            sc = LAB.load_scenario(p)
            if sc["kind"] == kind:
                out.append(sid)
        return out

    def ctx(self, ti=()):
        d = tempfile.mkdtemp(dir=self.tmp, prefix="ctx_")
        os.makedirs(os.path.join(d, "fixtures"))
        for fn, body in (("assets.csv", "Host,IP,Class,Owner,Role,Pilot\n"), ("allowlist.txt", ""),
                         ("ioc.txt", "".join("%s\n" % x for x in sorted(ti))), ("config.csv", "Key,Value\n"),
                         ("placeholders.txt", "")):
            with open(os.path.join(d, "fixtures", fn), "w", encoding="utf-8") as fh:
                fh.write(body)
        return F.Ctx(d)


def emulation_for(stem):
    return "sentinel_" + stem.split("_")[0]


class TooWide(ValueError):
    """A scenario with more addresses than one case's block holds (never used as a replay case)."""


def case_rows(lab, sid, tag, k):
    """The scenario's Sentinel-table rows, renamed: hosts -> <tag>-<host>, documentation addresses -> a case block, DeviceId
    re-keyed per case. Returns ({table: [row]}, host map, ip map, ioc list)."""
    sc, tables = lab.scenario(sid)
    hosts = {}
    for a in sc["assets"]:
        for h in (a.get("host"), str(a.get("fqdn") or "").split(".")[0]):
            if h:
                hosts[h.lower()] = "%s-%s" % (tag, h.lower())
    ips = {}

    def ip_new(m):
        old = m.group(0)
        if old not in ips:
            j = len([x for x in ips if x.startswith(m.group(1))])
            if j >= 40:      # each case owns 40 addresses per documentation range (cases never share an address)
                raise TooWide("%s: more than 40 addresses in %s.0/24 in one case" % (sid, m.group(1)))
            ips[old] = "%s.%d" % (m.group(1), 10 + 40 * k + j)
        return ips[old]
    hrx = re.compile(r"(?i)(?<![\w-])(%s)(?![\w-])" % "|".join(re.escape(h) for h in sorted(hosts, key=len, reverse=True))) \
        if hosts else None

    def fix(v):
        if not isinstance(v, str):
            return v
        v = IPV4.sub(ip_new, v)
        return hrx.sub(lambda m: hosts[m.group(1).lower()], v) if hrx else v
    out = {}
    for t in TABLES:
        rows = []
        for r in tables.get(t, []):
            x = {kk: fix(vv) for kk, vv in r.items()}
            if x.get("DeviceId"):
                x["DeviceId"] = hashlib.sha1(("%s|%s" % (tag, x["DeviceId"])).encode()).hexdigest()
            rows.append(x)
        out[t] = rows
    ioc = [IPV4.sub(ip_new, x) for x in (sc.get("ioc") or [])]
    return out, hosts, ips, ioc


def row_time(r):
    return F.ts(r.get("TimeGenerated") or r.get("Timestamp"))


def shift(rows_by_t, delta, until=None):
    out = {}
    for t, rows in rows_by_t.items():
        keep = []
        for r in rows:
            rt = row_time(r)
            if until is not None and rt is not None and rt > until + 1e-6:
                continue
            x = dict(r)
            for c, v in r.items():
                if DATETIME_COLS.match(c) and isinstance(v, str) and v:
                    tv = F.ts(v)
                    if tv is not None:
                        x[c] = F.iso(tv + delta)
            keep.append(x)
        out[t] = keep
    return out


def run_rule(lab, emu, rows_by_t, ti=()):
    tables = {t: [dict(r) for r in rows] for t, rows in rows_by_t.items()}
    for t in ("falcon", "sysmon", "windows_defender", "windows_system", "windows_security", "powershell", "iis",
              "fw_pan", "fw_fortigate", "AlertEvidence", "IdentityLogonEvents"):
        tables.setdefault(t, [] if t != "iis" else {})
    out = emu.run(tables, lab.ctx(ti))
    if emu.aia == "AIA-SCORE":      # the emulation reports every score; the rule alerts at Score >= 30
        out = [a for a in out if a.get("score", 0) >= 30]
    return out


def alert_key(a):
    k = str(a.get("key") or "")
    if k.startswith("SourceIP:"):
        return k
    h = str(a.get("host") or "")
    return F.host_key(h[4:] if h.startswith("edr:") else h)


MISS_CAP = 25      # a near-miss case keeps at most this many (latest) rows per table


def minimize(rows, fires):
    """Fewest rows that still fire (greedy chunk removal per table, deterministic): a fire case keeps only the events the
    rule needs, so the replay stays small enough to paste."""
    rows = {t: list(v) for t, v in rows.items()}
    for t in sorted(rows):
        if not rows[t]:
            continue
        trial = dict(rows, **{t: []})
        if fires(trial):
            rows = trial
            continue
        chunk = max(1, len(rows[t]) // 2)
        while chunk >= 1:
            i = 0
            while i < len(rows[t]):
                cand = rows[t][:i] + rows[t][i + chunk:]
                trial = dict(rows, **{t: cand})
                if cand != rows[t] and fires(trial):
                    rows = trial
                else:
                    i += chunk
            chunk //= 2
    return rows


def cap(rows, n=MISS_CAP):
    return {t: sorted(v, key=lambda r: row_time(r) or 0)[-n:] for t, v in rows.items()}


def build_cases(lab, stem, rid):
    """[(tag, kind, sid, rows_by_t, ioc)] - 2 fire + 2 near-miss cases, each verified alone."""
    emu = lab.emus[emulation_for(stem)]
    want = CASES.get(stem.split("_")[0], {})
    tables_used = set(emu.tables) | {"SecurityAlert"}
    got = {"fire": [], "miss": []}
    for kind in ("fire", "miss"):
        pool = list(want.get(kind) or [])
        auto = lab.windows("attack" if kind == "fire" else "benign")
        auto.sort(key=lambda s: (sum(len(v) for t, v in lab.scenario(s)[1].items() if t in tables_used), s))
        for sid in pool + [s for s in auto if s not in pool]:
            if len(got[kind]) == 2:
                break
            k = len(got["fire"]) + len(got["miss"])
            tag = "%s%d" % ("f" if kind == "fire" else "n", len(got[kind]) + 1)
            try:
                rows, hmap, imap, ioc = case_rows(lab, sid, tag, k)
            except TooWide:
                continue
            if kind == "miss" and not any(rows.get(t) for t in emu.tables):
                continue
            al = run_rule(lab, emu, rows, ioc)
            if kind == "fire":
                if not al:
                    continue
                t_a = min(F.ts(a["Timestamp"]) for a in al if a.get("Timestamp")) if stem.split("_")[0] != "AIA-SCORE" else None
                last = max(row_time(r) for v in rows.values() for r in v if row_time(r) is not None)
                end = t_a if t_a is not None else last
                rows = shift(rows, T_END - end, until=end)
                if not run_rule(lab, emu, rows, ioc):
                    continue
                rows = minimize(rows, lambda x, ioc=ioc: bool(run_rule(lab, emu, x, ioc)))
            else:
                if al:
                    continue
                capped = cap(rows)
                rows = capped if not run_rule(lab, emu, capped, ioc) else rows
                last = max(row_time(r) for v in rows.values() for r in v if row_time(r) is not None)
                rows = shift(rows, T_END - last)
            got[kind].append((tag, kind, sid, rows, ioc, set(hmap.values()), set(imap.values())))
        if kind == "fire" and len(got[kind]) == 1:      # one scenario only: the same events on a second host set
            sid = got[kind][0][2]
            rows, hmap, imap, ioc = case_rows(lab, sid, "f2", 2)
            al = run_rule(lab, emu, rows, ioc)
            t_a = min(F.ts(a["Timestamp"]) for a in al if a.get("Timestamp"))
            rows = shift(rows, T_END - t_a, until=t_a)
            rows = minimize(rows, lambda x, ioc=ioc: bool(run_rule(lab, emu, x, ioc)))
            got[kind].append(("f2", kind, sid, rows, ioc, set(hmap.values()), set(imap.values())))
        if len(got[kind]) < 2:
            raise SystemExit("%s: only %d verified %s case(s)" % (stem, len(got[kind]), kind))
    return got["fire"] + got["miss"]


def security_alerts(lab, rows_by_t, ti):
    """SecurityAlert rows = the Sentinel alerts of the OTHER AIA rules over the replay rows (AlertName = the title format,
    Entities = host + the source IP of the web / edge rules, ExtendedProperties Custom Details HostKey)."""
    tables = {t: [dict(r) for r in rows] for t, rows in rows_by_t.items()}
    for t in ("falcon", "sysmon", "windows_defender", "windows_system", "windows_security", "powershell",
              "fw_pan", "fw_fortigate", "AlertEvidence", "IdentityLogonEvents"):
        tables.setdefault(t, [])
    tables["iis"] = {}
    out = []
    for a in F.run_platform("sentinel", tables, lab.ctx(ti)):
        m = re.match(r"(AIA-(?:\d\d[a-z0-9]*|SEQ))", str(a.get("title") or ""))
        rid = m.group(1) if m else str(a.get("rule") or a.get("AIA"))
        host = alert_key(a) if not str(a.get("key") or "").startswith("SourceIP:") else ""
        ent = ([{"Type": "host", "HostName": host}] if host else []) + (
            [{"Type": "ip", "Address": a["src_ip"]}] if a.get("src_ip") and (rid in IP_ENTITY or rid[:6] in IP_ENTITY) else [])
        t = a.get("Timestamp")
        out.append({"TimeGenerated": t, "StartTime": t, "EndTime": t, "ProviderName": "ASI Scheduled Alerts",
                    "AlertName": "%s [Class%s][%s][Audit] replay alert on %s" % (rid, a.get("asset_class") or "B",
                                                                                a.get("confidence") or "Medium", host or a.get("src_ip") or "-"),
                    "AlertSeverity": "Medium", "Entities": json.dumps(ent, separators=(",", ":"), sort_keys=True),
                    "ExtendedProperties": json.dumps({"Custom Details": json.dumps({"HostKey": [host]}, separators=(",", ":"))},
                                                     separators=(",", ":"))})
    out.sort(key=lambda r: (r["TimeGenerated"], r["AlertName"]))
    return out


# ---- KQL rendering ---------------------------------------------------------------------------------------------------
def kql_value(c, v):
    if DATETIME_COLS.match(c):
        tv = F.ts(v) if v not in (None, "") else None
        return iso_lit(tv) if tv is not None else "datetime(null)"
    if c in LONG_COLS:
        try:
            return str(int(str(v).strip()))
        except (TypeError, ValueError):
            return "long(null)"
    if c in BOOL_COLS:
        return "bool(null)" if v in (None, "") else ("true" if str(v).lower() in ("1", "true") else "false")
    s = "" if v is None else (json.dumps(v, separators=(",", ":")) if isinstance(v, (dict, list)) else str(v))
    if "\n" in s or "\r" in s:
        raise ValueError("line break in a replay value (%s)" % c)
    return '@"%s"' % s.replace('"', '""')


def kql_type(c):
    return "datetime" if DATETIME_COLS.match(c) else "long" if c in LONG_COLS else "bool" if c in BOOL_COLS else "string"


def known(t):
    return KNOWN["Device*"] if t.startswith("Device") else KNOWN[t]


def datatable(t, rows, idents):
    cols = []
    for r in rows:
        for c in r:
            if c not in cols:
                cols.append(c)
    for c in known(t):
        if c in idents and c not in cols:
            cols.append(c)
    if "TimeGenerated" not in cols:
        cols.insert(0, "TimeGenerated")
    cols = ["TimeGenerated"] + sorted(c for c in cols if c != "TimeGenerated")
    head = "let %s = datatable(%s) [" % (t, ", ".join("%s: %s" % (c, kql_type(c)) for c in cols))
    lines = [head]
    rows = sorted(rows, key=lambda r: (F.ts(r.get("TimeGenerated") or r.get("Timestamp")) or 0, json.dumps(r, sort_keys=True)))
    for i, r in enumerate(rows):
        lines.append("    " + ", ".join(kql_value(c, r.get(c)) for c in cols) + ("," if i < len(rows) - 1 else ""))
    lines.append("];")
    return lines


def tables_of(text):
    return [t for t in TABLES if re.search(r"\b%s\b" % t, text)]


def render(lab, stem, y, funcs):
    rid = GEN.rule_id_of(stem)
    query = GEN.shipped_query(y)
    fnames = called(query, funcs)
    logic_all = query + "\n" + "\n".join(funcs[f][0] for f in fnames)
    idents = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", logic_all))
    cases = build_cases(lab, stem, rid)
    emu = lab.emus[emulation_for(stem)]
    rows = {t: [] for t in TABLES}
    ti = []
    for _tag, _kind, _sid, crow, ioc, _hs, _ips in cases:
        for t, rs in crow.items():
            rows[t] += rs
        ti += ioc
    used = tables_of(logic_all)
    if "SecurityAlert" in used and stem.split("_")[0] != "AIA-SEQ":
        rows["SecurityAlert"] = security_alerts(lab, rows, ti)
    alerts = run_rule(lab, emu, rows, ti)
    fired = {}
    for a in alerts:
        k = alert_key(a)
        if k:
            fired.setdefault(k, set()).add(re.match(r"(AIA-[A-Za-z0-9]+)", str(a.get("title") or rid)).group(1))
    probs = []
    for tag, kind, sid, crow, _ioc, hs, ips in cases:
        hit = {k for k in fired if k in hs or (k.startswith("SourceIP:") and k[9:] in ips)}
        if kind == "fire" and not hit:
            probs.append("%s: fire case %s (%s) does not fire in the combined replay" % (stem, tag, sid))
        if kind == "miss" and hit:
            probs.append("%s: near-miss case %s (%s) fires in the combined replay: %s" % (stem, tag, sid, sorted(hit)))
    if probs:
        raise SystemExit("\n".join(probs))
    exp_rows = sorted(fired.items())
    L = ["// AIA replay %s (microsoft/sentinel/rules/%s.yaml) - AgenticDetect-Toolkit v%s." % (rid, stem, GEN.TOOLKIT_VERSION),
         "// " + RUN_LINE,
         "// " + NOSPLIT_LINE,
         "// It reads your real watchlists and a datatable of synthetic events; nothing is written or alerted.",
         "// Generated by microsoft/sentinel/replay/gen_replay.py from the test lab scenarios - do not edit (re-run the generator).",
         "// Cases (hosts renamed <case>-<host>, documentation addresses, times shifted so every case ends at %s):"
         % iso_lit(T_END)]
    for tag, kind, sid, crow, _ioc, hs, ips in cases:
        n = sum(len(v) for t, v in crow.items() if t in used and t != "SecurityAlert") + sum(
            1 for r in rows.get("SecurityAlert", []) if r["AlertName"].rsplit(" on ", 1)[-1] in (hs | ips))
        L.append("//   %s %s  %s (%d row(s))" % (tag, "SHOULD FIRE" if kind == "fire" else "near miss  ", sid, n))
    L.append("// EXPECTED RESULT (with no Pilot row in AIA_AssetClass, the replay hosts / addresses absent from AIA_AssetClass and")
    L.append("// AIA_Allowlist, and no AIA_Config value covering the replay paths): %d result row group(s):" % len(exp_rows))
    for k, ids in exp_rows:
        L.append("//   %s  -> %s" % (k, ", ".join(sorted(ids))))
    L.append("// and NO row for the near-miss case hosts (n1-*, n2-*). With Pilot rows set, expect no rows at all (pilot scope).")
    if stem.split("_")[0] == "AIA-11":
        L.append("// AIA-11 reads your TI watchlists (AIA_TI / ARTEX_AI / NemesIIS_IOC): the fire cases need %s listed there;"
                 % ", ".join(sorted(set(ti))))
        L.append("// with your lists unchanged the expected result is no rows.")
    L.append("let AIA_Now = () { %s };" % iso_lit(NOW))
    L.append("let AIA_Ago = (d: timespan) { AIA_Now() - d };")
    L.append("let AIA_Ingested = () { AIA_Now() };")
    for t in used:
        L += datatable(t, rows[t], idents)
    for f in fnames:
        body, params = funcs[f]
        L.append(FUNC_MARK % f)
        L.append("let %s = (%s) {" % (f, params))
        L += subst(body).split("\n")
        L.append("};")
    L.append(LOGIC_MARK)
    L += subst(query).split("\n")
    text = "\n".join(L) + "\n"
    if re.search(r"\n\s*\n", text):
        raise SystemExit("%s: blank line in the replay" % stem)
    if re.search(r"\b(now|ago|ingestion_time)\(", text.split(LOGIC_MARK)[0].split(FUNC_MARK.split("%")[0])[0]):
        raise SystemExit("%s: now()/ago() outside the logic block" % stem)
    return "%s_replay.kql" % stem, text


def generate():
    funcs = functions()
    lab = Lab()
    try:
        return {fn: text for fn, text in (render(lab, stem, y, funcs) for stem, y in rules())}
    finally:
        lab.close()


# ---- drift: the logic in a replay file equals the shipped rule / function text ----------------------------------------
def drift_problems(name, text, stem_to_rule, funcs):
    probs = []
    stem = name[:-len("_replay.kql")]
    if stem not in stem_to_rule:
        return ["%s: no shipped rule %s" % (name, stem)]
    if LOGIC_MARK not in text:
        return ["%s: logic marker missing" % name]
    head, logic = text.split(LOGIC_MARK + "\n", 1)
    if unsubst(logic.rstrip("\n")) != GEN.shipped_query(stem_to_rule[stem]):
        probs.append("%s: rule logic differs from the shipped query (drift)" % name)
    for f, (body, params) in funcs.items():
        mark = FUNC_MARK % f
        if mark in head:
            blk = head.split(mark + "\n", 1)[1]
            first, rest = blk.split("\n", 1)
            got = rest.split("\n};\n", 1)[0]
            if first != "let %s = (%s) {" % (f, params) or unsubst(got) != body:
                probs.append("%s: saved function %s differs from microsoft/sentinel/functions/%s.yaml (drift)" % (name, f, f))
        elif re.search(r"\b%s\b" % f, GEN.shipped_query(stem_to_rule[stem])):
            probs.append("%s: saved function %s not carried" % (name, f))
    if re.search(r"\n\s*\n", text) or text.startswith("\n"):
        probs.append("%s: blank line (Logs / Advanced hunting would split the query there)" % name)
    for need in (RUN_LINE, NOSPLIT_LINE):
        if "// " + need not in text.split(LOGIC_MARK)[0]:
            probs.append("%s: header line missing: %s" % (name, need[:60]))
    if re.search(r"\b(now|ago|ingestion_time)\(", re.sub(r"(?m)^//.*$", "", text)):
        probs.append("%s: now() / ago() / ingestion_time() left in the replay" % name)
    return probs


def check(files=None):
    probs = []
    shipped = {}
    if os.path.isdir(OUT):
        for fn in sorted(os.listdir(OUT)):
            if fn.endswith(".kql"):
                shipped[fn] = open(os.path.join(OUT, fn), encoding="utf-8", newline="").read()
    rmap = {stem: y for stem, y in rules()}
    funcs = functions()
    for fn, text in sorted(shipped.items()):
        probs += drift_problems(fn, text, rmap, funcs)
    if files is None:
        files = generate()
    for fn in sorted(set(files) | set(shipped)):
        if fn not in files:
            probs.append("%s: shipped but not generated (stale)" % fn)
        elif fn not in shipped:
            probs.append("%s: generated but not shipped (run gen_replay.py)" % fn)
        elif shipped[fn] != files[fn]:
            probs.append("%s: shipped replay differs from a fresh generation (re-run gen_replay.py)" % fn)
    if len(files) != len(rmap):
        probs.append("%d replay(s) for %d Sentinel rule(s)" % (len(files), len(rmap)))
    return probs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="regenerate in memory; shipped files identical + logic = shipped rules")
    a = ap.parse_args(argv)
    if a.check:
        probs = check()
        for p in probs:
            print("PROBLEM " + p)
        print("replay check: %s" % ("OK" if not probs else "FAIL"))
        return 1 if probs else 0
    files = generate()
    os.makedirs(OUT, exist_ok=True)
    for fn in sorted(os.listdir(OUT)):
        if fn.endswith(".kql") and fn not in files:
            os.remove(os.path.join(OUT, fn))
    for fn, text in sorted(files.items()):
        with open(os.path.join(OUT, fn), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        print("OK    queries/%s (%d lines, %d chars)" % (fn, text.count("\n"), len(text)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
