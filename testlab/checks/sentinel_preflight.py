"""v0.1.2-test: checks for microsoft/sentinel/deploy/ (Deploy to Azure templates) and microsoft/sentinel/preflight/ (read-only queries). No network.

run(pack_dir) -> list of problems (empty = pass). Called from run_tests.py (one line). Also runnable alone:
  python3 -I testlab/checks/sentinel_preflight.py
1. gen_deploy --check: shipped templates byte-identical to a fresh generation, rule / function resources identical to
   microsoft/sentinel/import/, rules disabled, stage contents, ARM limits, README buttons; a tampered stage template is detected.
2. Query hygiene (every preflight / web-root query): <= 10,000 characters, NO blank line (Advanced hunting ends a query at a
   blank line), "Set in query" in the header, balanced brackets and strings, every statement but the last is a `let`, no
   control command / external call / placeholder, watchlist columns only through column_ifexists() (the S16 detector), a
   time range (ago()) wherever a log table is read.
3. Drift guard (pre-flight 2 / web-root finder vs the shipped rules and functions): the AIA_Config value read, the folder
   normalisation N and validity predicate (SiteDirs), the DeployTool file-name expression, the InternalNet regex, the Mode
   read and accepted set, the AIA_AssetClass read line (Class / HostKey / IPKey / IsPilot), the Pilot-row predicate, the
   class set, the AIA_Config key list (= watchlist_AIA_Config.csv) - each must appear VERBATIM, and each must be the same
   text in every rule / function that has it. Pre-flight 1: the identity-map lines equal AIA_IdentityMap's and the rule ->
   table map equals the tables each rule (plus the functions it calls) really reads.
4. Behaviour: the folder predicate taken from the pre-flight text, run on a battery of values (drive / share / `/`-rooted folders kept; drive root, share root, wildcard, .., ., relative names ignored; a value without a drive or share is
   flagged), and the InternalNet regex on good / bad ranges.
5. Mutations (every run): each drift-guarded expression changed in the pre-flight, a blank line, a dropped table in the
   rule map and a tampered template must each be reported.
"""
import contextlib
import glob
import importlib.util
import io
import os
import re
import shutil
import sys
import tempfile

LIMIT = 10000
TABLES = ("W3CIISLog", "DeviceProcessEvents", "DeviceFileEvents", "DeviceEvents", "DeviceNetworkEvents", "DeviceInfo",
          "DeviceFileCertificateInfo", "SecurityAlert", "SecurityEvent", "CommonSecurityLog")
LOG_TABLES = TABLES + ("SentinelHealth", "Usage", "DeviceImageLoadEvents")
PF = "microsoft/sentinel/preflight/"
QUERIES = (PF + "aia_preflight_1_data.kql", PF + "aia_preflight_2_watchlists.kql", PF + "aia_preflight_3_health.kql",
           PF + "aia_find_webroots.kql", PF + "aia_find_webroots_defender.kql", PF + "aia_preflight_4_coverage.kql")


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rt(pack):
    m = sys.modules.get("__main__")
    if m is not None and hasattr(m, "watchlist_bare_reads") and hasattr(m, "_KQL_TOK"):
        return m
    return _load(os.path.join(pack, "testlab", "run_tests.py"), "aia_rt_for_preflight")


def _yaml_query(text):
    m = re.search(r"(?ms)^query: \|-?\n(.*?)(?=^\S|\Z)", text)
    q = m.group(1) if m else ""
    return "\n".join(l[2:] if l.startswith("  ") else l for l in q.split("\n"))


def _code(q):
    return "\n".join(l for l in q.split("\n") if not l.strip().startswith("//"))


def sources(pack):
    """{rel: query code} of every shipped Sentinel rule and saved function."""
    out = {}
    for pat in ("microsoft/sentinel/rules/*.yaml", "microsoft/sentinel/functions/*.yaml"):
        for p in sorted(glob.glob(os.path.join(pack, pat))):
            out[os.path.relpath(p, pack)] = _code(_yaml_query(open(p, encoding="utf-8").read()))
    return out


def _one(probs, label, found):
    """The single text every source agrees on, or None (problem recorded)."""
    vals = sorted(set(v for _r, v in found))
    if not vals:
        probs.append("drift guard: %s not found in any shipped rule / function (update checks/sentinel_preflight.py)" % label)
        return None
    if len(vals) > 1:
        probs.append("drift guard: %s differs between shipped files: %s" % (label, sorted(r for r, _v in found)))
        return None
    return vals[0]


def canonical(pack):
    """{name: verbatim text the pre-flight must contain} from the shipped rules / functions, + problems."""
    probs, src, c = [], sources(pack), {}
    site = [(r, m.groups()) for r, q in src.items() for m in
            [re.search(r"let SiteDirs = CfgVals \| extend N = (.+?) \| where (N matches regex .+?);\n", q)] if m]
    c["N"] = _one(probs, "SiteDirs normalisation N", [(r, g[0]) for r, g in site])
    c["DIR"] = _one(probs, "SiteDirs folder predicate", [(r, g[1]) for r, g in site])
    c["V"] = _one(probs, "AIA_Config value read", [(r, m.group(1)) for r, q in src.items() for m in
                  [re.search(r"let CfgVals = _GetWatchlist\('AIA_Config'\) \| project K = tostring\(SearchKey\), V = (.+?) \| where isnotempty\(V\);", q)] if m])
    c["D"] = _one(probs, "DeployTool file-name expression", [(r, m.group(1)) for r, q in src.items() for m in
                  [re.search(r"CfgVals \| extend D = (.+?) \| where K =~ \"DeployTool\"", q)] if m])
    c["NET"] = _one(probs, "InternalNet regex", [(r, m.group(1)) for r, q in src.items() for m in
                    [re.search(r"\"InternalNet\" \| extend V = .+? \| where (V matches regex @\"(?:[^\"]|\"\")*\")", q)] if m])
    c["MODERAW"] = _one(probs, "Mode read", [(r, m.group(0)) for r, q in src.items() for m in
                        [re.search(r"let AIA_ModeRaw = toscalar\(_GetWatchlist\('AIA_Config'\)[^\n]*;", q)] if m])
    c["MODESET"] = _one(probs, "Mode accepted set", [(r, m.group(1)) for r, q in src.items() for m in
                        [re.search(r"let Mode = iff\((AIA_ModeRaw in \([^)]*\)), AIA_ModeRaw, \"Audit\"\);", q)] if m])
    c["CLASS"] = _one(probs, "AIA_AssetClass read line", [(r, m.group(1)) for r, q in src.items() for m in
                      [re.search(r"let AIA_Class = _GetWatchlist\('AIA_AssetClass'\)\n\s*(\| extend Class = [^\n]*has \"yes\";)", q)] if m])
    c["PILOT"] = _one(probs, "Pilot-row predicate", [(r, m.group(1)) for r, q in src.items() for m in
                      [re.search(r"let PilotSet = toscalar\(AIA_Class \| where (IsPilot and isnotempty\(HostKey\))", q)] if m])
    c["BUILTIN"] = _one(probs, "built-in web-root regex", [(r, m.group(1)) for r, q in src.items() for m in
                        [re.search(r'FolderPath matches regex (@"\(\?i\)\(\\\\inetpub\\\\\|(?:[^"]|"")*")', q)] if m])
    c["WORKERS"] = _one(probs, "web-worker list", [(r, m.group(1)) for r, q in src.items() for m in
                        [re.search(r'\(InitiatingProcessFileName in~ \(("w3wp\.exe"[^)]*)\)', q)] if m])
    jv = [(r, m.groups()) for r, q in src.items() for m in
          [re.search(r'InitiatingProcessFileName in~ \(("java\.exe"[^)]*)\) and InitiatingProcessCommandLine has_any \(([^)]*)\)', q)] if m]
    c["JAVA"] = _one(probs, "Java app-server image list", [(r, g[0]) for r, g in jv])
    c["JAVAHINT"] = _one(probs, "Java app-server command-line hints", [(r, g[1]) for r, g in jv])
    c["CLASSES"] = _one(probs, "class set", [(r, m.group(0)) for r, q in src.items() for m in
                        [re.search(r'Class in \("A", "B", "C", "D", "E"\)', q)] if m])
    idm = src.get("microsoft/sentinel/functions/AIA_IdentityMap.yaml", "")
    c["ID"] = [l.strip() for l in idm.split("\n") if l.strip().startswith(("| where", "| distinct", "| summarize"))]
    if len(c["ID"]) < 4:
        probs.append("drift guard: AIA_IdentityMap lines not found")
    return c, probs


def rule_tables(pack):
    """{title rule ID: sorted tables} read by each rule's query and the saved functions it calls (closure)."""
    src = sources(pack)
    funcs = {os.path.basename(r)[:-5]: q for r, q in src.items() if "/functions/" in r}
    out = {}
    for r, q in src.items():
        if "/rules/" not in r:
            continue
        seen, todo, text = set(), [q], ""
        while todo:
            t = todo.pop()
            text += "\n" + t
            for a, fq in funcs.items():
                if a not in seen and re.search(r"\b%s\b" % re.escape(a), t):
                    seen.add(a)
                    todo.append(fq)
        out[os.path.basename(r).split("_")[0]] = sorted(t for t in TABLES if re.search(r"\b%s\b" % t, text))
    return out


def preflight_rule_map(text):
    out = {}
    for m in re.finditer(r'\d+, "(AIA-[A-Za-z0-9]+)", [12], dynamic\(\[([^\]]*)\]\)', text):
        out[m.group(1)] = sorted(re.findall(r'"([^"]+)"', m.group(2)))
    return out


def hygiene(rel, text, rt):
    probs = []
    if len(text) > LIMIT:
        probs.append("%s: %d characters > %d" % (rel, len(text), LIMIT))
    if re.search(r"\n[ \t]*\n", text.rstrip("\n") + "\n"):
        probs.append("%s: blank line (Advanced hunting ends the query there)" % rel)
    head = "\n".join(l for l in text.split("\n")[:12] if l.startswith("//"))
    if "Set in query" not in head or "READ-ONLY" not in head:
        probs.append("%s: header must say READ-ONLY and 'Set in query'" % rel)
    code = _code(text)
    if re.search(r"(?m)^\s*\.(set|append|drop|ingest|create|alter|delete|purge)\b|\bexternaldata\b|\bhttp_request|\bevaluate\b", code):
        probs.append("%s: not read-only (control command / external call)" % rel)
    if re.search(r"__AIA_[A-Za-z0-9_]+__", code):
        probs.append("%s: placeholder in the query" % rel)
    toks = [m.group(0) for m in rt._KQL_TOK.finditer(code)]
    if any(t in ('"', "'", "@") for t in toks):
        probs.append("%s: unterminated string" % rel)
    depth, pairs, stmts, cur = [], {")": "(", "]": "[", "}": "{"}, [], []
    for t in toks:
        if t.startswith("//"):
            continue
        if t in "([{" and len(t) == 1:
            depth.append(t)
        elif t in ")]}" and len(t) == 1:
            if not depth or depth.pop() != pairs[t]:
                probs.append("%s: unbalanced %s" % (rel, t))
                break
        if t == ";" and not depth:
            stmts.append(cur)
            cur = []
        else:
            cur.append(t)
    if depth:
        probs.append("%s: unclosed %s" % (rel, "".join(depth)))
    if not cur:
        probs.append("%s: no final tabular expression after the last ';'" % rel)
    for s in stmts:
        if not s or s[0] != "let":
            probs.append("%s: a statement before the final one is not a let (%s)" % (rel, " ".join(s[:4])))
    for s, _e, col in rt.watchlist_bare_reads(code):
        probs.append("%s: watchlist column %s read by name (use column_ifexists)" % (rel, col))
    for m in re.finditer(r"\(\s*(%s)\s*\|([^\n]*)" % "|".join(LOG_TABLES), code):
        if m.group(1) != "Usage" and "ago(" not in m.group(2):
            probs.append("%s: %s read without a time range in the query" % (rel, m.group(1)))
    return probs


def drift(texts, c, rt_map, keys):
    """Problems of the pre-flight texts against the canonical expressions."""
    probs = []
    p1, p2 = texts[QUERIES[0]], texts[QUERIES[1]]
    need2 = [("extend N = %s" % c["N"], "N"), ("extend DirOk = %s" % c["DIR"], "DIR"), ("V = %s" % c["V"], "V"),
             ("extend D = %s" % c["D"], "D"), (c["MODERAW"], "MODERAW"),
             (c["MODESET"], "MODESET"), (c["CLASS"], "CLASS"), (c["PILOT"], "PILOT"), (c["CLASSES"], "CLASSES")]
    for want, name in need2:
        if c.get(name) is None or want not in p2:
            probs.append("pre-flight 2 drifted from the rules: %s (want verbatim: %s)" % (name, (want or "")[:90]))
    for rel in (QUERIES[3], QUERIES[4]):
        for want in ("extend N = %s" % c["N"], "extend DirOk = %s" % c["DIR"]):
            if want not in texts[rel]:
                probs.append("%s: folder validation drifted from the rules" % rel)
        for want in ('strcat(Root, @"\\") matches regex %s' % c["BUILTIN"], 'strcat(Root, "/") matches regex %s' % c["BUILTIN"]):
            if c["BUILTIN"] is None or want not in texts[rel]:
                probs.append("%s: built-in root test is not the rules' regex on the ORIGINAL path" % rel)
    for rel in (QUERIES[3], QUERIES[4], QUERIES[5]):
        for want in ("let Workers = dynamic([%s]);" % c["WORKERS"], "let Java = dynamic([%s]);" % c["JAVA"],
                     "let JavaHint = dynamic([%s]);" % c["JAVAHINT"], 'FileName startswith "php-fpm" or (FileName in~ (Java) and ProcessCommandLine has_any (JavaHint))'):
            if want not in texts[rel]:
                probs.append("%s: web-worker list drifted from the rules (want verbatim: %s)" % (rel, want[:70]))
    # Role hosting (alert only): the same word predicate as the optional playbook (the hosting-role builder's text)
    pb = open(os.path.join(PACK_DIR[0], "microsoft", "sentinel", "playbook_AIA_FirewallBlock_OPTIONAL.json"), encoding="utf-8").read()
    hm = re.search(r"R matches regex @'([^']*hosting[^']*)'", pb)
    if not hm or 'R matches regex @"%s"' % hm.group(1) not in texts[QUERIES[1]]:
        probs.append("pre-flight 2 hosting-role predicate drifted from the playbook's")
    # Role vocabulary: pre-flight 4's list = the DEPLOY section 3 Role table (fixed vocabulary)
    dep = open(os.path.join(PACK_DIR[0], "docs/DEPLOY.md"), encoding="utf-8").read()
    ds = dep[dep.find("**Fill the `Role` column**"):]
    vocab = re.findall(r"(?m)^\s*\| \**`([a-z]+)`\**", ds.split("\n\n\n")[0][:4000])
    rm = re.search(r"let Roles = dynamic\(\[([^\]]*)\]\);", texts[QUERIES[5]])
    if not vocab or not rm or sorted(re.findall(r'"([^"]+)"', rm.group(1))) != sorted(set(vocab)):
        probs.append("pre-flight 4 Role vocabulary %s != DEPLOY's Role table %s" % (rm and rm.group(1), sorted(set(vocab))))
    if c.get("NET") is None or "| extend NetOk = %s" % c["NET"] not in texts[QUERIES[5]]:
        probs.append("pre-flight 4 drifted from the rules: InternalNet shape check (want verbatim: %s)" % (c.get("NET") or "")[:80])
    m = re.search(r"let Keys = dynamic\(\[([^\]]*)\]\);", p2)
    if not m or set(re.findall(r'"([^"]+)"', m.group(1))) != keys:
        probs.append("pre-flight 2 Keys != the keys of microsoft/sentinel/watchlist_AIA_Config.csv")
    for l in c["ID"]:
        if l not in p1:
            probs.append("pre-flight 1 identity map drifted from AIA_IdentityMap: %s" % l[:80])
    pm = preflight_rule_map(p1)
    if pm != rt_map:
        diff = sorted(set(pm.items()) ^ set((k, tuple(v)) for k, v in rt_map.items())) if False else \
            sorted(k for k in set(pm) | set(rt_map) if pm.get(k) != rt_map.get(k))
        probs.append("pre-flight 1 rule -> table map differs from the shipped rules for %s" % diff)
    return probs


# review 2026-12-13: a check is OK only on evidence - "unknown" (WARN) when its source has no rows.
SEMANTICS = (
    (0, "let Have = toscalar(TableState | where Rows > 0 | summarize make_set(T));", "OK needs rows in the recent window"),
    (0, 'data seen in the last ", ExistsText, " but not in the last ", RecentText', "history-only = WARN wording"),
    (1, "| summarize N = count(), Ok = make_set_if(HostKey, IsPilot and isnotempty(HostKey), 30),", "pilot check carries the row count"),
    (1, 'Status = iff(N == 0 or array_length(Ok) == 0 or array_length(IpOnly) > 0 or array_length(Odd) > 0, "WARN", "OK"),', "pilot check WARN on an empty list or no active pilot"),
    (1, 'Check = "Hosting hosts (INFO)", Status = iff(N == 0, "WARN", "OK"), Detail = case(N == 0, Empty, array_length(H) == 0, "none",', "hosting INFO row: unknown on an empty list"),
    (3, "  | extend Server = tolower(DeviceName), Key = tolower(Root)", "web-root evidence keeps full device names"),
    (4, "  | extend Server = tolower(DeviceName), Key = tolower(Root)", "web-root evidence (Defender) keeps full device names"),
    (3, 'extend Amb = not(Server contains ".") and coalesce(array_length(Fulls), 0) > 1', "short name resolved only when unique"),
    (3, 'iff(not(Server contains ".") and coalesce(array_length(Fulls), 0) == 1, tostring(Fulls[0]), Server)', "unique short name -> its device"),
    (3, 'Note = strcat("AMBIGUOUS NAME: check by hand', "ambiguous-name row"),
    (3, "union Found, Silent, Ambiguous", "ambiguous rows emitted"),
    (1, "union WlRows, PilotRows, ClassRows, HostingRows,", "hosting row emitted"),
    (1, "No pilot hosts: every rule will alert for EVERY host. Add Pilot=yes rows (with Host) before enabling rules, or accept district-wide scope deliberately.", "inactive-pilot wording"),
    (0, "// Needs Microsoft Sentinel (Sentinel Logs, or Advanced hunting in a workspace onboarded to the unified portal). Defender-only\n// tenants: use aia_find_webroots_defender.kql; the pre-flight queries don't apply.", "Sentinel-required header"),
    (1, "// Needs Microsoft Sentinel (Sentinel Logs, or Advanced hunting in a workspace onboarded to the unified portal). Defender-only\n// tenants: use aia_find_webroots_defender.kql; the pre-flight queries don't apply.", "Sentinel-required header"),
    (2, "// Needs Microsoft Sentinel (Sentinel Logs, or Advanced hunting in a workspace onboarded to the unified portal). Defender-only\n// tenants: use aia_find_webroots_defender.kql; the pre-flight queries don't apply.", "Sentinel-required header"),
    (5, "// Needs Microsoft Sentinel (Sentinel Logs, or Advanced hunting in a workspace onboarded to the unified portal). Defender-only\n// tenants: use aia_find_webroots_defender.kql; the pre-flight queries don't apply.", "Sentinel-required header"),
    (1, 'Status = iff(N == 0 or array_length(BadClass) > 0 or NoKey > 0 or array_length(Conflicts) > 0, "WARN", "OK"),', "class check WARN on an empty list"),
    (1, 'let Empty = "unknown: AIA_AssetClass missing, empty or still loading";', "empty-list wording"),
    (1, "Wait 10-15 min and check Settings > Watchlists for the alias. If the alias exists, upload rows through the portal; deploy the template", "missing-list fix: wait, then upload; template only for a missing alias"),
    (2, 'Check = "AIA rules running (enabled), 24 hours", Status = case(HA1 == 0 or A1 == 0, "WARN", Good == 0, "FAIL", "OK"),', "rule-ran check: AIA health rows and a successful run"),
    (2, "AIA rules ran but no successful run recorded: open the rule's Insights / health", "no-success wording"),
    (2, 'Status = case(HA1 == 0 or A1 == 0, "WARN", N > 0, "FAIL", "OK"),', "failure check needs AIA health rows"),
    (2, 'Status = iff(HA7 == 0 or A7 == 0 or N > 0, "WARN", "OK"),', "duplicate check needs AIA health rows"),
    (2, 'let A1 = toscalar(Aia | where TimeGenerated > ago(1d) | count);', "AIA row count"),
    (2, "| summarize arg_max(TimeGenerated, Status, Description), Runs = count(), Good = countif(Status =~ \"Success\"),", "per-rule LATEST run"),
    (2, 'Status = iff(LatestOk and AutoOff == 0, "OK", "FAIL"),', "per-rule OK only when the latest run succeeded"),
    (2, '"; enabled state: check the portal"', "enabled state = portal"),
    (2, 'AutoOff = countif(strcat(OperationName, " ", Description, " ", Reason) has "disabled")', "auto-disable events"),
    (5, '| summarize Iis = max(toint(FileName =~ "w3wp.exe")) by DeviceName | project Server = tolower(DeviceName), Iis)', "coverage: web servers keep full names"),
    (5, '(DeviceNetworkEvents | where Timestamp > ago(1d) | distinct DeviceName | project Server = tolower(DeviceName), T = "network")', "coverage: per-server network rows"),
    (5, '(DeviceFileEvents | where Timestamp > ago(1d) | distinct DeviceName | project Server = tolower(DeviceName), T = "file")', "coverage: per-server file rows"),
    (5, '(W3CIISLog | where TimeGenerated > ago(1d) | distinct Computer | project Server = tolower(Computer), T = "IIS log")', "coverage: per-server IIS rows"),
    (5, 'extend Miss = set_difference(iff(Iis == 1, dynamic(["network", "file", "IIS log"]), dynamic(["network", "file"])), iff(array_length(Ts) > 0, Ts, dynamic([])))', "coverage: sources missing per server"),
    (5, 'Detail = strcat("coverage unknown for ", Server, ": no ", strcat_array(Miss, " / "), " data from this server (24 h)")', "coverage: per-server wording"),
    (5, "union GapSummary, GapRows, AmbRows, CovRows, Net, RoleRows", "coverage: per-server rows emitted"),
    (5, 'extend Amb = not(Server contains ".") and coalesce(array_length(Fulls), 0) > 1', "coverage: short name resolved only when unique"),
    (5, 'Detail = strcat("AMBIGUOUS NAME: check by hand', "coverage: ambiguous-name row"),
    (5, '| mv-expand V = split(R, ";") to typeof(string)', "Role: ;-separated values"),
    (5, '| extend V = tolower(trim(@"\\s+", V))', "Role: each value whole, any case"),
    (5, '| where isnotempty(V) and not(V in (Roles))', "Role: values outside the vocabulary"),
    (5, 'Detail = strcat("Unknown Role value(s) ", strcat_array(Bad, ", "), " on ", Who, ": ignored. Use dc / scanner / management / hosting (e.g. write `hosting`, not `student hosting`).")', "Role: wording"),
    (1, 'R matches regex @"(?i)(^|;)[[:blank:]]*hosting[[:blank:]]*(;|$)"', "hosting predicate stays exactly (^|;)[[:blank:]]*hosting[[:blank:]]*(;|$) (review 9: tabs too)"),
    (2, 'union HealthRows, Ran, Failed, Dups, PerRule,', "per-rule rows are emitted"),
    (5, 'fn == "svchost.exe" and cmd has "ftpsvc"', "coverage: IIS FTP"),
    (5, 'fn == "cftpstes.exe"', "coverage: Globalscape EFT"),
    (5, 'fn in ("filezilla server.exe", "filezilla-server.exe")', "coverage: FileZilla Server"),
    (5, 'fn in ("sshd.exe", "sshd", "sftp-server.exe", "sftp-server")', "coverage: OpenSSH"),
    (5, 'csMethod in~ ("PUT", "MKCOL", "PROPFIND"', "coverage: WebDAV"),
    (5, "Files uploaded by FTP/SFTP/WebDAV are written by that service, not the web worker, so AIA-04a cannot see a web shell dropped this way at write time. Later activity may match AIA-01/02/03e/SEQ; not guaranteed.", "coverage: fix text"),
    (5, 'Status = iff(NWeb == 0 or NGap > 0 or NAmb > 0 or NCov > 0 or array_length(NoData) > 0, "WARN", "OK"),', "coverage: WARN on no web server, a gap, an ambiguous name, a server without its own telemetry or an empty table"),
    (5, 'NAmb > 0, strcat("coverage unknown until ambiguous names are resolved: "', "coverage: ambiguous-name wording"),
    (5, 'strcat("coverage unknown: ", strcat_array(NoData, ", "), " have no data in 24 h")', "coverage: unknown wording"),
    (0, "(DeviceNetworkInfo | where Timestamp > ago(26h) | project D = tolower(DeviceName))", "IIS identity: DeviceNetworkInfo identities"),
    (0, "Bad = make_set_if(Name, not(set_has_element(Dev, Id) or set_has_element(Dev, Name)), 20)", "IIS identity compared with Defender devices"),
    (0, 'Status = iff(array_length(Dev) == 0 or array_length(Bad) > 0, "WARN", "OK")', "IIS identity: WARN without Defender identity data"),
    (2, 'Status = iff(SA == 0, "WARN", "OK"),', "alert count needs SecurityAlert rows"),
    (2, '"no failure observed in ", Runs, " recorded AIA run(s)"', "'no failure observed' wording"),
    (2, '" verified successful: "', "'verified successful' wording"),
    (3, 'FolderPath contains @"\\bin\\"', "web-root finder: \\bin\\ by contains (not has)"),
    (4, 'FolderPath contains @"\\bin\\"', "web-root finder (Defender): \\bin\\ by contains (not has)"),
)
FORBIDDEN = ((0, "Rows > 0 or Was"), (5, 'tolower(tostring(split(DeviceName, ".")[0]))'), (5, 'tolower(tostring(split(Computer, ".")[0]))'), (3, 'Server = tolower(tostring(split(DeviceName, ".")[0]))'), (4, 'Server = tolower(tostring(split(DeviceName, ".")[0]))'),
             (3, 'Server = tolower(tostring(split(Computer, ".")[0]))'), (0, 'not(Name contains ".") and isempty(Full)'), (3, 'has @"\\bin\\"'), (4, 'has @"\\bin\\"'), (3, "BuiltIn = N matches"), (4, "BuiltIn = N matches"),
             (1, '"InternalNet" and isnotempty(V) | project'), (1, ". Deploy microsoft/sentinel/deploy/watchlists/"))


def semantics(texts):
    probs = []
    for i, want, what in SEMANTICS:
        if want not in texts[QUERIES[i]]:
            probs.append("%s: %s (expected text missing: %s)" % (QUERIES[i], what, want[:70]))
    for i, bad in FORBIDDEN:
        if bad in texts[QUERIES[i]]:
            probs.append("%s: forbidden text %s" % (QUERIES[i], bad))
    for rel in (QUERIES[3], QUERIES[4]):
        if r'extract(@"(?i)^(.+?)\\bin\\", 1, FolderPath)' not in texts[rel]:
            probs.append("%s: the \\bin\\ root extraction is missing" % rel)
    return probs


def behaviour(texts):
    """Run the pre-flight's own folder / InternalNet / rooted / built-in predicates (Python re = RE2 for these) on a battery."""
    probs = []
    p2, p4 = texts[QUERIES[1]], texts[QUERIES[5]]
    m = re.search(r'extend DirOk = N matches regex @"((?:[^"]|"")*)" and N !contains @"([^"]*)" and N !contains @"([^"]*)"', p2)
    r = re.search(r'extend Rooted = N matches regex @"((?:[^"]|"")*)" or V startswith "/"', p2)
    n = re.search(r'extend NetOk = V matches regex @"((?:[^"]|"")*)"', p4)
    if not (m and r and n):
        return ["behaviour: DirOk / Rooted (pre-flight 2) / NetOk (pre-flight 4) not found"]
    rx, bad1, bad2 = re.compile(m.group(1).replace('""', '"')), m.group(2), m.group(3)
    rrx, nrx = re.compile(r.group(1).replace('""', '"')), re.compile(n.group(1).replace('""', '"'))

    def norm(v):
        v = v.strip()
        return (re.sub(r"[\\/]+$", "", v.replace("/", "\\")) + "\\").lower()

    def ok(v):
        nv = norm(v)
        return bool(rx.search(nv)) and bad1 not in nv and bad2 not in nv

    def rooted(v):
        return bool(rrx.search(norm(v))) or v.strip().startswith("/")
    cases = {"D:\\Sites": (True, True), "d:/sites/": (True, True), "\\\\srv\\share\\web": (True, True),
             "/var/www/app": (True, True), " E:\\Web\\Portal\\ ": (True, True), "\\SharedData\\Websites\\": (True, False),
             "C:\\": (False, None), "C:": (False, None), "\\\\srv\\share": (False, None), "C:\\a\\*": (False, None),
             "C:\\a\\..\\b": (False, None), "C:\\a\\.\\b": (False, None), "Sites": (False, None), "\\": (False, None),
             "D:\\Si?tes": (False, None)}
    for v, (want_ok, want_root) in cases.items():
        if ok(v) != want_ok:
            probs.append("behaviour: folder %r valid=%s (want %s)" % (v, ok(v), want_ok))
        if want_ok and rooted(v) != want_root:
            probs.append("behaviour: folder %r rooted=%s (want %s)" % (v, rooted(v), want_root))
    for v, want in (("100.64.0.0/10", True), ("192.0.2.7", True), ("10.0.0.0-10.0.0.9", False), ("fd00::/8", False), ("", False)):
        if bool(nrx.search(v)) != want:
            probs.append("behaviour: InternalNet %r accepted=%s (want %s)" % (v, not want, want))
    # the stricter pre-flight 4 validity: octets 0-255 (parse_ipv4), prefix 0-32; Python emulation of the shipped text
    if 'isnotnull(parse_ipv4(tostring(split(V, "/")[0]))) and Pfx between (0 .. 32)' not in p4 or \
            'Pfx = iff(V contains "/", toint(split(V, "/")[1]), 32)' not in p4:
        probs.append("behaviour: pre-flight 4 InternalNet octet / prefix check missing")
    else:
        def valid(v):
            if not nrx.search(v):
                return False
            ip, _s, pf = v.partition("/")
            return all(0 <= int(o) <= 255 for o in ip.split(".")) and 0 <= int(pf or 32) <= 32
        for v, want in (("100.64.0.0/10", True), ("10.1.2.3", True), ("300.1.1.1", False), ("10.0.0.0/33", False),
                        ("10.0.0.0/99", False), ("0.0.0.0/0", True)):
            if valid(v) != want:
                probs.append("behaviour: InternalNet %r valid=%s (want %s)" % (v, valid(v), want))
    for rel in (QUERIES[3], QUERIES[4]):
        b = re.search(r'BuiltIn = strcat\(Root, @"\\"\) matches regex @"((?:[^"]|"")*)"', texts[rel])
        if not b:
            probs.append("behaviour: %s built-in test not found" % rel)
            continue
        brx = re.compile(b.group(1).replace('""', '"'))

        def builtin(root):
            return bool(brx.search(root + "\\")) or bool(brx.search(root + "/"))
        for root, want in (("/srv/wwwroot/site", False), ("/var/www/html", True), ("C:\\inetpub\\wwwroot\\app", True),
                           ("C:\\inetpub", True), ("D:\\Sites\\portal", False), ("/opt/htdocs", False)):
            if builtin(root) != want:
                probs.append("behaviour: %s built-in(%r)=%s (want %s)" % (rel, root, builtin(root), want))
    return probs


def _deploy_check(gen, out_dir):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = gen.main(["--check", "--out", out_dir])
    return rc, [l[len("PROBLEM "):] for l in buf.getvalue().splitlines() if l.startswith("PROBLEM ")]


PACK_DIR = [None]


def run(pack):
    PACK_DIR[0] = pack
    probs = []
    rt = _rt(pack)
    dep = os.path.join(pack, "microsoft", "sentinel", "deploy")
    gen = _load(os.path.join(dep, "gen_deploy.py"), "aia_chk_gen_deploy")
    rc, p = _deploy_check(gen, dep)
    probs += ["gen_deploy --check: %s" % x for x in p] + ([] if rc == 0 else ["gen_deploy --check exit %d" % rc])
    tmp = tempfile.mkdtemp(prefix="aia_chk_dep_")
    try:
        for sub in ("watchlists", "stage1-starter", "stage2-all"):
            shutil.copytree(os.path.join(dep, sub), os.path.join(tmp, sub))
        v = os.path.join(tmp, "stage1-starter", "aia_stage1_starter.json")
        t = open(v, encoding="utf-8").read()
        open(v, "w", encoding="utf-8").write(t.replace('"enabled": false', '"enabled": true', 1))
        if _deploy_check(gen, tmp)[0] == 0:
            probs.append("MUTATION SURVIVED: a stage-1 template with an enabled rule passed gen_deploy --check")
        open(v, "w", encoding="utf-8").write(t)
        # the watchlist shape at apiVersion 2023-02-01: source = 'Local file', no sourceType (checked on the generated text)
        files = gen.build()
        for name, old, new in (("source filename", '"source": "Local file"', '"source": "AIA_Config.csv"'),
                               ("sourceType", '"source": "Local file",', '"source": "Local file",\n        "sourceType": "Local file",')):
            bad = dict(files)
            bad["watchlists/AIA_Config.json"] = files["watchlists/AIA_Config.json"].replace(old, new, 1)
            if bad["watchlists/AIA_Config.json"] == files["watchlists/AIA_Config.json"] or not gen.problems(bad):
                probs.append("MUTATION SURVIVED: watchlist %s passed the gen_deploy shape check" % name)
        # saved functions are gated (a redeploy would replace district edits and change enabled rules)
        for rel in ("stage1-starter/aia_stage1_starter.json", "stage2-all/aia_stage2_all.json"):
            bad = dict(files)
            bad[rel] = files[rel].replace('"condition": "[parameters(\'deployFunctions_ReplacesExisting\')]",\n', "", 1)
            if bad[rel] == files[rel] or not gen.problems(bad):
                probs.append("MUTATION SURVIVED: an ungated saved function in %s passed gen_deploy --check" % rel)
        bad = dict(files)
        rel = "stage2-all/aia_stage2_all.json"
        bad[rel] = files[rel].replace('"deployFunctions_ReplacesExisting": {\n      "type": "Bool",\n      "defaultValue": false', '"deployFunctions_ReplacesExisting": {\n      "type": "Bool",\n      "defaultValue": true', 1)
        if bad[rel] == files[rel] or not gen.problems(bad):
            probs.append("MUTATION SURVIVED: stage 2 deployFunctions default true passed gen_deploy --check")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    texts = {}
    for rel in QUERIES:
        p = os.path.join(pack, rel)
        if not os.path.isfile(p):
            probs.append("%s missing" % rel)
            continue
        texts[rel] = open(p, encoding="utf-8", newline="").read()
        probs += hygiene(rel, texts[rel], rt)
    if len(texts) != len(QUERIES):
        return probs
    c, cp = canonical(pack)
    probs += cp
    if cp:
        return probs
    keys = rt._config_template_keys()
    rmap = rule_tables(pack)
    probs += drift(texts, c, rmap, keys)
    probs += behaviour(texts)
    probs += semantics(texts)
    smuts = [(0, "where Rows > 0 | summarize make_set(T));", "where Rows > 0 or Was | summarize make_set(T));"),
             (1, 'Status = iff(N == 0 or array_length(Ok) == 0 or array_length(IpOnly)', 'Status = iff(N == 0 or array_length(IpOnly)'),
             (2, "// Needs Microsoft Sentinel", "// Runs anywhere"),
             (1, 'Status = iff(N == 0, "WARN", "OK"), Detail = case(N == 0, Empty, array_length(H) == 0, "none",', 'Status = "OK", Detail = case(array_length(H) == 0, "none",'),
             (3, "  | extend Server = tolower(DeviceName), Key = tolower(Root)", '  | extend Server = tolower(tostring(split(DeviceName, ".")[0])), Key = tolower(Root)'),
             (3, "coalesce(array_length(Fulls), 0) > 1", "coalesce(array_length(Fulls), 0) > 99"),
             (2, 'Status = case(HA1 == 0 or A1 == 0, "WARN", Good == 0, "FAIL", "OK"),', 'Status = iff(HA1 == 0 or A1 == 0, "WARN", "OK"),'),
             (2, 'Status = case(HA1 == 0 or A1 == 0, "WARN", N > 0, "FAIL", "OK"),', 'Status = case(HA1 == 0, "WARN", N > 0, "FAIL", "OK"),'),
             (2, 'Status = iff(LatestOk and AutoOff == 0, "OK", "FAIL"),', 'Status = iff(Good > 0, "OK", "FAIL"),'),
             (5, "by DeviceName | project Server = tolower(DeviceName), Iis)", 'by DeviceName | project Server = tolower(tostring(split(DeviceName, ".")[0])), Iis)'),
             (5, 'fn == "cftpstes.exe"', 'fn == "eft.exe"'),
             (1, "Wait 10-15 min and check", "Deploy now and check"),
             (5, 'iff(NWeb == 0 or NGap > 0 or NAmb > 0 or NCov > 0 or array_length(NoData) > 0, "WARN", "OK")', 'iff(NWeb == 0 or NGap > 0, "WARN", "OK")'),
             (5, 'NAmb > 0 or NCov > 0 or', 'NAmb > 0 or'),
             (5, 'T = "IIS log")', 'T = "IIS")'),
             (5, 'NGap > 0 or NAmb > 0 or', 'NGap > 0 or'),
             (5, '| where isnotempty(V) and not(V in (Roles))', '| where isnotempty(V) and not(V has_any (Roles))'),
             (0, "not(set_has_element(Dev, Id) or set_has_element(Dev, Name))", 'not(Name contains ".") and isempty(Full)'),
             (2, 'Status = iff(SA == 0, "WARN", "OK"),', 'Status = "OK",'),
             (3, 'FolderPath contains @"\\bin\\"', 'FolderPath has @"\\bin\\"')]
    for i, old, new in smuts:
        t2 = dict(texts)
        t2[QUERIES[i]] = texts[QUERIES[i]].replace(old, new, 1)
        if t2[QUERIES[i]] == texts[QUERIES[i]]:
            probs.append("semantics mutation: target text not in %s" % QUERIES[i])
        elif not semantics(t2):
            probs.append("MUTATION SURVIVED: %s %r -> %r" % (QUERIES[i], old[:40], new[:40]))
    # mutations: every guarded expression, a blank line, a dropped table must be reported
    p2 = texts[QUERIES[1]]
    muts = [("N", p2.replace("extend N = tolower(", "extend N = (", 1)),
            ("DIR", p2.replace(' and N !contains @"\\.\\"', "", 1)),
            ("DIR regex", p2.replace("(\\\\[^\\\\/:*?\"\"<>|]+)+\\\\$", "(\\\\[^\\\\/:*?\"\"<>|]+)*\\\\$", 1)),
            ("V", p2.replace('V = trim(@"\\s+", ', 'V = (', 1)),
            ("D", p2.replace(")[-1])", ")[0])", 1)),
            ("MODESET", p2.replace('"ContainLight", "Full")', '"ContainLight", "Full", "full")', 1)),
            ("CLASS", p2.replace(' has "yes";', ' == "yes";', 1)),
            ("PILOT", p2.replace("IsPilot and isnotempty(HostKey)", "IsPilot", 1)),
            ("Keys", p2.replace('"InternalNet"]);', '"InternalNets"]);', 1))]
    for name, mt in muts:
        if mt == p2:
            probs.append("mutation %s: target text not found in pre-flight 2 (update checks/sentinel_preflight.py)" % name)
            continue
        t2 = dict(texts)
        t2[QUERIES[1]] = mt
        if not (drift(t2, c, rmap, keys) or behaviour(t2)):
            probs.append("MUTATION SURVIVED: pre-flight 2 %s changed, no drift reported" % name)
    p4 = texts[QUERIES[5]]
    for name, mt in (("NET prefix", p4.replace("(/\\d{1,2})?$", "(/\\d{1,3})?$", 1)),
                     ("octet check", p4.replace("isnotnull(parse_ipv4(", "isnotempty((", 1)),
                     ("prefix range", p4.replace("Pfx between (0 .. 32)", "Pfx between (0 .. 99)", 1))):
        t2 = dict(texts)
        t2[QUERIES[5]] = mt
        if mt == p4:
            probs.append("mutation %s: target text not found in pre-flight 4" % name)
        elif not (drift(t2, c, rmap, keys) or behaviour(t2)):
            probs.append("MUTATION SURVIVED: pre-flight 4 %s changed, no drift reported" % name)
    for i in (3, 4, 5):
        t2 = dict(texts)
        t2[QUERIES[i]] = texts[QUERIES[i]].replace('"apache2", "nginx", ', "", 1)
        if t2[QUERIES[i]] == texts[QUERIES[i]] or not drift(t2, c, rmap, keys):
            probs.append("MUTATION SURVIVED: nginx / apache2 dropped from the worker list of %s" % QUERIES[i])
    t2 = dict(texts)
    t2[QUERIES[5]] = texts[QUERIES[5]].replace('"management", "hosting"]);', '"management", "hosting", "iis"]);', 1)
    if t2[QUERIES[5]] == texts[QUERIES[5]] or not drift(t2, c, rmap, keys):
        probs.append("MUTATION SURVIVED: Role vocabulary widened in pre-flight 4")
    w = texts[QUERIES[3]]
    t2 = dict(texts)
    t2[QUERIES[3]] = w.replace('strcat(Root, @"\\") matches regex @"(?i)(\\\\inetpub', 'N matches regex @"(?i)(\\\\inetpub', 1)
    if t2[QUERIES[3]] == w or not (drift(t2, c, rmap, keys) or behaviour(t2)):
        probs.append("MUTATION SURVIVED: web-root built-in test moved off the original path")
    p1 = texts[QUERIES[0]]
    m1 = p1.replace('"SecurityAlert", "SecurityEvent", "W3CIISLog"])', '"SecurityAlert", "W3CIISLog"])', 1)
    t2 = dict(texts)
    t2[QUERIES[0]] = m1
    if m1 == p1 or not drift(t2, c, rmap, keys):
        probs.append("MUTATION SURVIVED: a table dropped from the pre-flight 1 rule map")
    if not hygiene(QUERIES[2], texts[QUERIES[2]].replace("\n", "\n\n", 1), rt):
        probs.append("MUTATION SURVIVED: a blank line passed the hygiene check")
    if not hygiene(QUERIES[3], texts[QUERIES[3]].replace("Folder(T:(", "Folder(T:((", 1).replace("let Folder = (T:(", "let Folder = (T:((", 1), rt):
        probs.append("MUTATION SURVIVED: an unbalanced bracket passed the hygiene check")
    return probs


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    pk = os.path.dirname(os.path.dirname(here))
    sys.path.insert(0, os.path.dirname(here))
    sys.path.insert(0, os.path.join(os.path.dirname(here), "emulations"))
    out = run(pk)
    for x in out:
        print("PROBLEM " + x)
    print("sentinel deploy / preflight: %s" % ("OK" if not out else "FAIL (%d)" % len(out)))
    sys.exit(1 if out else 0)
