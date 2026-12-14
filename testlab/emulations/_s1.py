"""Shared pieces of the SentinelOne (Singularity) STAR rule emulations (sentinelone/aia_star_rules.md). Not an emulation
(the leading _ keeps it out of discover()).

Three parts:
  1. BUILDERS - the S1QL 2.0 text of every rule, generated from the canonical step predicates (_kql.STEP_*, the Defender
     AIA-04a / AIA-04b literals). The production file carries the SAME text (sentinelone/aia_star_rules.md); each emulation
     lists its rule text in RULE_TEXT, so a production edit that is not mirrored here (or a change to the canonical step
     predicates that is not carried to the S1 rules) is drift and fails the run. Conversion KQL verbatim regex -> S1QL
     string: "" -> " (KQL quote), every backslash doubled, ' -> \\' (S1QL single-quoted strings; "a single \\ escapes the
     next char" - research sentinelone.md section 1).
  2. EVALUATOR - a small S1QL 2.0 boolean-filter interpreter for the subset the pack uses, with the documented semantics:
       =, in            case-SENSITIVE exact (event.type values are exact-case)
       in:anycase       case-insensitive exact
       contains         case-INsensitive substring; list form ('a','b') = OR; contains:matchcase = case-sensitive
       matches          Java regex (python re here: the pack's patterns use no construct where they differ), unanchored,
                        case-INsensitive by default; matches:matchcase = case-sensitive; list form = OR
       starts_with      case-insensitive prefix
       AND / OR / !( )  AND binds tighter than OR; a negation is always parenthesised (S1: an unparenthesised NOT
                        silently matches nothing - lint() refuses it)
     A missing field makes a predicate false (a typo never errors in S1; it silently never fires).
  3. EVENTS + ENGINES - the lab's Defender rows mapped to S1 Deep Visibility fields (event.type, src.process.* = the
     actor, src.process.parent.* = the actor's parent, tgt.process.* = the new process, tgt.file.path, agent.uuid,
     endpoint.name, src.process.storyline.id), the correlation-rule engine (entity window, sub-queries, matchInOrder) and
     the scheduled PowerQuery engine (run interval, fixed lookback, row-limit-safe two-stage group).

Approximations (named once, referenced from the emulation docstrings):
  * Storyline: S1 gives every descendant of a process the storyline of its root. The lab has no storyline id, so the
    emulation uses the web worker's process (DeviceId + the worker's ProcessId, seen as the actor or the actor's parent);
    rows without a visible worker use the actor's own id. Every rule that keys on the storyline also needs worker lineage,
    so the approximation only matters for rows the rules ignore.
  * Driver Load: the driver path is read from tgt.file.path [ASSUMPTION, see the rules file].
  * Scheduled rules run every runIntervalMinutes on a fixed lookbackWindowMinutes window aligned to the clock; the alert
    time is the run time (the PowerQuery output cannot name the completing event).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, ts, iso, is_worker  # noqa: E402,F401
import _kql  # noqa: E402
import _seq  # noqa: E402   (2026-12-13: the canonical NETRECON command predicates)

RULES_FILE = "sentinelone/aia_star_rules.md"

# ---------------------------------------------------------------------------------------------------------------------
# 1. BUILDERS
# ---------------------------------------------------------------------------------------------------------------------
WORKERS = ("w3wp.exe", "php-cgi.exe", "php.exe", "httpd.exe", "httpd", "apache2", "nginx", "nginx.exe", "tomcat.exe",
           "tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "tomcat11.exe")
JAVA = ("java.exe", "javaw.exe", "java")
APPSERVERS = ("catalina", "tomcat", "jboss", "wildfly", "weblogic", "websphere")
COMPILERS = ("vbc.exe", "csc.exe", "conhost.exe", "cvtres.exe", "VBCSCompiler.exe", "WerFault.exe")
WRITERS = ("certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "expand.exe", "extrac32.exe", "esentutl.exe")
ALLOW_HOSTS = ("__aia_allow_host_1__", "__aia_allow_host_2__")
DEPLOY_TOOLS = ("__AIA_DEPLOY_TOOL_1__", "__AIA_DEPLOY_TOOL_2__")
DEPLOY_FOLDERS = ("__AIA_EXCLUDE_DEPLOY_FOLDER_1__", "__AIA_EXCLUDE_DEPLOY_FOLDER_2__")
CMS_FOLDERS = ("__AIA_EXCLUDE_CMS_FOLDER_1__", "__AIA_EXCLUDE_CMS_FOLDER_2__")
REGEX_MAX = 1000          # S1: max regex length 1,000 bytes (research section 1)
SUBQUERY_MAX = 8192       # S1: a correlation sub-query <= 8,192 chars (research section 4)


def s1q(regex_kql):
    """KQL verbatim regex text -> the content of an S1QL single-quoted string."""
    return regex_kql.replace('""', '"').replace("\\", "\\\\").replace("'", "\\'")


def lst(values):
    return "(" + ", ".join("'%s'" % v.replace("\\", "\\\\").replace("'", "\\'") for v in values) + ")"


def m(field, regex_kql, matchcase=False):
    return "%s matches%s '%s'" % (field, ":matchcase" if matchcase else "", s1q(regex_kql))


def mlist(field, regexes_kql):
    return "%s matches (%s)" % (field, ", ".join("'%s'" % s1q(r) for r in regexes_kql))


DS = "dataSource.name = 'SentinelOne'"
PROC = "event.type = 'Process Creation'"
FILEEV = "event.type in ('File Creation', 'File Modification', 'File Rename')"
DRIVER = "event.type = 'Driver Load'"
LINEAGE = ("(src.process.name in:anycase %s OR src.process.name starts_with 'php-fpm' OR (src.process.name in:anycase %s "
           "AND src.process.cmdline contains %s) OR src.process.parent.name in:anycase %s OR src.process.parent.name "
           "starts_with 'php-fpm')" % (lst(WORKERS), lst(JAVA), lst(APPSERVERS), lst(WORKERS)))
NOCOMPILERS = ("!(tgt.process.name in:anycase %s) AND !(tgt.process.name in:anycase ('where.exe') AND tgt.process.cmdline "
               "contains 'dotnet')" % lst(COMPILERS))
ALLOW = "!(endpoint.name in:anycase %s)" % lst(ALLOW_HOSTS)

# step predicates on a Process Creation event (one per SPEC step; the canonical _kql regexes, case-insensitive matches)
P = {
    # review 10: KEY never on an output-only literal (KEY_LITERAL); READ (executable read) vs SEARCH: see _kql
    "KEY": "(%s AND !(%s))" % (m("tgt.process.cmdline", _kql.STEP_KEY), m("tgt.process.cmdline", _kql.KEY_LITERAL)),
    "PRIVESC": "(%s OR %s)" % (m("tgt.process.cmdline", _kql.STEP_PRIVESC), m("tgt.process.name", _kql.STEP_PRIVESC_FN)),
    "PERSIST": m("tgt.process.cmdline", _kql.SPERSIST),
    "IMPAIR": m("tgt.process.cmdline", _kql.STEP_IMPAIR_CMD),
    "DOWNLOAD": m("tgt.process.cmdline", _kql.SDL),
    # 2026-12-13 (design decision): NETRECON command form (AD / domain enumeration, scanners, ping / Test-Connection loops) ranks
    # between WRITE and RECON: `net group "Domain Admins" /domain` is NETRECON, never also RECON
    "NETRECON": "(%s OR %s)" % (m("tgt.process.name", _seq.NETRECON_FN), m("tgt.process.cmdline", _seq.NETRECON_CMD)),
    "RECON": "(%s OR %s)" % (m("tgt.process.name", _kql.STEP_RECON_FN), m("tgt.process.cmdline", _kql.STEP_RECON_CMD)),
    "VERIFY": "(%s OR %s OR %s)" % (m("tgt.process.name", _kql.STEP_VERIFY_FN), m("tgt.process.cmdline", _kql.STEP_VERIFY_CMD),
                                    m("tgt.process.cmdline", _kql.MARKER, matchcase=True)),
}
# AIA-04b (Defender literals): the three branches + the parsed page destination (quote-aware), split at the destination
# verb alternation so every regex stays under the 1,000-byte limit (the OR of the pieces = the Defender DEST regex)
CERTUTIL = r'(?i)[-/]decode(hex)?\b.*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
DECODE04 = r'(?i)(frombase64string|base64\s+(-d|--decode)|[-/]decode).*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
WRITE04 = r'(?i)\b(echo|set-content|out-file|add-content|writeallbytes|writealltext)\b.*\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)\b'
_DPREFIX = r'''(?i)^(([^""'^]|\^.|""[^""]*""|'[^']*')*|[^""']*\s[-/](c|command)\s+""([^""']|'[^']*')*)'''
_DVERBS = [r'''[-/]decode(hex)?\s+(-f\s+)?(""[^""]*""|'[^']*'|[^\s""']+)\s+''', r'>{1,2}\s*',
           r'\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?',
           r'''\b(set-content|out-file|add-content)\b([^|;&""']|""[^""]*""|'[^']*')*\s-(path|filepath|literalpath)\s+''',
           r'\b(writeallbytes|writealltext|appendalltext)\s*\(\s*']
_WR = r'(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)'
_EXT = r'\.(aspx|ashx|asmx|asp|cshtml|php[0-9]?|phtml|jsp|jspx)'
_DFORMS = r'''(""[^""]*%s[^""]*%s""|'[^']*%s[^']*%s'|[^\s""'<>|&;]*%s[^\s""'<>|&;]*%s)([\s""');&|,]|$)''' % (_WR, _EXT, _WR, _EXT, _WR, _EXT)
# two pieces (destination verbs 1-2 and 3-5): each stays under 1,000 bytes as written; their OR = the Defender DEST regex
DEST_PARTS = [_DPREFIX + "(" + "|".join(_DVERBS[:2]) + ")" + _DFORMS, _DPREFIX + "(" + "|".join(_DVERBS[2:]) + ")" + _DFORMS]
BRANCHES = "((tgt.process.name in:anycase ('certutil.exe') AND %s) OR %s OR %s)" % (
    m("tgt.process.cmdline", CERTUTIL), m("tgt.process.cmdline", DECODE04), m("tgt.process.cmdline", WRITE04))
PAGEDEST = ("%s AND %s AND !(src.process.name in:anycase %s) AND !(tgt.process.cmdline contains %s)" % (
    BRANCHES, mlist("tgt.process.cmdline", DEST_PARTS), lst(DEPLOY_TOOLS), lst(DEPLOY_FOLDERS)))
P["DECODE"] = "(%s AND %s)" % (PAGEDEST, m("tgt.process.cmdline", _kql.STEP_DECODE_VERB))
P["WRITE"] = "(%s AND !(%s))" % (PAGEDEST, m("tgt.process.cmdline", _kql.STEP_DECODE_VERB))
# for EXCLUDING the page steps from a lower-ranked step, the three AIA-04b branches without the destination parser are
# used: a superset of DECODE / WRITE, so an excluded event can never be counted twice (conservative: an event that only
# looks like a page write is no lower step either). Keeps every correlation sub-query under 8,192 characters.
P_EXCL = dict(P)
P_EXCL["DECODE"] = P_EXCL["WRITE"] = BRANCHES
# review 10: excluding KEY from a lower step uses the KEY predicate without its literal exclusion (a superset, like the
# page branches above): an output-only literal is then no lower step either (conservative), and the correlation
# sub-queries stay under 8,192 characters
P_EXCL["KEY"] = m("tgt.process.cmdline", _kql.STEP_KEY)
PRECEDENCE = ("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE", "NETRECON", "RECON", "VERIFY")

# AIA-04a page write (File Creation / Modification / Rename): Defender AIA-04a literals as S1QL
PAGE_EXT = r'(?i)\.(aspx|ashx|asmx|asp|asa|cer|cshtml|vbhtml|svc|php[0-9]?|phtml|phar|jsp|jspx|jspf)$'
WEBROOT = r'(?i)(\\inetpub\\|\\wwwroot\\|\\htdocs\\|\\webapps\\|/var/www/|__AIA_WEBROOT_1__|__AIA_WEBROOT_2__)'
JWORK = r'(?i)[\\/]work[\\/]Catalina[\\/]'
# 2026-12-13: the former downloader/decoder writer branch "(src.process.name in WRITERS AND src.process.parent.name in WORKERS
# AND tgt.file.path matches <hard-coded web roots>)" is dropped: it was a strict subset of LINEAGE's parent-is-worker clause
# (detection unchanged) and carried a web-root list without the __AIA_WEBROOT_n__ placeholders (the 04a pack issue). The
# page must still be in a web root through WEBROOT (with the placeholders) below. Also keeps every correlation sub-query
# under 8,192 characters with the bounded CMS clause.
FILE_LINEAGE = LINEAGE
# 2026-12-13: the CMS-folder exclusion is a BOUNDED folder prefix (was `contains`: any path containing the text): the written
# path starts with the configured folder + a backslash (starts_with is case-insensitive; S1 has no separator normalisation:
# Windows paths, the folder written without a trailing separator)
CMS_EXCL = " AND ".join("!(tgt.file.path starts_with '%s')" % s1q(f + "\\") for f in CMS_FOLDERS)
PAGEWRITE = ("%s AND %s AND !(tgt.file.path contains '%s') AND !(%s) AND %s AND %s AND %s" % (
    FILEEV, m("tgt.file.path", PAGE_EXT), s1q("\\Temporary ASP.NET Files\\"), m("tgt.file.path", JWORK), FILE_LINEAGE,
    m("tgt.file.path", WEBROOT), CMS_EXCL))
# a page written by a process whose own command line decodes or downloads is that DECODE / DOWNLOAD action (SPEC)
WRITER_ACTS = "(%s OR %s)" % (m("src.process.cmdline", _kql.STEP_DECODE_VERB), m("src.process.cmdline", _kql.SDL))

# AIA-06 host-scoped impairment (any lineage): tamper command / EDR-killer image on Process Creation, driver from a temp /
# ProgramData path or a known-vulnerable / killer driver name on Driver Load
TAMPER = r'(?i)(set-mppreference\b.*-disable|add-mppreference\b.*-exclusion|disablerealtimemonitoring|disableantispyware|\bsc(\.exe)?\s+(stop|delete|config)\s+(windefend|sense|wdfilter|wdboot|wdnissvc|mssense|sentinelagent|sentinelstaticengine)|fltmc(\.exe)?\s+unload|net\s+stop\s+(windefend|sense)|uninstall-windowsfeature\b.*defender|mpcmdrun(\.exe)?\b.*-removedefinitions)'
KILLER = r'(?i)^(edrsandblast|backstab|aukill|terminator|realblindingedr|edrkillshifter|killav|blackout|ghostdriver|spyboy|poortry|stonestop|edrsilencer)[^\\/]*\.(exe|dll|sys)$'
TEMPDIR = r'(?i)(\\windows\\temp\\|\\appdata\\local\\temp\\|\\programdata\\|\\users\\public\\|/tmp/|/var/tmp/|/dev/shm/)'
BADDRV = r'(?i)[\\/](rtcore64|gmer64|aswarpot|zam64|zamguard64|iqvw64e|dbutil_2_3|truesight|wsftprm|procexp152|kprocesshacker|viragt64|mhyprot2|edrsandblast|backstab|aukill|terminator|realblindingedr|edrkillshifter|killav|blackout|ghostdriver|spyboy|poortry|stonestop|edrsilencer)[^\\/]*\.sys$'
HOSTIMPAIR = "((%s AND (%s OR %s)) OR (%s AND (%s OR %s)))" % (
    PROC, m("tgt.process.cmdline", TAMPER), m("tgt.process.name", KILLER), DRIVER, m("tgt.file.path", TEMPDIR),
    m("tgt.file.path", BADDRV))


def neg(steps):
    """NOT any of `steps` (DECODE and WRITE share one superset clause, P_EXCL)."""
    out, seen = [], set()
    for s in steps:
        c = P_EXCL[s]
        if c not in seen:
            seen.add(c)
            out.append("!(%s)" % c)
    return " AND ".join(out)


def above(step):
    return PRECEDENCE[:PRECEDENCE.index(step)]


def proc_step(step, with_prec=True):
    """Process Creation event whose ONE step (SPEC precedence) is `step` (lineage, compiler exclusions, allowlist)."""
    parts = [DS, PROC, LINEAGE, NOCOMPILERS, ALLOW, P[step]]
    if with_prec and above(step):
        parts.append(neg(above(step)))
    return " AND ".join(parts)


def file_write_step():
    """File event = WRITE (AIA-04a predicate), except a writer whose own command line decodes / downloads."""
    return " AND ".join([DS, PAGEWRITE, ALLOW, "!%s" % WRITER_ACTS])


def group_step(steps):
    """Correlation sub-query: an event whose ONE step (precedence) lies in `steps` - steps must be CONTIGUOUS in the
    precedence order, so the condition is (any step of the group) AND NOT (any step ranked above the group)."""
    idx = sorted(PRECEDENCE.index(s) for s in steps)
    assert idx == list(range(idx[0], idx[-1] + 1)), "correlation groups must be contiguous in the precedence"
    top = PRECEDENCE[idx[0]]
    alts = [P[s] for s in steps if s not in ("DECODE", "WRITE")]
    if "DECODE" in steps and "WRITE" in steps:
        alts.append("(%s)" % PAGEDEST)          # DECODE OR WRITE = the page destination (decode verb or not)
    elif "DECODE" in steps or "WRITE" in steps:
        alts.append(P["DECODE" if "DECODE" in steps else "WRITE"])
    proc = " AND ".join([DS, PROC, LINEAGE, NOCOMPILERS, ALLOW, "(" + " OR ".join(alts) + ")"] +
                        ([neg(above(top))] if above(top) else []))
    if "WRITE" in steps:
        return "(%s) OR (%s)" % (proc, file_write_step())
    return proc


# rule texts (the paste-in S1QL / PowerQuery of every rule; the production file carries exactly these)
def r_aia01():
    # review 9: the marker rule applies the SPEC precedence like every step emitter (one event = one step)
    return " AND ".join([DS, PROC, LINEAGE, m("tgt.process.cmdline", _kql.MARKER, matchcase=True), ALLOW, neg(above("VERIFY"))])


# review 10: AIA-02k = the KEY SEARCH step signal (a targeted .config element search: ambiguous alone, alert only);
# an executable KEY READ is AIA-03
KEYREAD = "(%s AND !(%s))" % (m("tgt.process.cmdline", _kql.STEP_KEY_READ), m("tgt.process.cmdline", _kql.KEY_LITERAL))
STEP_SIGNAL_RULES = {"AIA-02k": "KEY", "AIA-02v": "VERIFY", "AIA-02r": "RECON", "AIA-02d": "DOWNLOAD", "AIA-02x": "PRIVESC",
                     "AIA-02p": "PERSIST", "AIA-02i": "IMPAIR"}


def r_aia02(rule):
    step = STEP_SIGNAL_RULES[rule]
    if step == "VERIFY":   # VERIFY by whoami / hostname only (the marker form is AIA-01)
        parts = [DS, PROC, LINEAGE, NOCOMPILERS, ALLOW,
                 "(%s OR %s)" % (m("tgt.process.name", _kql.STEP_VERIFY_FN), m("tgt.process.cmdline", _kql.STEP_VERIFY_CMD)),
                 neg(above("VERIFY"))]
        return " AND ".join(parts)
    if step == "KEY":
        return proc_step(step) + " AND !(%s)" % m("tgt.process.cmdline", _kql.STEP_KEY_READ)
    return proc_step(step)


# review 11 (design decision 2026-12-13): KEY tiers. AIA-03 = KEY PROVEN (the aspnet_regiis.exe process image - never
# a command-line string - with a decrypt / export switch on its own command line, worker lineage = parent or grandparent):
# the only KEY rule whose C/D/E copies may network-quarantine. AIA-03e = KEY EXPRESSION (the PowerShell key expression, never
# an output-only literal): High, page only, networkQuarantine false on every copy (S12 / S14).
KEYPROVEN = "(tgt.process.name in:anycase ('%s') AND %s)" % (_kql.KEY_PROVEN_FN, m("tgt.process.cmdline", _kql.KEY_PROVEN_SW))
KEYEXPR = "(%s AND !(%s))" % (m("tgt.process.cmdline", _kql.KEY_EXPRESSION), m("tgt.process.cmdline", _kql.KEY_LITERAL))


def r_aia03():
    return " AND ".join([DS, PROC, LINEAGE, KEYPROVEN, ALLOW])


def r_aia03e():
    return " AND ".join([DS, PROC, LINEAGE, KEYEXPR, ALLOW])


def r_aia04a():
    return " AND ".join([DS, PAGEWRITE, ALLOW])


def r_aia04b():
    return " AND ".join([DS, PROC, LINEAGE, PAGEDEST, ALLOW])


def anchor_proc_step():
    """AIA-06a anchor: a worker-lineage process step other than a page step (the step-signal predicates, no exclusion
    beyond the step rules' own)."""
    anyp = " OR ".join(P[s] for s in PRECEDENCE if s not in ("DECODE", "WRITE"))
    return "%s AND %s AND %s AND %s AND (%s)" % (DS, PROC, LINEAGE, ALLOW, anyp)


def anchor_page_step():
    """AIA-06b anchor: a page step - the AIA-04b process form (parsed destination) or the AIA-04a page write."""
    return "(%s AND %s AND %s AND %s AND %s) OR (%s AND %s AND %s)" % (DS, PROC, LINEAGE, ALLOW, PAGEDEST, DS, PAGEWRITE, ALLOW)


def r_aia06(rule):
    anchor = anchor_proc_step() if rule == "AIA-06a" else anchor_page_step()
    return [anchor, "%s AND %s" % (DS, HOSTIMPAIR)]


# AIA-SEQ correlation rules: three CONTIGUOUS precedence groups each (one event = one step, no event can satisfy two
# sub-queries, so all three matched = >= 3 distinct steps)
# 2026-12-13: NETRECON (command form) joins the discovery group of c1 / c3 (each group stays contiguous in the precedence;
# c2 keeps its groups - adding NETRECON to its first group would exceed the 8,192-character sub-query limit - and its RECON
# sub-query now excludes NETRECON through the precedence)
SEQ_CORR = {
    "AIA-SEQ-c1": [("KEY", "PRIVESC", "PERSIST", "IMPAIR"), ("DOWNLOAD", "DECODE", "WRITE"), ("NETRECON", "RECON", "VERIFY")],
    "AIA-SEQ-c2": [("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE"), ("RECON",), ("VERIFY",)],
    "AIA-SEQ-c3": [("DOWNLOAD",), ("DECODE", "WRITE"), ("NETRECON", "RECON", "VERIFY")],
}


def r_seq_corr(rule):
    return [group_step(g) for g in SEQ_CORR[rule]]


def seq_let():
    """PowerQuery classification: one step per event in the SPEC precedence (a conditional chain)."""
    lines = ["| let step = "]
    for s in PRECEDENCE:
        if s == "DECODE":
            cond = "%s AND %s AND %s" % (PROC, PAGEDEST, m("tgt.process.cmdline", _kql.STEP_DECODE_VERB))
        elif s == "WRITE":     # the chain is ordered: a page destination without a decode verb (DECODE matched above)
            cond = "(%s AND %s) OR (%s AND !%s)" % (PROC, PAGEDEST, PAGEWRITE, WRITER_ACTS)
        else:
            cond = "%s AND %s" % (PROC, P[s])
        lines.append("    (%s) ? '%s' :" % (cond, s))
    lines.append("    ''")
    return "\n".join(lines)


def seq_base():
    return "%s AND ((%s AND %s AND %s AND %s) OR (%s AND %s))" % (DS, PROC, LINEAGE, NOCOMPILERS, ALLOW, PAGEWRITE, ALLOW)


SEQ_SCHED_KEYS = {"AIA-SEQ-ep": "agent.uuid, endpoint.name", "AIA-SEQ-sl": "agent.uuid, endpoint.name, src.process.storyline.id"}


# review 9 (window exactness, de-dup): every run (5 min) reads a 75-min lookback (60-min window + 5-min schedule +
# 10-min ingestion lag) and ignores the newest 10 min (not yet complete).
# review 12 (2026-12-13): the window is evaluated at EACH candidate window end (a step event), never as one span over
# the whole lookback. The former form grouped each step over the lookback and compared its OLDEST with its NEWEST event, so
# a retained early repeat of a step (VERIFY at min 0 and 12, RECON 30, WRITE 65) made the span 65 min and hid a valid
# 53-min chain. Now: `ends` = the candidate window ends of this run's 5-min slice (the first event of each step per key in
# the slice - a later repeat of the same step in the slice can never be a NEWLY eligible end), `steps` = every step event
# of the lookback; joined per key, each end keeps only the step events in [end - 60 min, end] (the latest occurrence of
# each step inside the window represents it), and the end is reported when it holds >= 3 distinct steps while the steps
# strictly before it in the same window are < 3 (the end that brings the distinct count to 3: each window end once).
SEQ_LAG = "| filter timestamp <= now() - 10m"
SEQ_SLICE = "| filter timestamp > now() - 15m"
SEQ_WIN = "| filter timestamp >= end - 60m"
SEQ_UPTO = "| filter timestamp <= end"
SEQ_BEFORE = "| let before = timestamp < end ? 1 : 0"
SEQ_NEW = "| filter prior < 3"
SEQ_CAP = 100          # the PowerQuery result limit of the scheduled rules (AIA-SEQ-cap alerts at 80 % of it)
SEQ_CAP_ROWS = 800     # AIA-SEQ-cap part 1: step events / joined rows near the ~1,000 intermediate-row limit


def seq_steps_sub():
    """The `steps` sub-query: every worker-lineage step event of the lookback, one step per event (SPEC precedence)."""
    return [seq_base(), seq_let(), "| filter step != ''"]


def seq_join(rule):
    """The join of candidate window ends with the step events of the same key (the first stage of the scheduled rule)."""
    keys = SEQ_SCHED_KEYS[rule]
    return (["| join", "  ends = ("] + seq_steps_sub() +
            [SEQ_LAG, SEQ_SLICE, "| group end = oldest(timestamp) by %s, step" % keys, "| columns %s, end" % keys, "  ),",
             "  steps = ("] + seq_steps_sub() + ["| columns %s, step, timestamp" % keys, "  )", "  on %s" % keys])


def r_seq_sched(rule, limit=True):
    keys = SEQ_SCHED_KEYS[rule]
    lines = seq_join(rule) + [
        SEQ_UPTO, SEQ_WIN, SEQ_BEFORE,
        "| group last = newest(timestamp), prior = max(before) by %s, end, step" % keys,
        "| group steps = count(), prior = sum(prior), first = min(last), step_list = array_agg_distinct(step) by %s, end" % keys,
        "| filter steps >= 3", SEQ_NEW]
    return "\n".join(lines + (["| limit %d" % SEQ_CAP] if limit else []))


# review 12 (finding 2): the AIA-SEQ-cap health queries are DERIVED from the shipped sequence query text (never built
# from the predicates separately - the former cap queries carried older KEY / WRITE predicates while the lab built them
# from the current ones). run_tests.py S12c applies the same derivation to the production file's own AIA-SEQ-ep block and
# compares the shipped cap blocks with it (mutation-tested).
def cap_from_seq(seq_text):
    """(part 1a, part 1b, part 2) health queries from a scheduled AIA-SEQ query text:
      1a = its `steps` sub-query (every step event of the lookback) counted: >= SEQ_CAP_ROWS events = near the row limit;
      1b = its join (the first stage) counted: >= SEQ_CAP_ROWS joined rows;
      2  = the whole query without its result limit, counted: >= 80 % of SEQ_CAP qualifying window ends."""
    lines = seq_text.split("\n")
    i = lines.index("  steps = (")
    j = lines.index("  )", i)
    k = next(n for n, ln in enumerate(lines) if ln.startswith("  on "))
    p1a = lines[i + 1:j] + ["| group events = count()", "| filter events >= %d" % SEQ_CAP_ROWS]
    p1b = lines[:k + 1] + ["| group rows = count()", "| filter rows >= %d" % SEQ_CAP_ROWS]
    p2 = [ln for ln in lines if not ln.startswith("| limit ")] + ["| group qualifying = count()",
                                                                  "| filter qualifying >= %d" % (SEQ_CAP * 8 // 10)]
    return "\n".join(p1a), "\n".join(p1b), "\n".join(p2)


def r_seq_cap():
    """Health check part 1a / 1b: step events and joined rows of the deployed AIA-SEQ-ep pipeline near the row limit."""
    a, b, _c = cap_from_seq(r_seq_sched("AIA-SEQ-ep"))
    return a, b


def r_seq_cap_results():
    """Health check part 2 (review 9): QUALIFYING results of the endpoint rule (the same pipeline without its limit)
    approaching the result cap - a run with >= 80 % of SEQ_CAP qualifying window ends may be silently cut at the cap."""
    return cap_from_seq(r_seq_sched("AIA-SEQ-ep"))[2]


# ---- 2026-12-13 (design addition): AIA-14 NETRECON - the endpoint itself conducting network reconnaissance ---------
# AIA-14c: the command form under the worker lineage (single event, precedence applied: one event = one step; it is also
# the NETRECON step of the AIA-SEQ correlation / scheduled rules). AIA-14i / 14p / 14l: the network-burst forms as
# scheduled PowerQuery rules over IP Connect events (ALERT ONLY: scheduled rules carry no response; the burst is not an
# event-level step, so it is not a sequence input on S1 - documented). Internal destinations = RFC 1918 + the district's
# own prefixes (__AIA_INTERNAL_PREFIX_n__); allowlisted endpoints (names / addresses) are never a source.
ALLOW_IPS = ("__aia_allow_ip_1__", "__aia_allow_ip_2__")
INTERNAL = r'^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|__AIA_INTERNAL_PREFIX_1__|__AIA_INTERNAL_PREFIX_2__)'
NETCONN = "event.type = 'IP Connect' AND event.network.direction = 'OUTGOING'"
NET_BASE = "%s AND %s AND %s AND %s AND !(src.ip.address in %s)" % (DS, NETCONN, m("dst.ip.address", INTERNAL), ALLOW,
                                                                    lst(ALLOW_IPS))
LDAP_PORTS = ("389", "636", "3268", "3269")
NET14 = {   # rule -> (filter, stage-1 group, stage-2 group, threshold filter) - the paste-in PowerQuery lines
    "AIA-14i": (NET_BASE, "| group first = oldest(timestamp) by agent.uuid, endpoint.name, dst.ip.address",
                "| group ips = count() by agent.uuid, endpoint.name", "| filter ips >= 20"),
    "AIA-14p": (NET_BASE, "| group first = oldest(timestamp) by agent.uuid, endpoint.name, dst.ip.address, dst.port.number",
                "| group ports = count() by agent.uuid, endpoint.name, dst.ip.address", "| filter ports >= 15"),
    "AIA-14l": ("%s AND dst.port.number in %s AND src.process.parent.name in:anycase %s" % (NET_BASE, lst(LDAP_PORTS), lst(WORKERS)),
                "| group n = count() by agent.uuid, endpoint.name", None, "| filter n >= 30"),
}
NET14_RUN = '"runIntervalMinutes": 1'
NET14_LOOK = '"lookbackWindowMinutes": 5'


def r_aia14c():
    return proc_step("NETRECON")


def r_aia14_sched(rule):
    f, g1, g2, thr = NET14[rule]
    return "\n".join([f, g1] + ([g2] if g2 else []) + [thr, "| limit 100"])


# ---------------------------------------------------------------------------------------------------------------------
# 2. EVALUATOR
# ---------------------------------------------------------------------------------------------------------------------
_TOK = re.compile(r"""\s*(?:(?P<str>'(?:\\.|[^'\\])*')|(?P<op>!=|=|\(|\)|,|!)|(?P<word>[A-Za-z_#][A-Za-z0-9_.#:\-]*|\*))""")
_OPS = {"=", "!=", "in", "in:anycase", "contains", "contains:matchcase", "contains:anycase", "matches", "matches:matchcase",
        "starts_with", "starts_with:matchcase", "ends_with", "ends_with:matchcase"}
_RX = {}


def unq(s):
    """S1QL string literal (with quotes) -> value: a backslash escapes the next character."""
    body, out, i = s[1:-1], [], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            out.append(body[i + 1])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def tokenize(text):
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        mo = _TOK.match(text, pos)
        if not mo or mo.end() == pos:
            raise ValueError("S1QL tokenizer stuck at %r" % text[pos:pos + 40])
        pos = mo.end()
        if mo.group("str") is not None:
            out.append(("str", unq(mo.group("str"))))
        elif mo.group("op") is not None:
            out.append(("op", mo.group("op")))
        elif mo.group("word") is not None:
            w = mo.group("word")
            out.append(("kw", w.upper()) if w.upper() in ("AND", "OR", "NOT") else ("word", w))
    return out


class _P:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def expr(self):
        node = self.andx()
        while self.peek() == ("kw", "OR"):
            self.take()
            node = ("or", node, self.andx())
        return node

    def andx(self):
        node = self.unary()
        while self.peek() == ("kw", "AND"):
            self.take()
            node = ("and", node, self.unary())
        return node

    def unary(self):
        k = self.peek()
        if k in (("op", "!"), ("kw", "NOT")):
            self.take()
            if self.peek() != ("op", "("):
                raise ValueError("S1QL: a negation must be parenthesised")
            return ("not", self.unary())
        if k == ("op", "("):
            self.take()
            node = self.expr()
            if self.take() != ("op", ")"):
                raise ValueError("S1QL: missing )")
            return node
        return self.pred()

    def pred(self):
        kind, field = self.take()
        if kind != "word":
            raise ValueError("S1QL: field expected, got %r" % field)
        k2, op = self.take()
        if op not in _OPS:
            raise ValueError("S1QL: operator expected after %s, got %r" % (field, op))
        if self.peek() == ("op", "("):
            self.take()
            vals = []
            while True:
                kk, v = self.take()
                if kk != "str":
                    raise ValueError("S1QL: string expected in list")
                vals.append(v)
                nxt = self.take()
                if nxt == ("op", ")"):
                    break
                if nxt != ("op", ","):
                    raise ValueError("S1QL: , or ) expected")
        else:
            kk, v = self.take()
            if kk == "word" and v == "*":
                vals = ["*"]
            elif kk != "str":
                raise ValueError("S1QL: value expected after %s %s" % (field, op))
            else:
                vals = [v]
        return ("pred", field, op, vals)


_PARSED = {}


def parse(text):
    if text not in _PARSED:
        p = _P(tokenize(text))
        node = p.expr()
        if p.i != len(p.t):
            raise ValueError("S1QL: trailing tokens at %r" % (p.t[p.i:p.i + 3],))
        _PARSED[text] = node
    return _PARSED[text]


def _rx(pat, cs):
    k = (pat, cs)
    if k not in _RX:
        _RX[k] = re.compile(pat, 0 if cs else re.I)
    return _RX[k]


def _eval(node, ev):
    kind = node[0]
    if kind == "and":
        return _eval(node[1], ev) and _eval(node[2], ev)
    if kind == "or":
        return _eval(node[1], ev) or _eval(node[2], ev)
    if kind == "not":
        return not _eval(node[1], ev)
    _k, field, op, vals = node
    v = ev.get(field)
    if vals == ["*"]:
        return (v is not None) == (op == "=")
    if v is None:
        return False
    v = str(v)
    if op == "=":
        return v == vals[0]
    if op == "!=":
        return v != vals[0]
    if op == "in":
        return v in vals
    if op == "in:anycase":
        return v.lower() in [x.lower() for x in vals]
    if op in ("contains", "contains:anycase"):
        return any(x.lower() in v.lower() for x in vals)
    if op == "contains:matchcase":
        return any(x in v for x in vals)
    if op in ("matches", "matches:matchcase"):
        return any(_rx(x, op.endswith("matchcase")).search(v) for x in vals)
    if op == "starts_with":
        return any(v.lower().startswith(x.lower()) for x in vals)
    if op == "starts_with:matchcase":
        return any(v.startswith(x) for x in vals)
    if op == "ends_with":
        return any(v.lower().endswith(x.lower()) for x in vals)
    if op == "ends_with:matchcase":
        return any(v.endswith(x) for x in vals)
    raise ValueError(op)


def evaluate(text, ev):
    return _eval(parse(text), ev)


_ALLOW_LIST = lst(ALLOW_HOSTS)


def fill(text, ctx):
    """The district's placeholder values: __aia_allow_host_n__ = the allowlist's host entries (as the Defender / Sentinel
    emulations apply AIA_Allowlist). Other placeholders stay unset (they match nothing, as in an undeployed rule)."""
    hosts = sorted(h for h in getattr(ctx, "allow", ()) if h and not re.match(r"^[\d.:/a-fA-F]+$", h))
    text = text.replace(_ALLOW_LIST, lst(hosts)) if hosts else text
    # 2026-12-13: allowlisted source addresses (AIA-14) and the lab's internal range (192.0.2.0/24) as the district prefix
    ips = sorted(h for h in getattr(ctx, "allow", ()) if h and re.match(r"^[\d.:a-fA-F]+$", h))
    if ips:
        text = text.replace(lst(ALLOW_IPS), lst(ips))
    # 2026-12-13: the CMS folders the scenario configures (ctx.placeholders; the district writes the folder path, S1-escaped)
    for f in CMS_FOLDERS:
        v = (getattr(ctx, "placeholders", None) or {}).get(f)
        if v:
            text = text.replace(f, s1q(v.rstrip("\\/")))
    return text.replace("__AIA_INTERNAL_PREFIX_1__", "192\\\\.0\\\\.2\\\\.")


def lint(text, sub_max=None):
    """S1 authoring limits the pack must respect (run_tests.py config invariants): parses; every regex <= 1,000 bytes;
    no S1QL 1.0 tokens (ContainsCIS, In Contains Anycase ...: accepted at create and match nothing); every negation
    parenthesised (the parser refuses the bare form); optional sub-query length limit. Returns a list of problems."""
    probs = []
    try:
        node = parse(text)
    except ValueError as e:
        return ["does not parse: %s" % e]
    if re.search(r"\b(ContainsCIS|In Contains|In Anycase|RegExp)\b", text):
        probs.append("S1QL 1.0 operator token in a 2.0 body")

    def walk(n):
        if n[0] in ("and", "or"):
            walk(n[1])
            walk(n[2])
        elif n[0] == "not":
            walk(n[1])
        elif n[2].startswith("matches"):
            for x in n[3]:
                b = len(x.replace("\\", "\\\\").replace("'", "\\'").encode("utf-8"))   # as written (escaped)
                if b > REGEX_MAX:
                    probs.append("regex of %d bytes > %d: %s" % (b, REGEX_MAX, x[:50]))
    walk(node)
    if sub_max and len(text) > sub_max:
        probs.append("sub-query of %d chars > %d" % (len(text), sub_max))
    return probs


# ---------------------------------------------------------------------------------------------------------------------
# 3. EVENTS + ENGINES
# ---------------------------------------------------------------------------------------------------------------------
FILE_TYPES = {"FileCreated": "File Creation", "FileModified": "File Modification", "FileRenamed": "File Rename"}


def _storyline(r):
    dev = r.get("DeviceId") or r.get("DeviceName")
    if is_worker(r.get("InitiatingProcessFileName"), r.get("InitiatingProcessCommandLine")):
        return "%s:%s" % (dev, r.get("InitiatingProcessId"))
    if is_worker(r.get("InitiatingProcessParentFileName")):
        return "%s:%s" % (dev, r.get("InitiatingProcessParentId"))
    return "%s:%s" % (dev, r.get("InitiatingProcessId"))


def events(tables):
    """Lab Defender rows -> S1 Deep Visibility events (cached on the tables dict)."""
    if "_s1" in tables:
        return tables["_s1"]
    out = []

    def base(r, et, cat):
        return {"t": ts(r.get("Timestamp")), "dataSource.name": "SentinelOne", "event.type": et, "event.category": cat,
                "agent.uuid": r.get("DeviceId"), "endpoint.name": host_key(r.get("DeviceName")),
                "src.process.name": r.get("InitiatingProcessFileName"),
                "src.process.cmdline": r.get("InitiatingProcessCommandLine"),
                "src.process.image.path": r.get("InitiatingProcessFolderPath"),
                "src.process.parent.name": r.get("InitiatingProcessParentFileName"),
                "src.process.user": r.get("InitiatingProcessAccountName"),
                "src.process.storyline.id": _storyline(r), "_row": r}
    for r in tables.get("DeviceProcessEvents", []):
        e = base(r, "Process Creation", "process")
        e.update({"tgt.process.name": r.get("FileName"), "tgt.process.cmdline": r.get("ProcessCommandLine"),
                  "tgt.process.image.path": r.get("FolderPath")})
        out.append(e)
    for r in tables.get("DeviceFileEvents", []):
        et = FILE_TYPES.get(r.get("ActionType"))
        if not et:
            continue
        e = base(r, et, "file")
        e.update({"tgt.file.path": r.get("FolderPath"), "tgt.file.sha1": r.get("SHA1")})
        out.append(e)
    for r in tables.get("DeviceNetworkEvents", []):   # 2026-12-13: outbound connections / attempts (AIA-14)
        if r.get("ActionType") in ("ConnectionSuccess", "ConnectionFailed", "ConnectionAttempt"):
            e = base(r, "IP Connect", "ip")
            e.update({"event.network.direction": "OUTGOING", "src.ip.address": r.get("LocalIP"),
                      "dst.ip.address": r.get("RemoteIP"), "dst.port.number": str(r.get("RemotePort"))})
            out.append(e)
    for r in tables.get("DeviceEvents", []):
        if r.get("ActionType") == "DriverLoad":
            fp, fn = r.get("FolderPath") or "", r.get("FileName") or ""
            e = base(r, "Driver Load", "driver")
            e["tgt.file.path"] = fp if fp.lower().endswith(fn.lower()) else fp.rstrip("\\") + "\\" + fn
            out.append(e)
    out.sort(key=lambda e: e["t"] or 0)
    tables["_s1"] = out
    return out


def classify(ev, step_texts):
    """The ONE step of an event under the SPEC precedence, given {step: S1QL condition} (the scheduled rule's let)."""
    for s in PRECEDENCE:
        if s in step_texts and evaluate(step_texts[s], ev):
            return s
    return None


def correlation(evs, subqueries, window_min, entity, in_order=False, dedupe=None):
    """S1 correlation rule: per entity value, fire at the event that leaves every sub-query matched (>= 1) inside the
    window ending at that event (matchInOrder: the sub-queries' first matches in order). Returns
    [(entity, t_fire, [(subquery index, event), ...])], once per entity per `dedupe` seconds (default = the window)."""
    w = window_min * 60
    dedupe = w if dedupe is None else dedupe
    hits = []
    for e in evs:
        idx = [i for i, q in enumerate(subqueries) if evaluate(q, e)]
        if idx:
            hits.append((e, idx))
    by = {}
    for e, idx in hits:
        by.setdefault(entity(e), []).append((e, idx))
    out = []
    for key, items in by.items():
        last = None
        for j, (e, _idx) in enumerate(items):
            win = [(x, ix) for x, ix in items[:j + 1] if e["t"] - w <= x["t"] <= e["t"]]
            got = {}
            for x, ix in win:
                for i in ix:
                    got.setdefault(i, x)
            if len(got) < len(subqueries):
                continue
            if in_order and any(got[i]["t"] > got[i + 1]["t"] for i in range(len(subqueries) - 1)):
                continue
            if last is not None and e["t"] - last < dedupe:
                continue
            last = e["t"]
            out.append((key, e["t"], sorted(got.items())))
    return out


def scheduled_runs(evs, interval_min, lookback_min):
    """Run times (epoch s, clock-aligned to the interval) that can see at least one of the events."""
    if not evs:
        return []
    iv, lb = interval_min * 60, lookback_min * 60
    t0 = min(e["t"] for e in evs)
    t1 = max(e["t"] for e in evs) + lb
    r = (int(t0 // iv) + 1) * iv
    out = []
    while r <= t1 + iv:
        out.append(r)
        r += iv
    return out
