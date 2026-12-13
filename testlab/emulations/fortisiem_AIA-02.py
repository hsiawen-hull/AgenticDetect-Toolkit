"""FortiSIEM rules "AIA-02v/r/d/x/p/i Medium: risky step under a web worker [step=...]" (### AIA-02, 2026-12-13, SPEC
"High = sequence"): the round-1 "3 stages in 120 s" High is superseded by AIA-SEQ; the stage classes are re-cut into
the SPEC steps, one Medium rule per step, one incident per step event (COUNT(*) >= 1 / hostName, command, 120 s), each
<PROC> AND <LINEAGE> (no app-pool identity) AND the step's <STEP:X> filter, whose NOT <ABOVE:X> clauses apply the SPEC
precedence (one event = one step; emulated by _fortisiem.host_step). 02v = VERIFY by whoami / hostname without a marker
(the marker form is AIA-01).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["sysmon:1"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-02)"
RULES = ["AIA-02k", "AIA-02v", "AIA-02r", "AIA-02d", "AIA-02x", "AIA-02p", "AIA-02i"]
STEP_RULES = (("KEY", "AIA-02k Medium: web worker searched a config for key elements [step=KEY]"),
              ("VERIFY", "AIA-02v Medium: web worker ran whoami / hostname [step=VERIFY]"),
              ("RECON", "AIA-02r Medium: web worker ran recon [step=RECON]"),
              ("DOWNLOAD", "AIA-02d Medium: web worker ran a download cradle [step=DOWNLOAD]"),
              ("PRIVESC", "AIA-02x Medium: web worker ran a privilege / credential tool [step=PRIVESC]"),
              ("PERSIST", "AIA-02p Medium: web worker created persistence [step=PERSIST]"),
              ("IMPAIR", "AIA-02i Medium: web worker impaired defences [step=IMPAIR]"))
DEFS = ['`<STEP:KEY>` = `command REGEXP "<STP_KEY>" AND NOT command REGEXP "<STP_KEYLIT>"`',
        '`<STEP:PRIVESC>` = `( command REGEXP "<STP_PRIVESC>" OR procName REGEXP "<STP_PRIVIMG>" ) AND NOT <STEP:KEY>`',
        '`<STEP:PERSIST>` = `command REGEXP "<STP_PERS>" AND NOT <ABOVE:PERSIST>`',
        '`<STEP:RECON>` = `command REGEXP "<STP_RECON>" AND NOT <ABOVE:RECON>`',
        '`<STEP:VERIFY>` = `( command REGEXP\n  "<STP_VERIFY>" OR command REGEXP "<MARKER>" ) AND NOT <ABOVE:VERIFY>`',
        'OR command REGEXP "<STP_PERS>" OR command REGEXP "<STP_IMPAIR>" OR command REGEXP "<STP_DL>" OR ( procName REGEXP\n  "<PAGEPROC>" AND command REGEXP "<DESTPAGE>" ) OR command REGEXP "<STP_NETRECON>" OR procName REGEXP "<STP_NETRIMG>" )`',
        F.STP_VERIFY, F.STP_RECON, F.STP_DL, F.STP_PERS, F.STP_PRIVESC, F.STP_PRIVIMG, F.STP_KEY, F.STP_KEYLIT, F.STP_KEYREAD, F.STP_IMPAIR,
        F.STP_DECVERB, F.PAGEPROC, F.MARKER]
RULE_TEXT = ["`%s`" % n for _s, n in STEP_RULES] + DEFS + [
    '`command REGEXP "<STP_VERIFY>" AND NOT command REGEXP "<MARKER>" AND NOT <ABOVE:VERIFY>`',
    '`<STEP:KEY> AND NOT command REGEXP "<STP_KEYREAD>"`',
    "`<STEP:RECON>`", "`<STEP:DOWNLOAD>`", "`<STEP:PRIVESC>`", "`<STEP:PERSIST>`", "`<STEP:IMPAIR>`",
    "(`COUNT(*) >= 1` / `hostName, command`, 120 s,\nevery filter also `<PROC> AND <LINEAGE>`"]
LIN_TEXT = 'LINEAGE    ( parentProcName REGEXP "<WEBWORKER_PAGE>" OR parentProcName REGEXP "<JAVAAPP>" OR grandparentProcName REGEXP "<WEBWORKER_PAGE>" OR grandparentProcName REGEXP "<JAVAAPP>" )'
RULE_TEXT = RULE_TEXT + [LIN_TEXT]
SHARED_TEXT = [LIN_TEXT] + DEFS
EMU_ONLY = {"STEP_RULES": "the six rule names (each in RULE_TEXT as its own literal) paired with their aiaStep constant"}


def detect(tables, ctx):
    hits = {}
    for e in F.events(tables, ctx):
        if F.proc(e) and F.lineage(e):
            st = F.host_step(e)
            if st == "VERIFY" and F.m(F.MARKER, e["command"]):
                continue                    # the marker form is AIA-01
            if st == "KEY" and F.m(F.STP_KEYREAD, e["command"]):
                continue                    # review 10: the executable KEY read is AIA-03a
            if st in dict(STEP_RULES):
                hits.setdefault(st, []).append(e)
    out = []
    for st, name in STEP_RULES:
        for evs in F.windowed(hits.get(st, []), lambda e: (e["hostName"], e["command"])):
            out.append(F.alert(name, evs, ctx, evs[0]["command"][:100], step=st))
    return out
