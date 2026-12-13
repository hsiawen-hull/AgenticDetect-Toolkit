"""FortiSIEM rules AIA-05 (fortinet/fortisiem/aia_rules_fortisiem.md, ### AIA-05, review 1), all with <NOT_ALLOW>:
05a1    Medium: IIS-Web-* AND uriStem SCRIPTPAGE AND httpCmdHeader REGEXP <HDRCMD> (review 6: the parsed value of the
        logged command-header fields, never the raw line); COUNT >= 1 / srcIpAddr, hostName, uriStem; 300 s
05a-ips FortiGate IPS AIA.WebShell.HeaderCmd (no IPS events in the lab)
05b     Hunt only since review 2 (a base64-looking parameter is not command evidence; FortiSIEM cannot decode)
05e1    Medium: (uriStem|uriQuery CODE) AND (uriStem|uriQuery EXECW) AND status IN (200, 500) (ENCALNUM no longer
        counts as exec evidence: review 2; it is the 05x hunting report)
05f1    Medium: script page AND uriQuery CMDPARAM AND status IN (200, 500)
05      High: Any = <WEBREQ> (<SECRETREQ> OR <CMDREQ>, each request once) COUNT >= 2 AND Cmd = <CMDREQ> COUNT >= 1,
        same srcIpAddr, sliding 1800 s (review 2: secret and command requests corroborate each other)
The hunting reports (05b, 05c, 05x) are not alerts: not emulated.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-05"
CONFIDENCE = "High"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-05)"
RULES = ["AIA-05a1", "AIA-05e1", "AIA-05f1", "AIA-05"]
# review 6: matched on the parsed command-header VALUE (httpCmdHeader), never the raw IIS line
HDRCMD = r'''(?i)(^|[\s+\x22'&|;(\\])(cmd(\.exe)?(\s|\+|%20)+/c|powershell(\.exe)?(\s|\+|%20)+-|pwsh(\.exe)?(\s|\+|%20)+-|certutil(\.exe)?(\s|\+|%20)|net1?(\s|\+|%20)+(user|localgroup|group)|(whoami|hostname|ipconfig|systeminfo|tasklist|findstr)(\.exe)?([\s+\x22'&|;)>]|%20|$))'''
RULE_TEXT = [HDRCMD, F.EXECW, F.CMDPARAM, "`AIA-05b Hunt: base64 parameter to a script page at tempo`",
             'SubPattern `Any` = `<WEBREQ>`, `COUNT(*) >= 2`; SubPattern `Cmd` = `<CMDREQ>`, `COUNT(*) >= 1`; `Any AND Cmd`, same `srcIpAddr`',
             '"<CODE>" ) AND ( uriStem REGEXP "<EXECW>" OR uriQuery REGEXP "<EXECW>" ) ) OR (',
             'uriStem REGEXP "<SCRIPTPAGE>" AND ( uriQuery REGEXP "<CMDPARAM>" OR httpCmdHeader REGEXP "<HDRCMD>" )',
             'AND uriStem REGEXP "<SCRIPTPAGE>" AND httpCmdHeader REGEXP "<HDRCMD>" <NOT_ALLOW>`']
# review 6: paste-in regexes (shared definitions section)
# review 7: <ONECLASS> on the [block] copies (Conventions) - the host name and every destIpAddr, combined, are exactly
# one class before [R] (emulated in _fortisiem.alert: platform_class)
ONECLASS = "groups by **`srcIpAddr, hostName, destIpAddr`**"
ONECLASS_DEF = "`<ONLY:X>` = `( hostName IN Group:AIA-Class-X OR destIpAddr IN Group:AIA-Class-X ) AND\n  NOT hostName IN Group:AIA-Class-Not-X AND NOT destIpAddr IN Group:AIA-Class-Not-X`"
RULE_TEXT += [ONECLASS, ONECLASS_DEF, "and same `hostName` (2026-12-13: `Any.hostName = Cmd.hostName`, the logging server; never two servers together) | — / `srcIpAddr, hostName` | **1800 s** (sliding per source + host) |"]
SHARED_TEXT = [F.EXECW, F.CMDPARAM, ONECLASS, ONECLASS_DEF]


def code_exec(e):
    return (F.m(F.CODE, e["uriStem"]) or F.m(F.CODE, e["uriQuery"])) and \
        (F.m(F.EXECW, e["uriStem"]) or F.m(F.EXECW, e["uriQuery"]))


def secret_req(e):
    """<SECRETREQ> (shared with fortisiem_AIA-03c.py)."""
    return F.iis(e) and (F.m(F.CODE, e["uriStem"]) or F.m(F.CODE, e["uriQuery"])) and \
        (F.m(F.SECRETW, e["uriStem"]) or F.m(F.SECRETW, e["uriQuery"])) and e["httpStatusCode"] == 200


def cmd_req(e):
    """<CMDREQ>: any command-bearing request (used by the 05 High rule and by 03c High)."""
    if not F.iis(e) or e["httpStatusCode"] not in (200, 500):
        return False
    return code_exec(e) or (F.m(F.SCRIPTPAGE, e["uriStem"]) and (F.m(F.CMDPARAM, e["uriQuery"]) or
                                                               F.m(HDRCMD, e.get("httpCmdHeader") or "")))


def detect(tables, ctx):
    w = [e for e in F.events(tables, ctx) if F.iis(e) and F.not_allow(ctx, e)]
    out = []
    a = [e for e in w if F.m(F.SCRIPTPAGE, e["uriStem"]) and F.m(HDRCMD, e.get("httpCmdHeader") or "")]
    out += [F.alert("AIA-05a1 Medium: command in request header (IIS custom field)", g, ctx, "%s -> %s" % (
        g[0]["srcIpAddr"], g[0]["uriStem"]), confidence="Medium")
            for g in F.group(a, lambda e: (e["srcIpAddr"], e["hostName"], e["uriStem"])).values()]
    e5 = [e for e in w if code_exec(e) and e["httpStatusCode"] in (200, 500)]
    out += [F.alert("AIA-05e1 Medium: command-running page code answered 200/500", g, ctx, "%s x%d" % (
        g[0]["srcIpAddr"], len(g)), confidence="Medium") for g in F.group(e5, lambda e: (e["srcIpAddr"], e["hostName"])).values()]
    f5 = [e for e in w if F.m(F.SCRIPTPAGE, e["uriStem"]) and F.m(F.CMDPARAM, e["uriQuery"]) and e["httpStatusCode"] in (200, 500)]
    out += [F.alert("AIA-05f1 Medium: command parameter to a script page", g, ctx, "%s -> %s x%d" % (
        g[0]["srcIpAddr"], g[0]["uriStem"], len(g)), confidence="Medium")
            for g in F.group(f5, lambda e: (e["srcIpAddr"], e["hostName"], e["uriStem"])).values()]
    c = [e for e in w if cmd_req(e) or secret_req(e)]      # <WEBREQ>: one event = one request, counted once
    for g in F.group(c, lambda e: (e["srcIpAddr"], e["hostName"])).values():   # 2026-12-13: per source + host
        # sliding 1800 s: a command request plus any OTHER distinct qualifying request within 30 min of it
        win = next(([k, e] for k in g if cmd_req(k) for e in g if e is not k and abs(e["t"] - k["t"]) <= 1800), None)
        if win:
            out.append(F.alert("AIA-05 High: web shell used - corroborated command requests", win, ctx, "%s: %d distinct secret/command requests in 30 min" % (
                g[0]["srcIpAddr"], len(win)), confidence="High"))
    return out
