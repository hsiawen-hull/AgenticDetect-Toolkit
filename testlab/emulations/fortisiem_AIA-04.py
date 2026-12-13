"""2026-12-13 (SPEC "High = sequence"): Medium step signals - 04a / 04c = WRITE, 04b / 04b2 = DECODE; 04b adds NOT
<ABOVE:DECODE> (one event = one step, _fortisiem.host_step); new 04c = the non-decode <DESTPAGE> process form (echo >
page, Set-Content -Path page) = <STEP:WRITE>. Alerts carry `step`.
FortiSIEM rules "AIA-04a High: web worker writes script page into a web root" (Win-Sysmon-11-FileCreate AND
procName WEBWORKER AND fileName SCRIPTPAGE AND fileName WEBROOT AND NOT fileName Temporary ASP.NET Files AND NOT
<APPWRITE> AND NOT user <DEPLOYID>; the two district placeholders are empty in the lab and the lab's Sysmon 11 rows
carry no User, so they are not emulated) and "AIA-04b High: decoder under a web worker writes script page into web
root" (review 2: <PROC> certutil|powershell|pwsh|cmd with a decode into a web-root page AND <LINEAGE> AND NOT
<DEPLOYPATH>; AIA-04b2 = a certutil FileCreate of a script page in <WEBROOT> joined by ProcessGuid (review 4,
not the reusable PID) to a DECODING (-decode/-decodehex) worker-lineage certutil process
with <LINEAGE> - review 3: the app-pool identity on the Sysmon 11 event no longer counts) (### AIA-04).
COUNT >= 1, 120 s.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-04"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["sysmon:1", "sysmon:11"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-04)"
TEMPASP = r'(?i)Temporary ASP\.NET Files'
PROC_B = r'(?i)\\(certutil|powershell|pwsh|cmd)\.exe$'
CMD_B = r'(?i)-decode(hex)?\s|FromBase64String'
# review 6: <DESTPAGE> - the page is the PARSED OUTPUT DESTINATION of the decode / write (paste-in regex)
DESTPAGE = r'''(?i)^(([^\x22'^]|\^.|\x22[^\x22]*\x22|'[^']*')*|[^\x22']*\s[-/](c|command)\s+\x22([^\x22']|'[^']*')*)([-/]decode(hex)?\s+(-f\s+)?(\x22[^\x22]*\x22|'[^']*'|[^\s\x22']+)\s+|>{1,2}\s*|\b(set-content|out-file|add-content)\s+(-(path|filepath|literalpath)\s+)?|\b(set-content|out-file|add-content)\b([^|;&\x22']|\x22[^\x22]*\x22|'[^']*')*\s-(path|filepath|literalpath)\s+|\b(writeallbytes|writealltext|appendalltext)\s*\(\s*)(\x22[^\x22]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\x22]*\.(aspx|ashx|asmx|asp|php|jsp|jspx)\x22|'[^']*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^']*\.(aspx|ashx|asmx|asp|php|jsp|jspx)'|[^\s\x22'<>|&;]*\\(inetpub|wwwroot|htdocs|webapps|www)\\[^\s\x22'<>|&;]*\.(aspx|ashx|asmx|asp|php|jsp|jspx))([\s\x22');&|,]|$)'''
JWORK = r'(?i)[\\/]work[\\/]Catalina[\\/]'
CERTUTIL = r'(?i)\\certutil\.exe$'
DECODE = r'(?i)[-/]decode(hex)?\s'          # review 4: the joined certutil must itself decode
DEC_TEXT = 'SubPattern `Dec` = `eventType = "Win-Sysmon-1-Create-Process" AND procName REGEXP "(?i)\\\\certutil\\.exe$" AND command REGEXP "(?i)[-/]decode(hex)?\\s" AND <LINEAGE> AND NOT command REGEXP "<DEPLOYPATH>"`'
RULES = ["AIA-04a", "AIA-04b", "AIA-04b2", "AIA-04c"]
RULE_TEXT = [TEMPASP, PROC_B, 'command REGEXP "' + CMD_B + '" AND command REGEXP "<DESTPAGE>" AND <LINEAGE>', "DESTPAGE   " + DESTPAGE,
             CERTUTIL, F.SCRIPTPAGE, F.WEBROOT,
             DEC_TEXT, '`Dec FOLLOWED_BY Write` with `Dec.hostName = Write.hostName AND Dec.procGuid = Write.procGuid`',
             'procName REGEXP "<WEBWORKER_PAGE>" AND fileName REGEXP "<SCRIPTPAGE>"', "WEBWORKER_PAGE " + F.WEBWORKER_PAGE,
             'AND fileName REGEXP "<WEBROOT>" AND NOT fileName REGEXP "(?i)Temporary ASP\\.NET Files" AND NOT fileName REGEXP "' + JWORK + '" AND NOT fileName REGEXP "<APPWRITE>"',
             'AND <LINEAGE> AND NOT command REGEXP "<DEPLOYPATH>" AND NOT <ABOVE:DECODE> )`',
             '`<PROC> AND <STEP:WRITE> AND <LINEAGE> AND NOT command REGEXP "<DEPLOYPATH>"`',
             '`AIA-04a Medium: web worker writes script page into a web root [step=WRITE]`',
             '`AIA-04b Medium: decoder under a web worker writes script page into web root [step=DECODE]`',
             '`AIA-04c Medium: shell under a web worker writes text into a script page [step=WRITE]`',
             '`<STEP:WRITE>` = the same with `AND NOT command REGEXP "<STP_DECVERB>"`', F.STP_DECVERB, F.PAGEPROC]
# review 6: paste-in regexes (shared definitions section)
SHARED_TEXT = ["DESTPAGE   " + DESTPAGE, F.SCRIPTPAGE, F.WEBROOT, "WEBWORKER_PAGE " + F.WEBWORKER_PAGE,
               '`<STEP:WRITE>` = the same with `AND NOT command REGEXP "<STP_DECVERB>"`', F.STP_DECVERB, F.PAGEPROC]


def detect(tables, ctx):
    evs = F.events(tables, ctx)
    out = []
    a = [e for e in evs if e["eventType"] == "Win-Sysmon-11-FileCreate" and F.m(F.WEBWORKER_PAGE, e["procName"]) and
         F.m(F.SCRIPTPAGE, e["fileName"]) and F.m(F.WEBROOT, e["fileName"]) and not F.m(TEMPASP, e["fileName"])
         and not F.m(JWORK, e["fileName"])]   # review 6: Tomcat compile output excluded
    out += [F.alert("AIA-04a Medium: web worker writes script page into a web root [step=WRITE]", g, ctx, g[0]["fileName"],
                    step="WRITE")
            for g in F.windowed(a, lambda e: (e["hostName"], e["fileName"]))]
    b = [e for e in evs if (F.proc(e) and F.m(PROC_B, e["procName"]) and F.m(CMD_B, e["command"]) and F.m(DESTPAGE, e["command"]) and F.lineage(e) and
                            not F.m(F.DEPLOYPATH, e["command"]) and F.host_step(e) == "DECODE") or
         (e["eventType"] == "Win-Sysmon-11-FileCreate" and F.m(CERTUTIL, e["procName"]) and F.m(F.SCRIPTPAGE, e["fileName"])
          and F.m(F.WEBROOT, e["fileName"]) and not F.m(F.DEPLOYPATH, e["fileName"]) and
          not F.m(F.APPWRITE, e["fileName"]) and
          any(d["eventType"] == "Win-Sysmon-1-Create-Process" and d["hostName"] == e["hostName"] and d.get("procGuid")
              and d.get("procGuid") == e.get("procGuid") and F.m(CERTUTIL, d["procName"]) and F.m(DECODE, d["command"])
              and F.lineage(d) and not F.m(F.DEPLOYPATH, d["command"]) and d["t"] <= e["t"] <= d["t"] + 120
              for d in evs))]
    out += [F.alert("AIA-04b Medium: decoder under a web worker writes script page into web root [step=DECODE]", g, ctx,
                    (g[0].get("command") or g[0].get("fileName"))[:100], step="DECODE")
            for g in F.windowed(b, lambda e: e["hostName"])]
    c = [e for e in evs if F.proc(e) and F.lineage(e) and not F.m(F.DEPLOYPATH, e["command"]) and F.host_step(e) == "WRITE"
         and F.m(F.PAGEPROC, e["procName"]) and F.m(DESTPAGE, e["command"]) and not F.m(F.STP_DECVERB, e["command"])]
    out += [F.alert("AIA-04c Medium: shell under a web worker writes text into a script page [step=WRITE]", g, ctx,
                    g[0]["command"][:100], step="WRITE")
            for g in F.windowed(c, lambda e: (e["hostName"], e["command"]))]
    return out
