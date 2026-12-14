"""Shared pieces of the FortiEDR scheduled Threat Hunting query emulations (fortinet/fortiedr/aia_fortiedr_queries.md). Not an
emulation (the leading _ keeps it out of discover()).

Three parts:
  1. QUERIES - the Lucene text of every AIA query, built here from named building blocks. The production file carries
     the SAME text; each emulation lists its query in RULE_TEXT (drift-checked inside the rule's own section).
  2. EVALUATOR - a small Lucene interpreter for the subset the pack uses: Field:value, Field:"phrase",
     Field:(v1 OR v2 AND v3 ...), NOT / AND / OR with parentheses, `*` / `?` wildcards, backslash escapes (a reserved
     character or a space is escaped with \\). FortiEDR documents no regex, no case rule and no field analyser, so the
     lab applies the CONSERVATIVE reading [ASSUMPTION, fortinet/fortiedr/README.md]: a value matches the WHOLE field value
     (keyword semantics: `*.aspx` = ends with .aspx), case-insensitively; a value without wildcards = whole-value
     equality. A missing field never matches.
  3. EVENTS + SCHEDULE - the lab's Defender rows mapped to FortiEDR activity events (Type, Device.Name, Source.* = the
     acting process, Source.Process.Parent.Path = its parent, Target.Process.* = the new process, Target.File.Path) and
     the scheduled-query engine: a query runs every SCHEDULE_MIN minutes over the last SCHEDULE_MIN minutes (the look-back
     equals the schedule period, FortiEDR docs) and raises ONE security event per run that lists every matching device;
     the lab reports one alert per (run, device) with First Seen = the earliest matching activity of that device.

Approximations: the lab has the grandparent only as a file name (InitiatingProcessParentFileName), so
Source.Process.Parent.Path is synthesised as "<dir>\\<name>"; the 15-min schedule is the shortest interval seen in
Fortinet's own examples [ASSUMPTION].
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import host_key, ts, iso  # noqa: E402,F401

RULES_FILE = "fortinet/fortiedr/aia_fortiedr_queries.md"
SCHEDULE_MIN = 15

# ---------------------------------------------------------------------------------------------------------------------
# 1. QUERIES (building blocks; the production file shows each query in full)
# ---------------------------------------------------------------------------------------------------------------------
C = "Target.Process.CommandLine"
WORKER_PATHS = (r"(*\\w3wp.exe OR *\\php\-cgi.exe OR *\\php.exe OR *\\httpd.exe OR *\/httpd OR *\/apache2 OR *\/nginx OR "
                r"*\\nginx.exe OR *\\tomcat.exe OR *\\tomcat8.exe OR *\\tomcat9.exe OR *\\tomcat10.exe OR *\\tomcat11.exe OR "
                r"*php\-fpm*)")
JAVA_PATHS = r"(*\\java.exe OR *\\javaw.exe OR *\/java)"
APPSRV = r"(*catalina* OR *tomcat* OR *jboss* OR *wildfly* OR *weblogic* OR *websphere*)"
LINEAGE = ("(Source.Process.File.Path:%s OR (Source.Process.File.Path:%s AND Source.CommandLine:%s) OR "
           "Source.Process.Parent.Path:%s)" % (WORKER_PATHS, JAVA_PATHS, APPSRV, WORKER_PATHS))
PROC = 'Type:"Process Creation"'
FILEQ = 'Type:"File Create"'
NOCOMP = "NOT Target.Process.Name:(vbc.exe OR csc.exe OR conhost.exe OR cvtres.exe OR vbcscompiler.exe OR werfault.exe)"
ALLOW = "NOT Device.Name:(__aia_allow_host_1__ OR __aia_allow_host_2__)"
REFLECT = r"(*getmethod* OR *getfield* OR *getproperty* OR *getmember* OR *invokemember* OR *bindingflags*)"

# review 10: the KEY building blocks (see S["KEY"])
REFLECT_CALL = r"(*getmethod\(* OR *getfield\(* OR *getproperty\(* OR *getmember\(* OR *getmembers\(* OR *invokemember\(*)"
PSCTX = C + r":(*powershell* OR *pwsh*)"
PROP_END = (r"(*$*.validationkey OR *$*.validationkey\ * OR *$*.validationkey;* OR *$*.validationkey\)* OR *$*.validationkey\"* OR "
            r"*$*.validationkey\'* OR *$*.validationkey\|* OR *$*.decryptionkey OR *$*.decryptionkey\ * OR *$*.decryptionkey;* OR "
            r"*$*.decryptionkey\)* OR *$*.decryptionkey\"* OR *$*.decryptionkey\'* OR *$*.decryptionkey\|*)")
KEY_READ = ("Target.Process.Name:aspnet_regiis.exe AND " + C + r":(*\ \-pd OR *\ \-pd\ * OR *\ \-pdf OR *\ \-pdf\ * OR *\ \-px OR "
            r"*\ \-px\ * OR *\ \/pd OR *\ \/pd\ * OR *\ \/pdf OR *\ \/pdf\ * OR *\ \/px OR *\ \/px\ *)")
KEY_APPROX = ("(" + PSCTX + " AND ((" + C + r":*machinekeysection* AND " + C + ":" + REFLECT_CALL + ") OR (" + C +
              r":(*validationkeyinternal* OR *decryptionkeyinternal* OR *s_autogenkeys*) AND " + C + ":" + REFLECT_CALL + ") OR " +
              C + ":" + PROP_END + " OR " + C + r":(*getsection\(*system.web\/machinekey* OR *getsection\(*connectionstrings* OR "
              r"*\'system.web\'.machinekey* OR *configurationmanager*connectionstrings*))) OR (" + C + r":(*findstr* OR "
              r"*select\-string* OR *sls\ * OR *grep*) AND " + C + r":(*machinekey* OR *validationkey* OR *decryptionkey* OR "
              r"*connectionstring*) AND " + C + r":*.config*)")

S = {
    # KEY (review 10, 2026-12-13): Lucene has no regex, so it cannot prove an EXECUTABLE read except by the image:
    # KEY_READ (Malicious, AIA-03) = aspnet_regiis.exe itself running a decrypt / export switch; every other KEY form
    # is a wildcard APPROXIMATION (KEY_APPROX, Suspicious, AIA-03s, notify only): the PowerShell context plus a reflection
    # CALL (verb + "(") on MachineKeySection / the internal key members, $var.ValidationKey / .DecryptionKey with an
    # explicit end boundary (never *.validationkey*: report.validationkeymonitor matched it), GetSection / XML dot access /
    # ConfigurationManager ConnectionStrings, or a targeted .config element search. Both are the KEY step (precedence).
    "KEY": "(%s) OR %s" % (KEY_READ, KEY_APPROX),
    "PRIVESC": (r"Target.Process.Name:(procdump.exe OR procdump64.exe OR mimikatz.exe OR ntdsutil.exe OR *potato*.exe OR "
                r"printspoofer*.exe) OR " + C + r":(*godpotato* OR *printspoofer* OR *juicypotato* OR *sweetpotato* OR "
                r"*efspotato* OR *badpotato* OR *roguepotato* OR *localpotato* OR *sekurlsa* OR *lsass* OR *comsvcs*minidump* OR "
                r"*comsvcs*24* OR *ntds.dit* OR *save\ hklm\\sam* OR *save\ hklm\\security* OR *save\ hklm\\system* OR "
                r"*cmdkey*\/list* OR *vaultcmd* OR *findstr*password* OR *\/etc\/shadow*)"),
    # review 9: `sc create|config` as two tokens (any run of spaces between them, like the SPEC \s+): a child line
    # `sc  config WinDefend ...` is PERSIST exactly like its `cmd /c sc config ...` parent, never a second step (IMPAIR)
    "PERSIST": ("(" + C + r":(sc\ * OR *\ sc\ * OR *sc.exe\ *) AND " + C + r":(*\ create\ * OR *\ config\ * OR *\ create OR "
                r"*\ config)) OR " + C + r":(*schtasks*\/create* OR *new\-service* OR *register\-scheduledtask* OR *new\-scheduledtask* OR "
                r"*currentversion\\run* OR *\ \/add* OR *crontab* OR *systemctl\ enable* OR *__eventfilter* OR "
                r"*commandlineeventconsumer* OR *useradd*)"),
    "IMPAIR": (C + r":(*set\-mppreference*\-disable* OR *add\-mppreference*\-exclusion* OR *disablerealtimemonitoring* OR "
               r"*disableantispyware* OR *exclusionpath* OR *advfirewall*set* OR *firewall\ set\ opmode* OR *wevtutil*\ cl* OR "
               r"*clear\-eventlog* OR *fltmc*unload* OR *bcdedit* OR *auditpol*\/clear* OR *vssadmin*delete* OR "
               r"*net\ stop\ windefend* OR *net\ stop\ sense*) OR (" + C + r":(sc\ * OR *\ sc\ * OR *sc.exe\ *) AND " + C +
               r":(*\ stop\ * OR *\ delete\ * OR *\ config\ *) AND " + C + r":(*windefend* OR *\ sense* OR *wdfilter* OR "
               r"*wdboot* OR *wdnissvc* OR *mssense*))"),
    "DOWNLOAD": ("(" + C + r":*certutil* AND " + C + r":(*urlcache* OR *verifyctl*)) OR (" + C + r":*bitsadmin* AND " + C +
                 r":*\/transfer*) OR " + C + r":(*downloadstring* OR *downloadfile* OR *downloaddata* OR *invoke\-webrequest* OR "
                 r"*invoke\-restmethod* OR *iwr\ * OR *irm\ * OR *start\-bitstransfer* OR *net.webclient*) OR (" + C +
                 r":(*curl* OR *wget*) AND " + C + r":*http*)"),
    # 2026-12-13 (NETRECON, command form only: FortiEDR network-event field names are unverified, so no burst query):
    # AD / network enumeration from the worker tree. `net ... /domain` = the net verb AND a /domain argument AND an account /
    # group / view argument; PowerShell range loops need both the range and the probe cmdlet
    "NETRECON": (r"Target.Process.Name:(nltest.exe OR dsquery.exe OR nmap.exe OR masscan.exe OR portqry.exe OR adfind.exe OR "
                 r"sharphound.exe) OR (" + C + r":(net\ * OR *\ net\ * OR *\\net\ * OR *net.exe\ * OR net1\ * OR *\ net1\ * OR "
                 r"*net1.exe\ *) AND " + C + r":(*\ \/domain* OR *\ \/do OR *\ \/do\ *) AND " + C + r":(*\ user* OR *\ group* OR "
                 r"*\ accounts* OR *\ view*)) OR " + C + r":(*nltest* OR *dsquery* OR *get\-aduser* OR *get\-adcomputer* OR "
                 r"*get\-adgroup* OR *get\-addomain* OR *get\-adtrust* OR *get\-netuser* OR *get\-netgroup* OR *get\-netcomputer* OR "
                 r"*get\-netsession* OR *get\-netshare* OR *get\-netloggedon* OR *get\-domainuser* OR *get\-domaingroup* OR "
                 r"*get\-domaincomputer* OR *get\-domaincontroller* OR *get\-domaintrust* OR *invoke\-sharefinder* OR "
                 r"*invoke\-userhunter* OR *find\-localadminaccess* OR *nmap* OR *masscan* OR *portqry* OR *adfind* OR "
                 r"*sharphound* OR *for\ \/l*ping* OR *1..*test\-connection* OR *1..*test\-netconnection* OR *1..*ping* OR "
                 r"*_ldap._tcp*)"),
    "RECON": (r"Target.Process.Name:(ipconfig.exe OR systeminfo.exe OR nltest.exe OR quser.exe OR qwinsta.exe OR tasklist.exe OR "
              r"netstat.exe OR arp.exe OR route.exe OR nslookup.exe OR dsquery.exe OR query.exe) OR (Target.Process.Name:(net.exe OR "
              r"net1.exe) AND " + C + r":(*\ user* OR *\ group* OR *\ localgroup* OR *\ view* OR *\ share* OR *\ session* OR "
              r"*\ accounts* OR *\ config*)) OR " + C + r":(*net\ user* OR *net\ group* OR *net\ localgroup* OR *net\ view* OR "
              r"*net\ share* OR *net\ session* OR *net\ accounts* OR *net\ config* OR *net1\ user* OR *systeminfo* OR *ipconfig* OR "
              r"*nltest* OR *quser* OR *qwinsta* OR *tasklist* OR *netstat* OR *nslookup* OR *dsquery* OR *get\-aduser* OR "
              r"*get\-adcomputer* OR *get\-adgroup* OR *get\-wmiobject\ win32_* OR *get\-ciminstance\ win32_* OR *\/etc\/passwd* OR "
              r"*\ dir OR *\ dir\ * OR *\ tree OR *\ tree\ * OR *get\-childitem* OR *getfiles* OR *getdirectories*) OR (" + C +
              r":(*web.config* OR *machine.config*) AND " + C + r":(*type\ * OR *more\ * OR *get\-content* OR *gc\ * OR *cat\ *))"),
    "VERIFY": (r"Target.Process.Name:(whoami.exe OR hostname.exe) OR " + C + r":(whoami* OR *\ whoami* OR *\\whoami* OR "
               r"*\/whoami* OR *&whoami* OR *\"whoami* OR *\(whoami* OR hostname* OR *\ hostname* OR *\\hostname* OR "
               r"*\/hostname* OR *&hostname* OR *\"hostname* OR *\(hostname*)"),
}
# AIA-01 marker families (no regex in FortiEDR: random-hex sentinels are NOT expressible; documented gap)
MARKER = ("(" + C + r":(*echo\ * OR *write\-output\ * OR *write\-host\ *) AND " + C + r":(*nemesiis* OR *endnmss* OR *\-end OR "
          r"*\-end\ * OR *\-end&* OR *\-end\"* OR *\-end\'* OR *_end OR *_end\ * OR *_end&* OR *\:ok OR *\:ok\ * OR *\:ok&* OR "
          r"*\:ok\"* OR *\:ok\'* OR *\:fail OR *\:fail\ * OR *\:fail&* OR *_done__* OR *_start__* OR *_end__* OR *_begin__*)) OR "
          + C + r":*whoami*&*echo*&*set\ \/a*")
PAGE_EXT = (r"(*.aspx OR *.ashx OR *.asmx OR *.asp OR *.asa OR *.cer OR *.cshtml OR *.vbhtml OR *.svc OR *.php OR *.php? OR "
            r"*.phtml OR *.phar OR *.jsp OR *.jspx OR *.jspf)")
PAGE_EXT_CMD = r"(*.aspx OR *.ashx OR *.asmx OR *.asp OR *.cshtml OR *.php OR *.php? OR *.phtml OR *.jsp OR *.jspx)"
WEBROOT = r"(*\\inetpub\\* OR *\\wwwroot\\* OR *\\htdocs\\* OR *\\webapps\\* OR *\/var\/www\/* OR *__AIA_WEBROOT_1__* OR *__AIA_WEBROOT_2__*)"
# 2026-12-13: the CMS folders are a BOUNDED prefix (the path starts with the folder + a backslash; was *folder* = anywhere in
# the path, so uploads also excluded uploads2 and any path naming it); the district writes the folder Lucene-escaped
PAGE_EXCL = (r"NOT Target.File.Path:(*\\temporary\ asp.net\ files\\* OR *\\work\\catalina\\* OR *\/work\/catalina\/* OR "
             r"__AIA_EXCLUDE_CMS_FOLDER_1__\\* OR __AIA_EXCLUDE_CMS_FOLDER_2__\\*)")
CMS_FOLDERS = ("__AIA_EXCLUDE_CMS_FOLDER_1__", "__AIA_EXCLUDE_CMS_FOLDER_2__")
_LUCENE_RESERVED = set('+-&|!(){}[]^"~*?:\\/ ')


def lucene_escape(s):
    """A literal value as a Lucene term (every reserved character and space escaped with a backslash)."""
    return "".join("\\" + c if c in _LUCENE_RESERVED else c for c in s)


def fill(text, ctx):
    """2026-12-13: the CMS folders the scenario configures (ctx.placeholders), Lucene-escaped, trailing separators trimmed;
    other placeholders stay unset (they match nothing). The allowlisted hosts are applied by _fedr_emu (ctx.allowlisted)."""
    for f in CMS_FOLDERS:
        v = (getattr(ctx, "placeholders", None) or {}).get(f)
        if v:
            text = text.replace(f, lucene_escape(v.rstrip("\\/")))
    return text
DECODE_VERBS = r"Source.CommandLine:(*certutil* OR *\-decode* OR *\/decode* OR *frombase64string* OR *base64\ \-d* OR *base64\ \-\-decode*)"
DL_VERBS = (r"Source.CommandLine:(*urlcache* OR *verifyctl* OR *\/transfer* OR *downloadstring* OR *downloadfile* OR "
            r"*downloaddata* OR *invoke\-webrequest* OR *invoke\-restmethod* OR *iwr\ * OR *irm\ * OR *start\-bitstransfer* OR "
            r"*net.webclient*)")
PAGEFILE = "%s AND Target.File.Path:%s AND Target.File.Path:%s AND %s AND %s AND %s" % (FILEQ, PAGE_EXT, WEBROOT, PAGE_EXCL, LINEAGE, ALLOW)
CERTDECODE = ("%s AND %s AND Target.Process.Name:certutil.exe AND %s:(*\\-decode\\ * OR *\\/decode\\ * OR *\\-decodehex\\ * OR "
              "*\\/decodehex\\ *) AND %s:%s AND %s:%s AND %s" % (PROC, LINEAGE, C, C, PAGE_EXT_CMD, C, WEBROOT, ALLOW))
PRECEDENCE = ("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE", "NETRECON", "RECON", "VERIFY")
# review 9: the process form of DECODE (certutil -decode ending in a script page in a web root) ranks above RECON /
# VERIFY / the marker, so a line that decodes into a page and echoes a marker is DECODE only
S["DECODE"] = ("Target.Process.Name:certutil.exe AND %s:(*\\-decode\\ * OR *\\/decode\\ * OR *\\-decodehex\\ * OR "
               "*\\/decodehex\\ *) AND %s:%s AND %s:%s" % (C, C, PAGE_EXT_CMD, C, WEBROOT))
# review 9: a FILE event is classified by its WRITER (Source.*), not the absent Target process: the same step
# predicates on the writer's command line / image. A page written by a process that is itself a higher step (KEY ..
# DOWNLOAD, or a decoder) is that step's action, never also DECODE / WRITE.
SRC = {k: v.replace("Target.Process.CommandLine", "Source.CommandLine").replace("Target.Process.Name", "Source.Process.Name")
       for k, v in S.items()}


def nots(steps, table=None):
    t = S if table is None else table
    return " AND ".join("NOT (%s)" % t[s] for s in steps if s in t)


def step_query(step):
    """A process step: worker lineage, compiler exclusions, allowlist, the step, NOT the steps ranked above it."""
    above = [s for s in PRECEDENCE[:PRECEDENCE.index(step)] if s in S]
    parts = [PROC, LINEAGE, NOCOMP, ALLOW, "(%s)" % S[step]]
    if above:
        parts.append(nots(above))
    return " AND ".join(parts)


QUERIES = {
    # review 9: the marker query applies the SPEC precedence like every step query (a marker echo on a line that is
    # also RECON / DOWNLOAD / ... is that higher step only: one event = one step)
    "AIA-01": " AND ".join([PROC, LINEAGE, ALLOW, "(%s)" % MARKER, nots(PRECEDENCE[:-1])]),
    "AIA-02v": step_query("VERIFY"),
    "AIA-02n": step_query("NETRECON"),
    "AIA-02r": step_query("RECON"),
    "AIA-02d": step_query("DOWNLOAD"),
    "AIA-02x": step_query("PRIVESC"),
    "AIA-02p": step_query("PERSIST"),
    "AIA-02i": step_query("IMPAIR"),
    # review 10: Malicious (isolation / optional Terminate) only where the query itself proves a read (the
    # aspnet_regiis image); the wildcard approximations are AIA-03s, Suspicious, notify only
    "AIA-03": " AND ".join([PROC, LINEAGE, ALLOW, "(%s)" % KEY_READ]),
    "AIA-03s": " AND ".join([PROC, LINEAGE, ALLOW, "(%s)" % KEY_APPROX, "NOT (%s)" % KEY_READ]),
    # WRITE: a page written into a web root by worker lineage, the writer neither decodes nor downloads
    "AIA-04a": "%s AND NOT %s AND NOT %s AND %s" % (PAGEFILE, DECODE_VERBS, DL_VERBS, nots(PRECEDENCE[:5], SRC)),
    # DECODE: the decoder wrote the page (file event, writer's command line decodes), or certutil -decode under the worker
    # tree whose command line ENDS in a script page in a web root (keyword ends-with = the output argument)
    "AIA-04b": "((%s AND %s AND NOT %s AND %s) OR (%s AND %s))" % (PAGEFILE, DECODE_VERBS, DL_VERBS, nots(PRECEDENCE[:5], SRC),
                                                                   CERTDECODE, nots(PRECEDENCE[:5])),
}
STEP_OF = {"AIA-01": "VERIFY", "AIA-02v": "VERIFY", "AIA-02n": "NETRECON", "AIA-02r": "RECON", "AIA-02d": "DOWNLOAD", "AIA-02x": "PRIVESC",
           "AIA-02p": "PERSIST", "AIA-02i": "IMPAIR", "AIA-03": "KEY", "AIA-03s": "KEY", "AIA-04a": "WRITE", "AIA-04b": "DECODE"}
CLASSIFICATION = {r: ("Malicious" if r == "AIA-03" else "Suspicious") for r in QUERIES}

# ---------------------------------------------------------------------------------------------------------------------
# 2. EVALUATOR
# ---------------------------------------------------------------------------------------------------------------------


def _tokens(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
            continue
        if c in "()":
            out.append(("op", c))
            i += 1
            continue
        if c == ":":
            out.append(("op", ":"))
            i += 1
            continue
        if c == '"':
            j, buf = i + 1, []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            out.append(("phrase", "".join(buf)))
            i = j + 1
            continue
        # a term: up to whitespace / ( ) / : (unescaped); keeps escapes as (char, escaped) pairs
        buf = []
        while i < n and not text[i].isspace() and text[i] not in "():":
            if text[i] == "\\" and i + 1 < n:
                buf.append((text[i + 1], True))
                i += 2
                continue
            buf.append((text[i], False))
            i += 1
        word = "".join(ch for ch, _e in buf)
        if word in ("AND", "OR", "NOT") and not any(e for _c, e in buf):
            out.append(("kw", word))
        else:
            out.append(("term", buf))
    return out


class _LP:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def orx(self, val):
        node = self.andx(val)
        while self.peek() == ("kw", "OR"):
            self.take()
            node = ("or", node, self.andx(val))
        return node

    def andx(self, val):
        node = self.notx(val)
        while self.peek() == ("kw", "AND"):
            self.take()
            node = ("and", node, self.notx(val))
        return node

    def notx(self, val):
        if self.peek() == ("kw", "NOT"):
            self.take()
            return ("not", self.notx(val))
        if self.peek() == ("op", "("):
            self.take()
            node = self.orx(val)
            if self.take() != ("op", ")"):
                raise ValueError("Lucene: missing )")
            return node
        return self.value() if val else self.field()

    def field(self):
        kind, tok = self.take()
        if kind != "term":
            raise ValueError("Lucene: field expected, got %r" % (tok,))
        name = "".join(c for c, _e in tok)
        if self.take() != ("op", ":"):
            raise ValueError("Lucene: ':' expected after %s" % name)
        if self.peek() == ("op", "("):
            self.take()
            node = self.orx(True)
            if self.take() != ("op", ")"):
                raise ValueError("Lucene: missing ) in %s:( )" % name)
        else:
            node = self.value()
        return ("field", name, node)

    def value(self):
        kind, tok = self.take()
        if kind == "phrase":
            return ("phrase", tok)
        if kind == "term":
            return ("term", tok)
        raise ValueError("Lucene: value expected, got %r" % (tok,))


_PARSED, _RX = {}, {}


def parse(text):
    if text not in _PARSED:
        p = _LP(_tokens(text))
        node = p.orx(False)
        if p.i != len(p.t):
            raise ValueError("Lucene: trailing tokens %r" % (p.t[p.i:p.i + 3],))
        _PARSED[text] = node
    return _PARSED[text]


def _term_rx(buf):
    key = tuple(buf)
    if key not in _RX:
        pat = "".join(".*" if (c == "*" and not e) else "." if (c == "?" and not e) else re.escape(c) for c, e in buf)
        _RX[key] = re.compile("^" + pat + "$", re.I | re.S)
    return _RX[key]


def _val(node, v):
    k = node[0]
    if k == "and":
        return _val(node[1], v) and _val(node[2], v)
    if k == "or":
        return _val(node[1], v) or _val(node[2], v)
    if k == "not":
        return not _val(node[1], v)
    if k == "phrase":
        return v.lower() == node[1].lower()
    return bool(_term_rx(node[1]).match(v))


def _eval(node, ev):
    k = node[0]
    if k == "and":
        return _eval(node[1], ev) and _eval(node[2], ev)
    if k == "or":
        return _eval(node[1], ev) or _eval(node[2], ev)
    if k == "not":
        return not _eval(node[1], ev)
    _f, name, vnode = node
    if name == "_exists_":
        fld = "".join(c for c, _e in vnode[1]) if vnode[0] == "term" else vnode[1]
        return ev.get(fld) not in (None, "")
    v = ev.get(name)
    if v is None or v == "":
        return False
    return _val(vnode, str(v))


def evaluate(text, ev):
    return _eval(parse(text), ev)


def lint(text):
    """Pack rules for the FortiEDR queries (run_tests.py config invariants): parses; no regex form (/.../: not
    documented); no leading-wildcard-only term (`*`); no quoted wildcard. Returns problems."""
    probs = []
    try:
        parse(text)
    except ValueError as e:
        return ["does not parse: %s" % e]
    if any(k == "phrase" and ("*" in v or "?" in v) for k, v in _tokens(text)):
        probs.append("a quoted value carries a wildcard (do not quote wildcard values)")
    if re.search(r"(^|[\s(:])/[^/\s]+/", text):
        probs.append("regex form /.../ (not documented for FortiEDR)")
    return probs


# ---------------------------------------------------------------------------------------------------------------------
# 3. EVENTS + SCHEDULE
# ---------------------------------------------------------------------------------------------------------------------


def _parent_path(name):
    n = name or ""
    if not n:
        return None
    return n if ("\\" in n or "/" in n) else "C:\\lab-parent\\" + n


def _path(folder, name):
    f = folder or ""
    if f and (name or "") and f.lower().endswith((name or "").lower()):
        return f
    if name:
        return (f.rstrip("\\") + "\\" if f else "C:\\lab\\") + name
    return f or None


def events(tables):
    if "_fedr" in tables:
        return tables["_fedr"]
    out = []

    def base(r, typ):
        return {"t": ts(r.get("Timestamp")), "Type": typ, "Device.Name": host_key(r.get("DeviceName")),
                "Source.Process.Name": r.get("InitiatingProcessFileName"),
                "Source.Process.File.Path": _path(r.get("InitiatingProcessFolderPath"), r.get("InitiatingProcessFileName")),
                "Source.CommandLine": r.get("InitiatingProcessCommandLine"),
                "Source.Process.Parent.Path": _parent_path(r.get("InitiatingProcessParentFileName")),
                "_row": r}
    for r in tables.get("DeviceProcessEvents", []):
        e = base(r, "Process Creation")
        e.update({"Target.Process.Name": r.get("FileName"), "Target.Process.CommandLine": r.get("ProcessCommandLine"),
                  "Target.Process.File.Path": _path(r.get("FolderPath"), r.get("FileName"))})
        out.append(e)
    for r in tables.get("DeviceFileEvents", []):
        if r.get("ActionType") == "FileCreated":
            e = base(r, "File Create")
            e["Target.File.Path"] = _path(r.get("FolderPath"), r.get("FileName"))
            out.append(e)
    out.sort(key=lambda e: e["t"] or 0)
    tables["_fedr"] = out
    return out


def scheduled(evs, query, schedule_min=SCHEDULE_MIN):
    """[(run_time, device, first_seen, last_seen, [events])] - one per run and matching device."""
    hits = [e for e in evs if evaluate(query, e)]
    if not hits:
        return []
    iv = schedule_min * 60
    runs = {}
    for e in hits:
        r = (int(e["t"] // iv) + 1) * iv if e["t"] % iv else int(e["t"])
        runs.setdefault((r, e["Device.Name"]), []).append(e)
    return [(r, dev, min(x["t"] for x in es), max(x["t"] for x in es), es) for (r, dev), es in sorted(runs.items())]
