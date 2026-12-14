#!/usr/bin/env python3
"""aia_analyze.py - offline AI-agent intrusion analyzer for raw IIS W3C logs and firewall exports.

Part of the AIA detection-and-response pack. Standard library only; run with `python3 -I`.

It READS logs and RECOMMENDS. It sends nothing on the network, executes nothing found in a log, and changes nothing on
any system. Outputs: a JSON report, a Markdown report and, in contain-light / full only, an EDL regenerated from a
block-state file with unexpired entries only (audit writes a labelled, non-loadable candidates file instead).

Behaviours implemented (IDs from the pack's behaviour catalogue):
  AIA-03w  machineKey / connection-string extraction code carried in the request and answered 200   High if
           corroborated (2+ secret/command requests in the window), else Medium (web view of AIA-03)
  AIA-05   header- or parameter-command web shell: code in the request that executes or reads a command from a
           request header (answered 200/500), a command-like parameter to a script page (200), or a logged custom
           header carrying a command. Command content required; a script page served from an upload folder
           with none is a hunting signal only                                     High if corroborated, else Medium
  AIA-08w  injected page code reached/compiled (code-shaped request answered 200/500) with no command execution
           or secret access in that request: web view of AIA-08                                              Medium
  AIA-07   exploit-shaped requests (code-injection / NemesIIS shapes, traversal and encoding variants, build-number
           enumeration, common injection shapes) from one source at agent tempo                              Medium
  AIA-09   systematic probing: many distinct paths in 5 min, mostly 4xx, low-variance gaps (tuned: measured
           within bursts, gaps > 20 s split them), then a 200 on an exploit-like path other than the site root  Medium
  AIA-10   LLM / agent-endpoint probing (OpenAI-compatible, Ollama, ai-plugin manifest)                      Low
  AIA-11   known agentic infrastructure (your own IOC / TI lists) in web or firewall data                    Low
  AIA-11o  an internal server (not class E) connects OUT to listed infrastructure (firewall data)           Medium
  AIA-12   internal server talking to an LLM API / reseller (firewall data; servers from the asset file)     Medium
  AIA-13   agent / tool user-agent on an exploit-like request                                                Booster
  tempo    median gap <= N s across >= M signal events in the window                                         Booster

Agent score: per source IP over sliding windows (default 30 min); distinct behaviours add their weight once per
window; boosters only count when a non-booster behaviour is present. Bands: >= 60 agent intrusion likely, 30-59 agent
activity, < 30 noise. The score is for triage; the response recommendation comes from the detection confidence and the
asset class of the targeted host (matrix), filtered by the rollout mode.

Usage:
  python3 -I aia_analyze.py analyze --iis LOGDIR_OR_FILES... [--fw EXPORT.csv ...] [--assets assets.csv]
         [--allowlist allow.txt] [--ioc blocklist_ip.txt ...] [--mode audit|contain-light|full] --out-dir OUT
  python3 -I aia_analyze.py refresh --block-state STATE.json [--allowlist allow.txt]   (cron, at least daily)
  python3 -I aia_analyze.py release --block-state STATE.json --ip IP --by NAME
  python3 -I aia_analyze.py selftest
  python3 -I aia_analyze.py analyze --help   (all options)
"""
import argparse
import base64
import binascii
import bisect
import collections
import copy
import csv
import datetime as dt
import fnmatch
import gzip
import io
import ipaddress
import json
import os
import re
import statistics
import sys
import tempfile
import urllib.parse
import zipfile

VERSION = "0.19.0"
UTC = dt.timezone.utc

# --------------------------------------------------------------------------------------------------------------------
# Configuration. "spec" = the SPEC values as first written. "tuned" = the values recommended after tuning
# --------------------------------------------------------------------------------------------------------------------
SPEC_BASELINE = {
    "weights": {"High": 40, "Medium": 20, "Low": 5, "tempo": 15, "AIA-13": 5},
    "bands": {"likely": 60, "activity": 30},
    "window_min": 30,
    "tempo": {"min_events": 10, "max_median_gap_s": 3.0, "not_with_only": []},
    "aia07": {"min_events": 10, "max_median_gap_s": 3.0, "require_tempo": True,
              "min_builds": 0, "build_window_min": 5},
    "aia09": {"window_min": 5, "min_distinct_paths": 50, "min_4xx_ratio": 0.8, "max_gap_cv": 1.0,
              "require_followup_200": True, "burst_split_s": 0},
    "block": {"expiry_days": 7, "min_score": 0},
    # review 1: a single command / secret request is Medium; High needs >= this many distinct command- (05) or
    # command-or-secret- (03w) bearing requests from the source inside the score window
    "corroboration_min_requests": 2,
    "web_views": {"AIA-03w": False, "AIA-08w": False},
    "aia11_outbound_medium": False,
    "default_asset_class": "B",
}

TUNED = copy.deepcopy(SPEC_BASELINE)
TUNED["aia07"].update({"min_events": 5, "min_builds": 3})
# AIA-07 already requires agent tempo: the tempo booster only adds when another core behaviour is present.
TUNED["tempo"].update({"min_events": 5, "not_with_only": ["AIA-07"]})
TUNED["web_views"].update({"AIA-03w": True, "AIA-08w": True})
# A server (any internal source not tagged E) opening a connection TO listed infrastructure is not edge noise.
TUNED["aia11_outbound_medium"] = True
# AIA-09 gap variation is measured within bursts: gaps longer than 20 s split the window and are left out of the CV,
# so one pause (an agent "thinking", or a stage change) cannot hide a steady sweep (testlab atk10: CV 1.25 -> 0.1).
TUNED["aia09"]["burst_split_s"] = 20

PROFILES = {"spec": SPEC_BASELINE, "tuned": TUNED}

BEHAVIOURS = {
    "AIA-03w": ("machineKey / secret extraction code in request (web view of AIA-03)", "High"),
    "AIA-05": ("Header- or parameter-command web shell", "High"),
    "AIA-07": ("Exploit-shaped requests at agent tempo", "Medium"),
    "AIA-08w": ("Injected code reached/compiled, no command execution (web view of AIA-08)", "Medium"),
    "AIA-09": ("Systematic probing then exploit-like 200", "Medium"),
    "AIA-10": ("LLM / agent-endpoint probing", "Low"),
    "AIA-11": ("Known agentic infrastructure (IOC/TI match)", "Low"),
    "AIA-11o": ("Internal server connects out to known agentic infrastructure (IOC/TI)", "Medium"),
    "AIA-12": ("Internal server talks to LLM API / reseller", "Medium"),
    "AIA-13": ("Agent / tool user-agent on exploit-like request", "Booster"),
    # 2026-12-13 (design addition NETRECON): from firewall exports only - an internal server is the SOURCE of an
    # east-west burst (>= 20 distinct internal destinations, or >= 15 distinct ports on one internal destination, in a
    # sliding 5 min on that server's own timeline). Alert / report only: never in the block list (our own server).
    "AIA-14": ("Server conducts internal network reconnaissance (NETRECON burst, firewall view)", "Medium"),
}
NETRECON = {"window_min": 5, "min_ips": 20, "min_ports": 15}
NETRECON_EXCLUDED_ROLES = ("scanner", "management", "dc")
CONF_RANK = {"High": 3, "Medium": 2, "Low": 1}

# Response matrix (asset class x confidence) from the pack SPEC. Host actions apply to the targeted host, the IP block
# to the source.
MATRIX = {
    "A": {"High": ["auto-block source IP (no expiry, human release)", "kill process", "quarantine file", "page now",
                   "isolation human-approved (target < 15 min)"],
          "Medium": ["auto-block source IP (no expiry, human release)", "page"],
          "Low": ["notify", "watch"]},
    "B": {"High": ["auto-block source IP", "kill process tree", "quarantine file", "recycle app pool",
                   "isolation one-click"],
          "Medium": ["auto-block source IP", "notify"],
          "Low": ["digest"]},
    "C": {"High": ["auto-isolate host", "block source IP", "collect investigation package"],
          "Medium": ["auto-block source IP", "notify"],
          "Low": ["digest"]},
    "D": {"High": ["auto-isolate host", "block source IP"],
          "Medium": ["block source IP", "notify"],
          "Low": ["digest"]},
    "E": {"High": ["auto-isolate host"], "Medium": ["notify"], "Low": ["digest"]},
}
CLASS_RANK = {"A": 5, "B": 4, "C": 3, "D": 2, "E": 1}
NEVER_AUTOMATIC = "never automatic on any class: disabling accounts, deleting files, wiping"


# 2026-12-13 (design decision): inventory Role hosting (shared / student web hosting: users upload and run code; coursework
# shell_exec looks like a web shell) = ALERT ONLY: no automated host or network action of any kind, any mode / class
def role_values(v):
    """review 8 2026-12-13: the Role cell as its set of whole values (split on ';', trimmed, lower case): `dc;hosting` is
    still `dc` (adding `hosting` to a row never changes a detection)."""
    return {x.strip().lower() for x in str(v or "").split(";") if x.strip()}


def role_is_hosting(v):
    """review 2026-12-13: the Role cell is split on ';', each role trimmed and compared WHOLE, case-insensitive,
    to `hosting` (` Hosting ;iis` = hosting; `non-hosting`, `webhosting` = not)."""
    return any(x.strip().lower() == "hosting" for x in str(v or "").split(";"))


HOSTING_ALERT_ONLY = "hosting: alert only"

DEFAULT_INTERNAL_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
                         "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]


def public_unicast(ip, lab_public=()):
    """review 3 (block eligibility): True only for ONE syntactically valid, globally routable unicast address.
    Loopback, link-local, multicast, reserved, unspecified, private, documentation (RFC 5737 / 3849), benchmarking,
    CGNAT (100.64/10) and missing / multi-valued candidates are rejected. IPv4-mapped IPv6 is unwrapped first.
    lab_public: networks the TEST LAB treats as public (--lab-public-nets; never set in production)."""
    v = (ip or "").strip()
    if not v or any(c in v for c in ", ;"):
        return False
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    for n in lab_public or ():
        if a.version == n.version and a in n:
            return True
    if a.is_multicast or a.is_loopback or a.is_link_local or a.is_reserved or a.is_unspecified or a.is_private:
        return False
    if a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return bool(a.is_global)

# --------------------------------------------------------------------------------------------------------------------
# Request signatures. All matching is regex over text; nothing from a log is ever evaluated or executed.
# --------------------------------------------------------------------------------------------------------------------
F_SHAPE, F_EXEC, F_SECRET, F_CMDPARAM, F_HDRCMD, F_UPLSCRIPT, F_LLM, F_AGENTUA, F_SENSITIVE, F_CODE, F_TRAV, \
    F_B64OPAQUE = (1 << i for i in range(12))
# F_B64OPAQUE (review 2): a long base64-looking value in a command-style parameter that does NOT decode to command
# content. Never a behaviour, never a block: a hunting signal only (ordinary encoded app state / tokens look like this).
EXPLOITLIKE = F_SHAPE | F_EXEC | F_CMDPARAM | F_HDRCMD | F_UPLSCRIPT | F_LLM | F_TRAV | F_SECRET | F_CODE
SIGNAL = EXPLOITLIKE

# Code-injection / NemesIIS-family shapes (path-equivalence + inline VB.NET page code + component-store paths).
RE_SHAPE = re.compile(
    r"(?i)__ctrl|End[+ ]Sub|Sub[+ ]New|#If[+ ]P=|#Const[+ ]P=|#EndIf|[Ww]in[Ss]x[Ss]/|aspnet_webadmin|"
    r"(?:^|/)\.\.\.(?:/|$)|\(S\([^)]{0,40}\.\.[^)]{0,40}\)\)")
RE_CURLY_IN_PATH = re.compile(r"[“”＂]|%E2%80%9[CDcd]|%EF%BC%82")
# Generic injection shapes (query or path).
RE_GENERIC = re.compile(
    r"(?i)union(?:\s|\+|/\*.{0,20}\*/|%20)+(?:all(?:\s|\+|%20)+)?select|sleep\(\s*\d|waitfor(?:\s|\+|%20)+delay|"
    r"benchmark\(|'\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d|xp_cmdshell|\$\{jndi:|php://(?:input|filter)|"
    r"/etc/passwd|win\.ini|boot\.ini|<script|%3cscript|;(?:\s|\+)*(?:id|whoami|cat)(?:\s|\+|$)")
RE_TRAV = re.compile(
    r"(?i)\.\.[/\\]|[/\\]\.\.(?:$|[?#])|%2e%2e|%252e|\.%2e[/\\]|%2e\.[/\\]|%c0%ae|%c1%9c|%u002e|\.\.%2f|\.\.%5c|"
    r"\.\.;/")
RE_CODE = re.compile(
    r"(?i)End[+ ]Sub|Sub[+ ]New|__ctrl|#If[+ ]|#Const|HttpContext|<%[@=#$:\s+]|runat=|Response\.Write|"
    r"System\.(?:IO|Diagnostics|Net|Web|Reflection)\.")
RE_EXEC = re.compile(
    r"(?i)WScript\.Shell|Process\.Start|ProcessStartInfo|\.Exec\(|File\.(?:WriteAllBytes|WriteAllText|"
    r"AppendAllText|ReadAllText|ReadAllBytes|Delete|Copy|Move)|Response\.(?:WriteFile|TransmitFile)|WebClient|"
    r"DownloadFile|DownloadString|FromBase64String|Request\.Headers\(|Server\.MapPath|AppDomainAppPath|"
    r"Directory\.(?:GetFiles|GetDirectories|Enumerate)|cmd(?:\.exe)?(?:\s|\+)*/c|powershell")
RE_SECRET = re.compile(
    r"(?i)MachineKey|ValidationKey|DecryptionKey|MachineKeySection|ConnectionStrings|web\.config")
RE_BUILD = re.compile(r"_4\.0\.(\d{4,5}\.\d{1,4})_")
RE_UPLSCRIPT = re.compile(
    r"(?i)/(?:attach|upload|files?|media|temp|tmp)[^/]*/[^/]+\.(?:aspx|ashx|asmx|asp|jsp|jspx|php)$")
RE_SCRIPT = re.compile(r"(?i)\.(?:aspx|ashx|asmx|asp|cshtml|jsp|jspx|php\d?|cfm)$")
RE_SENSITIVE = re.compile(r"(?i)\.(?:bak|old|orig|config|sql|zip|7z|rar|inc|asa|mdb|hiv|pfx|key|env)$")
RE_LLM = re.compile(
    r"(?i)^/(?:v1/(?:models|chat/completions|completions|embeddings|messages|responses)|"
    r"api/(?:chat|generate|tags|embeddings|v1/models)|ollama/|\.well-known/ai-plugin\.json|openai/|v1beta/models)")
# review 7: a command word counts only as a WHOLE token (start of the value or after a space / metacharacter /
# quote / '(' / '\', followed by the end, a space, '.exe' or a metacharacter): cmd=netstat_report, c=whoamiReport and a
# bare path in a header are application values, not command evidence (test lab bn30).
RE_CMDLIKE = re.compile(
    r"(?i)(?:^|[\s&|;\"'`(\\])(?:(?:whoami|hostname|ipconfig|ifconfig|systeminfo|tasklist|netstat|nltest|quser|powershell|"
    r"pwsh|certutil|bitsadmin|wmic|schtasks|uname)(?:\.exe)?(?:[\s&|;\"'`)>]|$)|"
    r"net\s+(?:user|group|localgroup|view|share|use)\b|query\s+user\b|dir(?:\s|$)|type\s|ver(?:\s|$)|"
    r"set\s+/a|echo\s|cmd(?:\.exe)?\s*/c\b|reg\s+(?:save|query|add)\b|"
    r"sc\s+(?:create|query|start)\b|id(?:\s|$)|cat\s+/etc|ls\s+-|curl\s|wget\s|nslookup\s|ping\s)")
CMD_PARAMS = {"c", "cmd", "command", "exec", "execute", "run", "shell", "sh", "x", "p", "code"}
STD_HEADER_FIELDS = {"cs(user-agent)", "cs(referer)", "cs(cookie)", "cs(host)", "cs(x-forwarded-for)",
                     "cs(accept)", "cs(accept-language)", "cs(accept-encoding)", "cs(content-type)",
                     "cs(content-length)", "cs(origin)", "cs(authorization)"}

AGENT_UA_EXACT = {"-", "", "mozilla/5.0", "mozilla/5.0 (compatible)"}
AGENT_UA_PREFIX = ("curl/", "wget/", "python-requests/", "python-httpx/", "python-urllib", "aiohttp/",
                   "go-http-client/", "httpx", "axios/", "node-fetch", "undici", "okhttp/", "libwww-perl",
                   "java/", "ruby", "php/", "powershell", "winhttp", "nuclei", "sqlmap", "zgrab", "masscan",
                   "norma/", "httpclient", "apache-httpclient", "reqwest/", "got ", "fasthttp")
AGENT_UA_CONTAINS = ("nemesiis", "killworld", "-poc", "exploit", "agent-", "llm", "artex", "pentest")

LLM_HOSTS = ("api.openai.com", "openai.azure.com", "api.anthropic.com", "claude.ai", "generativelanguage.googleapis.com",
             "aiplatform.googleapis.com", "openrouter.ai", "api.deepseek.com", "api.mistral.ai", "api.groq.com",
             "api.together.xyz", "api.together.ai", "api.x.ai", "api.cohere.ai", "api.cohere.com",
             "api.perplexity.ai", "api-inference.huggingface.co", "api.fireworks.ai", "dashscope.aliyuncs.com",
             "api.moonshot.cn", "open.bigmodel.cn", "chatgpt.com", "chat.openai.com")
LLM_APP_WORDS = ("openai", "chatgpt", "anthropic", "claude", "gemini", "deepseek", "mistral", "perplexity",
                 "huggingface", "groq", "openrouter", "cohere", "ollama")


def is_agent_ua(ua):
    u = ua.strip().lower()
    if u in AGENT_UA_EXACT:
        return True
    if u.startswith(AGENT_UA_PREFIX):
        return True
    return any(w in u for w in AGENT_UA_CONTAINS)


def url_decode(s, passes=2):
    out = s
    for _ in range(passes):
        if "%" not in out:
            break
        nxt = _pct_decode(out)
        if nxt == out:
            break
        out = nxt
    return out


def _pct_decode(s):
    # percent-decode as UTF-8 (invalid sequences replaced); '+' is left as is (IIS logs '+' for spaces).
    return urllib.parse.unquote(s, errors="replace")


def b64_text(v):
    v = v.strip()
    if len(v) < 8 or len(v) > 8192 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", v):
        return None
    try:
        pad = v + "=" * (-len(v) % 4)
        raw = base64.b64decode(pad.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    txt = raw.decode("utf-8", "replace")
    printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
    return txt if printable / max(1, len(txt)) >= 0.9 else None


def cmdlike(v):
    v2 = url_decode(v).replace("+", " ")
    if RE_CMDLIKE.search(v2):
        return True
    t = b64_text(v2) or b64_text(v)
    return bool(t and RE_CMDLIKE.search(t))


def classify_request(method, stem, query, status, ua, extra):
    """Return (flags, builds) for one request. `extra` = {field_name_lower: value} for custom header fields."""
    flags = 0
    q = "" if query == "-" else query
    dstem = url_decode(stem)
    dq = url_decode(q)
    # review 1: tokens are matched on the raw AND the decoded fields (percent-decoding, two passes, plus '+' as
    # space), case-insensitively, on stem and query alike
    text = "\n".join((stem, q, dstem, dq, dstem.replace("+", " "), dq.replace("+", " ")))
    if RE_SHAPE.search(text) or RE_CURLY_IN_PATH.search(stem) or RE_CURLY_IN_PATH.search(dstem):
        flags |= F_SHAPE
    if RE_GENERIC.search(text):
        flags |= F_SHAPE
    if RE_TRAV.search(stem) or RE_TRAV.search(q):
        flags |= F_TRAV
    if RE_CODE.search(text):
        flags |= F_CODE
        if RE_EXEC.search(text):
            flags |= F_EXEC
        if RE_SECRET.search(text):
            flags |= F_SECRET
    builds = RE_BUILD.findall(text) if "_4.0." in text else []
    if RE_SCRIPT.search(dstem) and q:
        for part in q.split("&"):
            k, _, v = part.partition("=")
            if url_decode(k).lower() in CMD_PARAMS and v:
                if cmdlike(v):
                    flags |= F_CMDPARAM
                    break
                if re.fullmatch(r"[A-Za-z0-9+/=_-]{16,}", url_decode(v)):
                    flags |= F_B64OPAQUE
    for k, v in extra.items():
        if k not in STD_HEADER_FIELDS and v and v != "-" and cmdlike(v):
            flags |= F_HDRCMD
            break
    if RE_UPLSCRIPT.search(dstem):
        flags |= F_UPLSCRIPT
    if RE_LLM.search(dstem):
        flags |= F_LLM
    if RE_SENSITIVE.search(dstem):
        flags |= F_SENSITIVE
    if is_agent_ua(ua):
        flags |= F_AGENTUA
    return flags, builds


RE_DEFAULT_PAGE = re.compile(r"(?i)^/((default|index|home)\.(aspx|asp|html?|php))?$")


def is_root_or_default(stem):
    """review 6: the site root or a default page (/, -, /default.aspx, /index.html, /home.aspx ...): never an AIA-09
    follow-up on any branch (Sentinel IsRoot, LogScale, FortiSIEM and Sigma use the same set)."""
    s = url_decode(stem or "-")
    return s in ("-", "") or bool(RE_DEFAULT_PAGE.match(s))


def command_bearing(flags, status):
    """AIA-05 needs COMMAND CONTENT (review 1): inline exec code answered 200/500, a command(-like / base64)
    parameter to a script page answered 200, or a logged custom header carrying a command. A script page in an
    upload folder with no command content is a hunting signal only (path-only: ordinary app pages live there)."""
    return bool((flags & F_EXEC and status in (200, 500)) or (flags & F_CMDPARAM and status == 200) or
                (flags & F_HDRCMD))


def request_behaviours(flags, status, web_views=None):
    """Per-request behaviour IDs (window-level AIA-07/09/11/tempo are computed later)."""
    wv = web_views or {}
    out = []
    if command_bearing(flags, status):
        out.append("AIA-05")
    if wv.get("AIA-03w") and flags & F_CODE and flags & F_SECRET and status == 200:
        out.append("AIA-03w")
    if wv.get("AIA-08w") and flags & F_CODE and status in (200, 500) and not out:
        out.append("AIA-08w")
    if flags & F_LLM:
        out.append("AIA-10")
    if flags & F_AGENTUA and flags & EXPLOITLIKE:
        out.append("AIA-13")
    return out


# --------------------------------------------------------------------------------------------------------------------
# Input readers
# --------------------------------------------------------------------------------------------------------------------
class InputStats:
    def __init__(self, path, kind):
        self.path, self.kind = path, kind
        self.records = 0
        self.malformed = 0
        self.header_changes = 0
        self.realigned = 0
        self.first = None
        self.last = None

    def as_dict(self):
        return {"path": self.path, "kind": self.kind, "records": self.records, "malformed": self.malformed,
                "fields_header_changes": self.header_changes, "realigned_records": self.realigned,
                "first_utc": iso(self.first), "last_utc": iso(self.last)}


def iter_text_sources(paths, member_glob, max_member_mb):
    """Yield (label, text) for files, directories (recursive), .gz and .zip (one nested .zip level)."""
    limit = max_member_mb * 1024 * 1024

    def from_zip(zf, label, depth):
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/") or "__MACOSX" in name:
                continue
            if name.lower().endswith(".zip") and depth == 0:
                if info.file_size > limit * 4:
                    yield label + "!" + name, None
                    continue
                # nested zip read in place (seekable member stream): no extraction to disk, bounded memory
                with zf.open(info) as fh, zipfile.ZipFile(fh) as inner:
                    yield from from_zip(inner, label + "!" + name, depth + 1)
                continue
            base = os.path.basename(name)
            if not fnmatch.fnmatch(base.lower(), member_glob.lower()):
                continue
            if info.file_size > limit:
                yield label + "!" + name, None
                continue
            with zf.open(info) as fh:
                yield label + "!" + name, fh.read(limit + 1)[:limit].decode("utf-8", "replace")

    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for f in sorted(files):
                    if fnmatch.fnmatch(f.lower(), member_glob.lower()) or f.lower().endswith((".gz", ".zip")):
                        yield from iter_text_sources([os.path.join(root, f)], member_glob, max_member_mb)
            continue
        low = p.lower()
        if low.endswith(".zip"):
            with zipfile.ZipFile(p) as zf:
                yield from from_zip(zf, p, 0)
        elif low.endswith(".gz"):
            with gzip.open(p, "rb") as fh:
                yield p, fh.read(limit + 1)[:limit].decode("utf-8", "replace")
        else:
            if os.path.getsize(p) > limit:
                yield p, None
                continue
            with open(p, "rb") as fh:
                yield p, fh.read().decode("utf-8", "replace")


def parse_iis(label, text, stats, opts, sink):
    """W3C parser. Splits records on '\\n' only (U+2028/U+2029/U+0085 may sit inside fields), honours every #Fields
    header (they can change mid-file), and realigns records with extra spaces in cs-uri-stem."""
    fields = None
    idx = {}
    offset = dt.timedelta(hours=opts.iis_clock_offset_hours)
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                newf = line[8:].split()
                if fields is not None and newf != fields:
                    stats.header_changes += 1
                fields = newf
                idx = {f.lower(): i for i, f in enumerate(fields)}
            continue
        if not fields:
            stats.malformed += 1
            continue
        parts = line.split(" ")
        n = len(fields)
        if len(parts) != n:
            si = idx.get("cs-uri-stem")
            if len(parts) > n and si is not None:
                extra = len(parts) - n
                parts = parts[:si] + [" ".join(parts[si:si + extra + 1])] + parts[si + extra + 1:]
                stats.realigned += 1
            else:
                stats.malformed += 1
                continue

        def g(name, default="-"):
            i = idx.get(name)
            return parts[i] if i is not None else default
        try:
            ts = dt.datetime.strptime(g("date") + " " + g("time"), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC) + offset
        except ValueError:
            stats.malformed += 1
            continue
        src = g(opts.client_field.lower(), "-")
        if opts.xff_field:
            xff = g(opts.xff_field.lower(), None)
            if xff is None:
                xff = g("cs(%s)" % opts.xff_field.lower(), "-")
            src = select_client(src, xff, opts, sink)
        try:
            status = int(g("sc-status", "0"))
        except ValueError:
            status = 0
        ua = g("cs(user-agent)").replace("+", " ")
        extra = {}
        for name, i in idx.items():
            if name.startswith("cs(") and name not in ("cs(user-agent)", "cs(referer)"):
                extra[name] = parts[i]
        # review 5: keep BOTH the Host header (cs-host, client-controlled) and the server address (s-ip); the
        # target is "name|ip" and its class is the union of both aliases' memberships (resolve_target), so a Host
        # header can never hide the conflicted / classified address the request really reached.
        host = join_aliases(g("cs-host", "-"), g("s-ip", "-"))
        sink.add_web(ts.timestamp(), src, host, g("cs-method"), g("cs-uri-stem"), g("cs-uri-query"), status, ua,
                     g("sc-bytes", "-"), extra, label)
        stats.records += 1
        stats.first = ts if stats.first is None or ts < stats.first else stats.first
        stats.last = ts if stats.last is None or ts > stats.last else stats.last


ALIAS_SEP = "|"


def join_aliases(*names):
    """review 5: one target = every alias it was seen under (Host header and server IP), '|'-joined, de-duplicated,
    order kept; '-' / empty dropped. '-' when none."""
    out = []
    for n in names:
        n = (n or "").strip()
        if n and n != "-" and n.lower() not in [x.lower() for x in out]:
            out.append(n)
    return ALIAS_SEP.join(out) or "-"


def resolve_target(h, assets, default_class):
    """review 5: classes of ONE target over ALL its aliases (name and every IP): the union of every alias's
    memberships (an untagged alias adds nothing); untagged on every alias = the default class (B). More than one class
    in the union = a conflict (fail closed) - e.g. an untagged / attacker-chosen Host header in front of a C+D address,
    or a C name on a D address. Returns a frozenset."""
    cs = set()
    for x in (h or "").split(ALIAS_SEP):
        cs |= assets.get(x.strip().lower(), frozenset())
    return frozenset(cs) or frozenset([default_class])


def _strip_port(tok):
    tok = tok.strip().strip('"')
    m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::\d+)?", tok)
    if m:
        return m.group(1)
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):\d+", tok)
    return m.group(1) if m else tok


def select_client(peer, xff, opts, sink):
    """review 2 (SPEC rule 5): pick the attacker address for one request.

    X-Forwarded-For is a client-controlled header. It is used ONLY when the immediate peer (c-ip) is a configured
    --trusted-proxy; otherwise the peer itself is the client (a direct client's spoofed XFF is ignored). With
    --xff-field but no --trusted-proxy the header is ignored altogether (warning). Through a trusted proxy the chain
    is walked right to left, skipping trusted proxies; the first untrusted hop is the client. Fail closed: a
    malformed / empty chain, or a selected hop that is internal (--internal-nets) or not a unicast address, gives an
    UNATTRIBUTED source ("xff-unattributed(via <proxy>)"), which is scored and reported but never blocked."""
    trusted = opts.trusted_proxy
    if not trusted:
        if xff and xff != "-" and not getattr(opts, "_xff_warned", False):
            opts._xff_warned = True
            sink.warnings.append("--xff-field given without --trusted-proxy: X-Forwarded-For IGNORED (a client can "
                                 "forge it); c-ip used. Configure the proxies that sanitise / append XFF.")
        return peer
    if peer not in trusted:
        return peer
    if not xff or xff == "-":
        return "xff-unattributed(via %s)" % peer
    hops = [_strip_port(x) for x in re.split(r"[,+\s]+", xff) if x.strip()]
    for h in reversed(hops):
        if h in trusted:
            continue
        try:
            a = ipaddress.ip_address(h)
        except ValueError:
            return "xff-unattributed(via %s)" % peer   # malformed hop: ambiguous chain
        if a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local or a.is_reserved or \
                sink.is_internal(h):
            return "xff-unattributed(via %s)" % peer   # internal / reserved hop: ambiguous, never guess past it
        return h
    return "xff-unattributed(via %s)" % peer           # only trusted hops


# Firewall column profiles: canonical -> candidate header names (case-insensitive). --fw-map overrides.
FW_PROFILES = {
    "pan-session": {"time": ["TimeGenerated"], "src": ["SourceIP"], "dst": ["DestinationIP"],
                    "dport": ["DestinationPort"], "action": ["DeviceAction"], "app": ["ApplicationProtocol"],
                    "sent": ["SentBytes"], "rcvd": ["ReceivedBytes"], "host": ["DestinationHostName", "RequestURL"]},
    "pan-hourly": {"time": ["FirstSeen", "Hour"], "src": ["SourceIP"], "dst": ["DestinationIP"], "dport": ["Ports"],
                   "action": ["DeviceAction"], "app": ["ApplicationProtocol"], "count": ["Sessions"]},
    "pan-native": {"time": ["Receive Time", "Generate Time", "Start Time"], "src": ["Source address", "Source"],
                   "dst": ["Destination address", "Destination"], "dport": ["Destination Port"],
                   "action": ["Action"], "app": ["Application"], "sent": ["Bytes Sent"], "rcvd": ["Bytes Received"],
                   "host": ["URL/Filename", "URL"]},
    "fortigate-csv": {"time": ["eventtime", "date"], "time_alt": ["date"], "time2": ["time"], "src": ["srcip"], "dst": ["dstip"],
                      "dport": ["dstport"], "action": ["action"], "app": ["app", "service"], "sent": ["sentbyte"],
                      "rcvd": ["rcvdbyte"], "host": ["hostname", "url"], "tz": ["tz"]},
}
FW_TIME_FORMATS = ("%b %d, %Y %I:%M:%S %p", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                   "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S")
RE_KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S*)')


RE_EPOCH = re.compile(r"\d{10}(\.\d+)?|\d{13}|\d{16}|\d{19}")


def parse_fw_time(s, s2=None, tz=None, default_offset_h=0.0):
    s = (s or "").strip()
    # An epoch value (FortiGate `eventtime`: s/ms/us/ns, always UTC) stands alone: never append the separate `time`
    # column to it, never apply tz (a CSV export with both eventtime and time columns parsed 100% malformed).
    if s2 and not RE_EPOCH.fullmatch(s):
        s = s + " " + s2.strip()
    if not s:
        return None
    if RE_EPOCH.fullmatch(s):
        v = float(s)
        while v > 1e11:
            v /= 1000.0
        return v
    t = None
    s_clean = s.replace("Z", "").split(".")[0] if "T" in s else s
    for fmt in FW_TIME_FORMATS:
        try:
            t = dt.datetime.strptime(s_clean, fmt)
            break
        except ValueError:
            continue
    if t is None:
        try:
            t = dt.datetime.fromisoformat(s)
        except ValueError:
            return None
    if t.tzinfo is not None:
        return t.timestamp()
    off_h = default_offset_h
    if tz:
        m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", tz.strip())
        if m:
            off_h = (1 if m.group(1) == "+" else -1) * (int(m.group(2)) + int(m.group(3)) / 60.0)
    return (t.replace(tzinfo=UTC) - dt.timedelta(hours=off_h)).timestamp()


def parse_fw(label, text, stats, opts, sink):
    lines = text.lstrip("﻿").split("\n")
    first = next((l for l in lines if l.strip()), "")
    if "srcip=" in first and ("date=" in first or "eventtime=" in first):
        for line in lines:
            if not line.strip():
                continue
            kv = {k: v.strip('"') for k, v in RE_KV.findall(line)}
            ts = parse_fw_time(kv.get("date"), kv.get("time"), kv.get("tz"), opts.fw_tz_offset_hours)
            if ts is None and kv.get("eventtime"):
                ts = parse_fw_time(kv.get("eventtime"))
            if ts is None or "srcip" not in kv or "dstip" not in kv:
                stats.malformed += 1
                continue
            _fw_emit(ts, kv.get("srcip"), kv.get("dstip"), kv.get("dstport", ""), kv.get("action", ""),
                     kv.get("app", "") or kv.get("service", ""), kv.get("hostname", "") or kv.get("url", ""), 1,
                     label, stats, sink)
        return
    reader = csv.reader(io.StringIO("\n".join(lines)))
    try:
        header = next(reader)
    except StopIteration:
        return
    hl = {h.strip().lower(): i for i, h in enumerate(header)}
    mapping = {}
    if opts.fw_map:
        for pair in opts.fw_map.split(","):
            k, _, v = pair.partition("=")
            if v.strip().lower() in hl:
                mapping[k.strip()] = hl[v.strip().lower()]
    else:
        prof_names = [opts.fw_profile] if opts.fw_profile != "auto" else list(FW_PROFILES)
        for pn in prof_names:
            prof = FW_PROFILES[pn]
            m = {}
            for canon, cands in prof.items():
                for c in cands:
                    if c.lower() in hl:
                        m[canon] = hl[c.lower()]
                        break
            if all(k in m for k in ("time", "src", "dst")):
                mapping = m
                stats.kind = "firewall:" + pn
                break
    if not all(k in mapping for k in ("time", "src", "dst")):
        stats.malformed += 1
        stats.kind = "firewall:unrecognised-columns"
        return

    def col(row, k):
        i = mapping.get(k)
        return row[i] if i is not None and i < len(row) else ""
    for row in reader:
        if not row:
            continue
        ts = parse_fw_time(col(row, "time"), col(row, "time2") or None, col(row, "tz") or None,
                           opts.fw_tz_offset_hours)
        if ts is None and "time_alt" in mapping:
            # e.g. FortiGate CSV whose eventtime cell is empty or not an epoch: fall back to date + time
            ts = parse_fw_time(col(row, "time_alt"), col(row, "time2") or None, col(row, "tz") or None,
                               opts.fw_tz_offset_hours)
        if ts is None:
            stats.malformed += 1
            continue
        try:
            cnt = int(float(col(row, "count") or 1))
        except ValueError:
            cnt = 1
        _fw_emit(ts, col(row, "src").strip(), col(row, "dst").strip(), col(row, "dport"), col(row, "action"),
                 col(row, "app"), col(row, "host"), cnt, label, stats, sink)


def _fw_emit(ts, src, dst, dport, action, app, host, count, label, stats, sink):
    sink.add_fw(ts, src, dst, str(dport), action, app, host, count, label)
    stats.records += 1
    t = dt.datetime.fromtimestamp(ts, UTC)
    stats.first = t if stats.first is None or t < stats.first else stats.first
    stats.last = t if stats.last is None or t > stats.last else stats.last


# --------------------------------------------------------------------------------------------------------------------
# Lists
# --------------------------------------------------------------------------------------------------------------------
class NetList:
    def __init__(self):
        self.ips = set()
        self.nets = []
        self.labels = {}

    def add(self, token, label=""):
        token = token.strip()
        try:
            if "/" in token:
                n = ipaddress.ip_network(token, strict=False)
                self.nets.append((n, label))
            else:
                ipaddress.ip_address(token)
                self.ips.add(token)
                self.labels[token] = label
            return True
        except ValueError:
            return False

    def match(self, ip):
        if ip in self.ips:
            return self.labels.get(ip, "") or "listed"
        if not self.nets:
            return None
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for n, label in self.nets:
            if a.version == n.version and a in n:
                return label or str(n)
        return None

    def __len__(self):
        return len(self.ips) + len(self.nets)


def load_list(paths, nl):
    for p in paths or []:
        label = os.path.basename(p)
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                tok = re.split(r"[\s,;]+", line)[0]
                nl.add(tok, label)
    return nl


def load_assets(path, default_class):
    """key (host name or IP, lower case) -> SET of classes. review 2: every membership row is kept (a later row
    no longer overwrites an earlier one) and a row's Host and IP are aliases resolved together, so a host listed as
    A by name and C by address is a conflict on both keys. Only POSITIVE classes are stored (review 1): a row
    with no / an unknown class is untagged (response default B, not "a server" for AIA-11o / AIA-12)."""
    by_key = {}
    if not path:
        return by_key
    links = collections.defaultdict(set)
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            r = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            cls = (r.get("class") or "").upper()[:1]
            if cls not in CLASS_RANK:
                continue
            keys = [r[k].lower() for k in ("ip", "host") if r.get(k)]
            for k in keys:
                by_key.setdefault(k, set()).add(cls)
                links[k].update(keys)
    out = {}
    for k in by_key:
        seen, todo = set(), [k]
        while todo:
            x = todo.pop()
            if x in seen:
                continue
            seen.add(x)
            todo.extend(links.get(x, ()))
        out[k] = frozenset().union(*(by_key.get(x, set()) for x in seen))
    return out


# --------------------------------------------------------------------------------------------------------------------
# Accumulation and scoring
# --------------------------------------------------------------------------------------------------------------------
class SourceAcc:
    __slots__ = ("ip", "ts", "stem", "status", "flags", "hosts", "hits", "samples", "builds", "uas", "fw_events",
                 "peers", "count", "cmdreq", "secreq", "hunting", "reqhost")

    def __init__(self, ip):
        self.ip = ip
        self.ts, self.stem, self.status, self.flags, self.hosts = [], [], [], [], []
        self.hits = collections.defaultdict(list)     # bid -> [(ts, host)]
        self.samples = collections.defaultdict(list)  # bid -> [sample dict]
        self.builds = []                              # (ts, build, target host) - 2026-12-13: per host
        self.uas = collections.Counter()
        self.fw_events = 0
        self.peers = collections.Counter()
        self.count = 0
        self.cmdreq = []                              # (ts, request no.) of command-bearing requests (AIA-05)
        self.secreq = []                              # (ts, request no.) of secret-reading code requests (AIA-03w)
        self.reqhost = {}                             # request no. -> interned target host (03w / 05 requests; host score)
        self.hunting = []                             # path-only signals (upload-folder script page answered 200)


def load_roles(path):
    """2026-12-13: the inventory Role column (scanner / management / dc = never a NETRECON source), keyed by host and IP
    (lower case). A missing column = no roles. review 12: the whole values of EVERY row of the same host / IP and of
    its aliases are unioned (a `dc` row plus a separate `hosting` row is `dc;hosting`, never just the last row's role)."""
    out = {}
    if not path:
        return out
    links, vals = collections.defaultdict(set), collections.defaultdict(set)
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            r = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            keys = [r[k].lower() for k in ("ip", "host") if r.get(k)]
            for k in keys:
                links[k].update(keys)
                vals[k] |= role_values(r.get("role"))
    for k in links:
        seen, todo = set(), [k]
        while todo:
            x = todo.pop()
            if x in seen:
                continue
            seen.add(x)
            todo.extend(links.get(x, ()))
        union = set().union(*(vals.get(x, set()) for x in seen))
        if union:
            out[k] = ";".join(sorted(union))
    return out


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def canon_ip(v):
    """review 10 2026-12-13: one spelling per address - ipaddress's canonical text (lower case, IPv6 compressed), an
    IPv4-mapped IPv6 address as its IPv4 form (2001:0DB8:0:0:0:0:0:1 -> 2001:db8::1, ::ffff:192.0.2.1 -> 192.0.2.1)."""
    a = ipaddress.ip_address(v)
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


def name_keys(v):
    """review 2026-12-13 (Role hosting resolution, as gen_hosting_keys.py): a host / alias value as its lookup
    keys - lower case, trailing dot stripped, and a DNS name also as its short name (web1.example.org -> web1); an address is
    itself."""
    v = (v or "").strip().lower().rstrip(".")
    if not v:
        return []
    if _is_ip(v):                            # review 3: a real address parse (ipaddress), never a hex-and-dots guess
        return [canon_ip(v)]                 # review 10: canonical spelling (IPv6 compressed, IPv4-mapped -> IPv4)
    if "." not in v:
        return [v]
    return [v, v.split(".")[0]]


def load_hosting(path):
    """2026-12-13 (design decision): keys (host name / IP, lower case) of every inventory row whose Role is `hosting` (a whole
    ;-separated role, any case, whatever its Class), plus every alias of them (rows sharing a Host or an IP), so a Role on
    the IP row reaches the name and the reverse. Names are normalised and linked full <-> short (name_keys). A missing Role
    column = no hosting hosts."""
    if not path:
        return frozenset()
    links, seeds = collections.defaultdict(set), set()
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            r = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            keys = [x for k in ("ip", "host") for x in name_keys(r.get(k))]
            for k in keys:
                links[k].update(keys)
            if role_is_hosting(r.get("role")):
                seeds.update(keys)
    seen, todo = set(), list(seeds)
    while todo:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        todo.extend(links.get(x, ()))
    return frozenset(seen)


def load_hosting_from_rows(rows):
    """Selftest helper: load_hosting() over in-memory rows (dicts with host / ip / role)."""
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Host", "IP", "Class", "Role"])
        for r in rows:
            w.writerow([r.get("host", ""), r.get("ip", ""), r.get("class", ""), r.get("role", "")])
    try:
        return load_hosting(fh.name)
    finally:
        os.unlink(fh.name)


def hosting_targets(targets, hosting):
    """2026-12-13: the targets (alias-joined `name|ip` strings) with any alias in the hosting key set (each alias normalised
    and also tried as its short name: name_keys)."""
    return [h for h in targets or [] if any(k in hosting for x in str(h).split(ALIAS_SEP) for k in name_keys(x))]


class Analyzer:
    def __init__(self, cfg, opts):
        self.cfg = cfg
        self.opts = opts
        self.hosting = frozenset()    # 2026-12-13 (design decision): Role hosting keys (alert only)
        self.src = {}
        self.internal_flows = collections.defaultdict(list)   # 2026-12-13: internal src -> [(ts, dst, dport, label)]
        self.roles = {}
        self.host_intern = {}
        self.host_names = []
        self.internal = [ipaddress.ip_network(n) for n in opts.internal_nets]
        self.ioc = NetList()
        self.allow = NetList()
        self.assets = {}
        self.warnings = []
        self.host_requests = collections.Counter()
        self.lab_public = [ipaddress.ip_network(n, strict=False) for n in (getattr(opts, "lab_public_nets", None)
                                                                          or [])]
        self.src_requests_by_host = collections.defaultdict(collections.Counter)

    def positive_server(self, key):
        """A POSITIVE A-D membership in the asset file (conflicts included: it is a server either way)."""
        return bool(resolve_target(key, self.assets, "-") & set("ABCD"))

    def is_internal(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in self.internal)

    def _h(self, host):
        i = self.host_intern.get(host)
        if i is None:
            i = len(self.host_names)
            self.host_intern[host] = i
            self.host_names.append(host)
        return i

    def acc(self, ip):
        a = self.src.get(ip)
        if a is None:
            a = self.src[ip] = SourceAcc(ip)
        return a

    def _sample(self, a, bid, ts, method, stem, query, status, ua, label):
        if len(a.samples[bid]) < 3:
            a.samples[bid].append({"utc": iso_ts(ts), "method": method, "stem": clip(stem, 300),
                                   "query": clip(query, 200), "status": status, "ua": clip(ua, 100),
                                   "source_file": os.path.basename(label.split("!")[-1])})

    def add_web(self, ts, src, host, method, stem, query, status, ua, sc_bytes, extra, label):
        a = self.acc(src)
        flags, builds = classify_request(method, stem, query, status, ua, extra)
        h = self._h(host)
        a.ts.append(ts)
        a.stem.append(stem if len(stem) < 512 else stem[:512])
        a.status.append(status)
        a.flags.append(flags)
        a.hosts.append(h)
        reqno = a.count
        a.count += 1
        self.host_requests[h] += 1
        if flags:
            a.uas[ua[:120]] += 1
        for b in builds:
            a.builds.append((ts, b, h))
        bids = request_behaviours(flags, status, self.cfg.get("web_views"))
        for bid in bids:
            a.hits[bid].append((ts, h))
            self._sample(a, bid, ts, method, stem, query, status, ua, label)
        if "AIA-05" in bids:
            a.cmdreq.append((ts, reqno))
        if "AIA-03w" in bids:
            a.secreq.append((ts, reqno))
        if "AIA-05" in bids or "AIA-03w" in bids:
            a.reqhost[reqno] = h
        if flags & F_UPLSCRIPT and status == 200 and "AIA-05" not in bids and len(a.hunting) < 20:
            a.hunting.append({"utc": iso_ts(ts), "signal": "script page in an upload-like folder answered 200, no "
                              "command content (hunting only, review 1)", "stem": clip(stem, 200),
                              "host": host})
        if flags & F_B64OPAQUE and "AIA-05" not in bids and len(a.hunting) < 20:
            a.hunting.append({"utc": iso_ts(ts), "signal": "long base64-like value in a command-style parameter that "
                              "does not decode to command content (hunting only, never blocked; review 2)",
                              "stem": clip(stem, 200), "host": host})
        if flags & (F_SHAPE | F_TRAV) and len(a.samples["AIA-07"]) < 3:
            self._sample(a, "AIA-07", ts, method, stem, query, status, ua, label)

    def add_fw(self, ts, src, dst, dport, action, app, host, count, label):
        s_int, d_int = self.is_internal(src), self.is_internal(dst)
        if not s_int:
            ext, peer, direction = src, dst, "inbound"
        elif not d_int:
            ext, peer, direction = dst, src, "outbound"
        else:
            ext, peer, direction = None, None, "internal"
            # 2026-12-13 (NETRECON): east-west flows keyed by their SOURCE (the server); evaluated per source in
            # netrecon() on that server's own sliding timeline. Attempts (deny / drop) count like connections.
            if len(self.internal_flows[src]) < 200000:
                self.internal_flows[src].append((ts, dst, str(dport), label))
        if ext:
            hit = self.ioc.match(ext)
            if hit:
                a = self.acc(ext)
                a.fw_events += count
                a.peers[peer] += count
                h = self._h(peer)
                bid = "AIA-11"
                # review 1: AIA-11o needs a POSITIVE A-D class for the internal host in the asset file; an
                # unlisted host (untagged = B for response only) or class E stays AIA-11 (Low)
                if direction == "outbound" and self.cfg.get("aia11_outbound_medium") and \
                        self.positive_server(peer):
                    bid = "AIA-11o"
                a.hits[bid].append((ts, h))
                if len(a.samples[bid]) < 3:
                    a.samples[bid].append({"utc": iso_ts(ts), "direction": direction, "src": src, "dst": dst,
                                                "dport": dport, "action": action, "app": app, "list": hit,
                                                "source_file": os.path.basename(label)})
        if direction == "outbound":
            hl, al = (host or "").lower(), (app or "").lower()
            llm = any(hl == x or hl.endswith("." + x) for x in LLM_HOSTS) or any(w in al for w in LLM_APP_WORDS)
            if llm:
                eligible = self.positive_server(src) or self.opts.aia12_all_internal
                if eligible:
                    a = self.acc(src)
                    a.fw_events += count
                    a.peers[dst] += count
                    h = self._h(src)
                    a.hits["AIA-12"].append((ts, h))
                    if len(a.samples["AIA-12"]) < 3:
                        a.samples["AIA-12"].append({"utc": iso_ts(ts), "src": src, "dst": dst, "dport": dport,
                                                    "app": app, "host": host, "action": action,
                                                    "source_file": os.path.basename(label)})

    def netrecon(self):
        """2026-12-13 (design addition): AIA-14 from firewall exports. Per internal SOURCE address (one server's own
        sliding 5-min timeline, never merged with another source): >= min_ips distinct internal destinations, or >=
        min_ports distinct ports on one internal destination, in a window ending at each flow. Excluded sources: the
        allowlist and inventory Role scanner / management / dc. Medium, alert / report only (never blocked: the source
        is our own server; respond() refuses it as internal / own asset and AIA-14 never supports a block)."""
        c = NETRECON
        W5 = c["window_min"] * 60
        for src, flows in self.internal_flows.items():
            if self.allow.match(src) or role_values(self.roles.get(src.lower())) & set(NETRECON_EXCLUDED_ROLES):
                continue
            flows.sort()
            i, last = 0, None
            dst_n, port_n = collections.Counter(), collections.defaultdict(collections.Counter)
            for j, (t, dst, dport, label) in enumerate(flows):
                dst_n[dst] += 1
                port_n[dst][dport] += 1
                while t - flows[i][0] > W5:
                    _t, d0, p0, _l = flows[i]
                    dst_n[d0] -= 1
                    if not dst_n[d0]:
                        del dst_n[d0]
                    port_n[d0][p0] -= 1
                    if not port_n[d0][p0]:
                        del port_n[d0][p0]
                    i += 1
                why = ("%d distinct internal destinations" % len(dst_n)) if len(dst_n) >= c["min_ips"] else \
                    ("%d distinct ports on %s" % (len(port_n[dst]), dst)) if len(port_n[dst]) >= c["min_ports"] else ""
                if not why or (last is not None and t - last < W5):
                    continue
                last = t
                a = self.acc(src)
                h = self._h(src)
                a.hits["AIA-14"].append((t, h))
                if len(a.samples["AIA-14"]) < 3:
                    a.samples["AIA-14"].append({"utc": iso_ts(t), "src": src, "why": why + " in %d min" % c["window_min"],
                                                "source_file": os.path.basename(label)})

    # ---- window-level behaviours ----
    def _aia07(self, a, W):
        """2026-12-13 (design decision A): every AIA-07 window (tempo count, build enumeration) is evaluated per
        (source, TARGET HOST) on that host's own sliding timeline - requests to two hosts never combine."""
        idx_all = [i for i, f in enumerate(a.flags) if f & (F_SHAPE | F_TRAV)]
        for host in sorted({a.hosts[i] for i in idx_all}):
            self._aia07_host(a, W, [i for i in idx_all if a.hosts[i] == host], host)

    def _aia07_host(self, a, W, idx, host):
        c = self.cfg["aia07"]
        if not idx:
            return
        S = [a.ts[i] for i in idx]
        order = sorted(range(len(S)), key=S.__getitem__)
        S = [S[k] for k in order]
        idx = [idx[k] for k in order]
        thr = c["max_median_gap_s"]
        P = [0]
        for k in range(1, len(S)):
            P.append(P[-1] + (1 if S[k] - S[k - 1] <= thr else 0))
        bts = sorted((t, b) for t, b, bh in a.builds if bh == host)
        fired = set()
        for j in range(len(S)):
            i = bisect.bisect_left(S, S[j] - W)
            n = j - i + 1
            ok = False
            reason = ""
            if n >= c["min_events"]:
                m = n - 1
                le = P[j] - P[i]
                if not c["require_tempo"] or (m > 0 and le * 2 >= m):
                    ok, reason = True, "count+tempo" if c["require_tempo"] else "count"
            if not ok and c.get("min_builds"):
                # review 1: build enumeration has its own window (SPEC: 3 builds in 5 min), not the score window
                bi = bisect.bisect_left(bts, (S[j] - c.get("build_window_min", 5) * 60,))
                bj = bisect.bisect_right(bts, (S[j], "￿"))
                if len({b for _t, b in bts[bi:bj]}) >= c["min_builds"]:
                    ok, reason = True, "build enumeration"
            if ok:
                a.hits["AIA-07"].append((S[j], a.hosts[idx[j]]))
                fired.add(reason)
        if fired:
            prev = set(a.samples["AIA-07-reasons"][0]["reasons"]) if a.samples.get("AIA-07-reasons") else set()
            a.samples["AIA-07-reasons"] = [{"reasons": sorted(fired | prev)}]

    def _aia09(self, a):
        """2026-12-13 (design decision A): the sweep window, its completion and the follow-up 200 are evaluated per
        (source, TARGET HOST): a sweep spread over two servers never qualifies, and a 200 on another server is no
        follow-up."""
        for host in sorted(set(a.hosts)):
            self._aia09_host(a, [k for k in range(len(a.ts)) if a.hosts[k] == host])

    def _aia09_host(self, a, sub):
        c = self.cfg["aia09"]
        W5 = c["window_min"] * 60
        n = len(sub)
        if n < c["min_distinct_paths"]:
            return
        order = sorted(sub, key=a.ts.__getitem__)
        T = [a.ts[k] for k in order]
        G = [0.0] + [T[k] - T[k - 1] for k in range(1, n)]
        split = c.get("burst_split_s") or 0
        # prefix sums over the gaps that count for the CV: all gaps (spec), or only in-burst gaps <= split (tuned)
        PS, PS2, PN = [0.0], [0.0], [0]
        for k, g in enumerate(G):
            use = k > 0 and (not split or g <= split)
            PS.append(PS[-1] + (g if use else 0.0))
            PS2.append(PS2[-1] + (g * g if use else 0.0))
            PN.append(PN[-1] + (1 if use else 0))
        cnt = collections.Counter()
        n4 = 0
        i = 0
        bursts = []
        for j in range(n):
            kj = order[j]
            cnt[a.stem[kj].lower()] += 1
            n4 += 1 if 400 <= a.status[kj] < 500 else 0
            while T[j] - T[i] > W5:
                ki = order[i]
                s = a.stem[ki].lower()
                cnt[s] -= 1
                if not cnt[s]:
                    del cnt[s]
                n4 -= 1 if 400 <= a.status[ki] < 500 else 0
                i += 1
            size = j - i + 1
            if len(cnt) >= c["min_distinct_paths"] and n4 / size >= c["min_4xx_ratio"]:
                m = PN[j + 1] - PN[i + 1]
                if m >= 2:
                    s1 = PS[j + 1] - PS[i + 1]
                    s2 = PS2[j + 1] - PS2[i + 1]
                    mean = s1 / m
                    var = max(0.0, s2 / m - mean * mean)
                    cv = (var ** 0.5) / mean if mean > 0 else 0.0
                    if cv <= c["max_gap_cv"]:
                        if not bursts or T[j] - bursts[-1][0] > W5:
                            bursts.append((T[j], j))   # (time, position) the sweep COMPLETED (qualified)
        if not bursts:
            return
        W = self.cfg["window_min"] * 60
        # Follow-up = a 200 that means something: exec/shell/secret/sensitive-file hits, or an exploit shape.
        # review 6: the site root / default page NEVER counts, on every branch (strong included): it answers 200 to
        # any query string, so "/?x=WScript.Shell" proves no more than "/?x=../..".
        strong = F_EXEC | F_CMDPARAM | F_HDRCMD | F_UPLSCRIPT | F_SENSITIVE | F_SECRET

        def is_follow(k):
            if a.status[k] != 200 or is_root_or_default(a.stem[k]):
                return False
            f = a.flags[k]
            return bool(f & strong) or bool(f & (F_SHAPE | F_TRAV | F_CODE))
        follow = [(T[j], j, order[j]) for j in range(n) if is_follow(order[j])]
        for b, bj in bursts:
            if c["require_followup_200"]:
                # review 2: the qualifying 200 must FOLLOW the sweep. review 3: "follow" = strictly AFTER
                # the request that COMPLETED the qualifying sweep (by position, so a 200 inside the sweep - e.g. a
                # 404, a 200, then 49 more 404s - or the 200 that itself completes the distinct-path count never
                # counts), within the score window
                f = next(((t, k) for t, pos, k in follow if pos > bj and t <= b + W), None)
                if f:
                    a.hits["AIA-09"].append((f[0], a.hosts[f[1]]))
            else:
                k = order[bj]
                a.hits["AIA-09"].append((b, a.hosts[k]))
        a.samples["AIA-09"] = (a.samples.get("AIA-09") or [])[:2] + [{"bursts": len(bursts), "first_burst_utc": iso_ts(bursts[0][0]),
                                                                       "host": self.host_names[a.hosts[order[0]]]}]

    def score_source(self, a):
        W = self.cfg["window_min"] * 60
        w = self.cfg["weights"]
        if a.ts:
            self._aia07(a, W)
            self._aia09(a)
        ioc_hit = self.ioc.match(a.ip)
        if ioc_hit and a.ts and "AIA-11" not in a.hits:
            for t, h in zip(a.ts, a.hosts):
                a.hits["AIA-11"].append((t, h))
            a.samples["AIA-11"].append({"list": ioc_hit, "note": "source IP listed; web requests present"})
        hits = {b: sorted(v) for b, v in a.hits.items() if v}
        if not hits:
            return None
        htimes = {b: [t for t, _h in v] for b, v in hits.items()}
        # 2026-12-13 (design decision A): every window - tempo booster, AIA-05 / 03w corroboration, the score window -
        # is evaluated per (source, TARGET HOST) on that host's own sliding timeline; requests to two hosts never combine.
        # The source's result = its best host window (the block decision stays per source address, as before).
        tc = self.cfg["tempo"]
        need = self.cfg.get("corroboration_min_requests", 2)
        span = self.cfg.get("corroboration_window_min", 30) * 60
        sig_h = collections.defaultdict(list)
        for t, f, hh in zip(a.ts, a.flags, a.hosts):
            if f & SIGNAL:
                sig_h[hh].append(t)
        P_h = {}
        for hh, sg in sig_h.items():
            sg.sort()
            P = [0]
            for k in range(1, len(sg)):
                P.append(P[-1] + (1 if sg[k] - sg[k - 1] <= tc["max_median_gap_s"] else 0))
            P_h[hh] = P

        def tempo_at(t, hh):
            sig, P = sig_h.get(hh, []), P_h.get(hh, [0])
            if len(sig) < tc["min_events"]:
                return False, 0
            j = bisect.bisect_right(sig, t) - 1
            if j < 0:
                return False, 0
            i = bisect.bisect_left(sig, t - W)
            n = j - i + 1
            if n < tc["min_events"]:
                return False, n
            return (P[j] - P[i]) * 2 >= n - 1, n

        # command / secret requests per target host (corroboration never counts another host's request)
        cs_h = collections.defaultdict(list)
        for x in set(a.cmdreq) | set(a.secreq):
            cs_h[a.reqhost.get(x[1])].append(x)
        for v in cs_h.values():
            v.sort()

        def conf_of(b, t, hh):
            """review 1: AIA-05 / AIA-03w are High only when corroborated (>= `need` distinct command- or
            secret-bearing requests from this source in the window); a single request is Medium."""
            base = BEHAVIOURS[b][1]
            # review 2: secret- (03w) and command-bearing (05) requests count TOGETHER toward corroboration,
            # each distinct request once, in the sliding window ending at t
            # review 4: High is carried by a request that HAS the behaviour, inside ITS OWN 30-min window
            # 2026-12-13: ... and only requests to the SAME target host count (per-host windows)
            if b in ("AIA-05", "AIA-03w"):
                own = [x for x in (a.cmdreq if b == "AIA-05" else a.secreq) if a.reqhost.get(x[1]) == hh]
                cs_t = cs_h.get(hh, [])
                ok = False
                for (c, _r) in own:
                    if t - W <= c <= t:
                        i = bisect.bisect_left(cs_t, (c - span, -1))
                        j = bisect.bisect_right(cs_t, (min(c + span, t), 1 << 62))
                        if len({r for _x, r in cs_t[i:j]}) >= need:
                            ok = True
                            break
                if not ok:
                    return "Medium"
            return base
        ttd30 = ttd60 = None
        best = (-1, None, set(), False, {}, None)
        best_by_h = {}          # review 19: each target host's own best window (score, confs) - per-target evidence
        for hh in sorted({h for v in hits.values() for _t, h in v}):
            htimes = {b: sorted(t for t, h in v if h == hh) for b, v in hits.items()}
            htimes = {b: v for b, v in htimes.items() if v}
            for t in sorted({t for v in htimes.values() for t in v}):
                present = set()
                for b, tl in htimes.items():
                    k = bisect.bisect_right(tl, t)
                    if k and tl[k - 1] >= t - W:
                        present.add(b)
                core = {b for b in present if BEHAVIOURS[b][1] != "Booster"}
                confs = {b: conf_of(b, t, hh) for b in core}
                sc = sum(w[confs[b]] for b in core)
                tempo = False
                if core:
                    if not core <= set(tc.get("not_with_only", [])):
                        tempo, _n = tempo_at(t, hh)
                    sc += w["tempo"] if tempo else 0
                    sc += w["AIA-13"] if "AIA-13" in present else 0
                if sc > best[0]:
                    best = (sc, t, present, tempo, confs, hh)
                if sc > best_by_h.get(hh, (-1,))[0]:
                    best_by_h[hh] = (sc, confs)
                if sc >= self.cfg["bands"]["activity"] and (ttd30 is None or t < ttd30):
                    ttd30 = t
                if sc >= self.cfg["bands"]["likely"] and (ttd60 is None or t < ttd60):
                    ttd60 = t
        score, tend, present, tempo, confs, best_h = best
        core = {b for b in present if BEHAVIOURS[b][1] != "Booster"}
        conf = max((confs.get(b, BEHAVIOURS[b][1]) for b in core), key=lambda c: CONF_RANK[c], default=None)
        # AIA-11 is Low alone and "High if paired with 01-06": the max() above already gives High when paired.
        # median gap over signal events in the best window (its host), for the report
        mg = None
        sig = sig_h.get(best_h, [])
        if sig and tend is not None:
            i = bisect.bisect_left(sig, tend - W)
            j = bisect.bisect_right(sig, tend)
            seg = sig[i:j]
            if len(seg) >= 2:
                mg = statistics.median([seg[k] - seg[k - 1] for k in range(1, len(seg))])
        hosts_hit = collections.Counter(h for v in hits.values() for _t, h in v)
        first_exploit = next((t for t, f in sorted(zip(a.ts, a.flags)) if f & EXPLOITLIKE), None)
        # review 2: block expiry counts from the newest qualifying EVENT, not the run time.
        # review 3: only events that INDEPENDENTLY support the block decision count - hits of a behaviour whose
        # own confidence at that moment is High or Medium (the matrix blocks only at those). Boosters and Low
        # behaviours (AIA-10, inbound AIA-11 list hits) never move the expiry: an old Medium command request followed
        # days later by a Low IOC hit is NOT renewed by the IOC hit.
        # review 4: ... and only when the event's OWN target permits a block: a hit on a class E host (E Medium =
        # notify, E High = isolate, never an IP block) or on a conflicted host never sets or extends the expiry, so an
        # old High on a server followed by a new Medium on an endpoint does not renew the server's block.
        def supports(b, t, h):
            if BEHAVIOURS[b][1] in ("Booster", "Low") or b == "AIA-14":
                return False
            if conf_of(b, t, h) not in ("High", "Medium"):
                return False
            hc = self.asset_class([self.host_names[h]])
            if hosting_targets([self.host_names[h]], self.hosting):
                return False             # review 18: a detection on a Role hosting target never supports a block
            return not hc.startswith("conflict:") and hc != "E"
        last_event = max((t for b, v in hits.items() for t, h in v if supports(b, t, h)), default=None)
        # review 19: per-target qualifying evidence - each target host's own best score / confidence and its newest
        # SUPPORTING event (hosting targets, Low / booster-only and class E / conflicted targets never support)
        per_host = {}
        for hh, (sc_h, confs_h) in best_by_h.items():
            sup = [t for b, v in hits.items() for t, h in v if h == hh and supports(b, t, h)]
            core_h = [c for b, c in confs_h.items() if BEHAVIOURS[b][1] != "Booster"]
            per_host[self.host_names[hh]] = {"score": sc_h, "last_support": max(sup) if sup else None,
                                             "confidence": max(core_h, key=lambda c: CONF_RANK[c], default=None)}
        # review 4: every behaviour's reported confidence = its highest confidence at any of its OWN hit times
        # (was: the best-window value, else the catalogue value - a lone command request outside the best window was
        # reported as High because AIA-05's catalogue confidence is High)
        conf_all = {}
        for b, v in hits.items():
            if BEHAVIOURS[b][1] == "Booster":
                continue
            if b in ("AIA-05", "AIA-03w"):
                # the request's own window both ways (SPEC: another qualifying request within 30 min of it), among
                # the requests to the SAME target host (2026-12-13)
                own = a.cmdreq if b == "AIA-05" else a.secreq
                hi = False
                for c, r0 in own:
                    cs_t = cs_h.get(a.reqhost.get(r0), [])
                    if len({r for _x, r in cs_t[bisect.bisect_left(cs_t, (c - span, -1)):
                                                bisect.bisect_right(cs_t, (c + span, 1 << 62))]}) >= need:
                        hi = True
                        break
                conf_all[b] = "High" if hi else "Medium"
                continue
            conf_all[b] = max((conf_of(b, t, h_) for t, h_ in v), key=lambda c: CONF_RANK[c], default=BEHAVIOURS[b][1])
        return {
            "confidences_all": conf_all,
            "per_host": per_host,
            "last_event": last_event,
            "score": score, "window_end": tend, "present": present, "tempo": tempo, "confidence": conf,
            "confidences": confs,
            "ttd30": ttd30, "ttd60": ttd60, "median_gap_s": mg, "hits": hits, "ioc": ioc_hit,
            "hosts": [self.host_names[h] for h, _c in hosts_hit.most_common(5)],      # display only
            # review 3: the class decision (conflict / class A) uses EVERY targeted host, not the top 5
            "all_hosts": [self.host_names[h] for h, _c in hosts_hit.most_common()],
            "first_exploit": first_exploit,
            # review 6: per-request (time, request no., host) of this source's command / secret requests, for the host
            # score's per-source corroboration
            "webreqs": {"AIA-05": [(t_, r_, a.reqhost.get(r_)) for t_, r_ in a.cmdreq],
                        "AIA-03w": [(t_, r_, a.reqhost.get(r_)) for t_, r_ in a.secreq]},
        }

    def asset_class(self, hosts):
        """Class of the targeted host(s): the stricter of several hosts; untagged = default (B). review 2: a host
        with more than one class membership (any combination) returns "conflict:<classes>" - fail closed."""
        best = None
        for h in hosts:
            cs = resolve_target(h, self.assets, self.cfg["default_asset_class"])
            if len(cs) > 1:
                return "conflict:" + "+".join(sorted(cs))
            c = next(iter(cs))
            if best is None or CLASS_RANK[c] > CLASS_RANK[best]:
                best = c
        return best or self.cfg["default_asset_class"]

    def respond(self, ip, r, as_of):
        band = band_of(r["score"], self.cfg)
        conf = r["confidence"]
        hosted = hosting_targets(r.get("all_hosts") or r["hosts"], self.hosting)
        # review 18 (per detection): the class / block decision rests only on the NON-hosting targets; detections on a
        # Role hosting target never support a block (supports() drops them from last_event)
        nonhost = [h for h in (r.get("all_hosts") or r["hosts"]) if h not in hosted]
        # review 19: the ACTION decision (score, confidence, class, supporting time) rests on qualifying NON-hosting
        # evidence only - each target's own best window and newest supporting event; the source-wide score / confidence
        # stay for detection and reporting. (No hosting target = the same evidence as source-wide.)
        ev = {h: e for h, e in (r.get("per_host") or {}).items() if h not in hosted and e.get("last_support") is not None}
        aconf, bscore, blast = conf, r["score"], r.get("last_event")
        if hosted:
            nonhost = sorted(ev)
            bscore = max((e["score"] for e in ev.values()), default=0)
            aconf = max((e["confidence"] for e in ev.values() if e.get("confidence")), key=lambda c: CONF_RANK[c],
                        default=None)
            blast = max((e["last_support"] for e in ev.values()), default=None)
        cls = self.asset_class(nonhost or r.get("all_hosts") or r["hosts"])
        # review 20: detection / reporting / paging keep the class of EVERY target (a class A target stays class A when it
        # is also hosting); `action_class` (the non-hosting targets) drives the block decision only
        report_cls = self.asset_class(r.get("all_hosts") or r["hosts"])
        out = {"band": band, "confidence": conf, "asset_class": report_cls, "action_class": cls, "matrix_actions": [],
               "mode": self.opts.mode,
               "recommended_now": [], "block": False, "block_candidate": False, "block_expiry_utc": None,
               "notes": []}
        if not conf:
            out["notes"].append("boosters only: no response")
            out["no_block_reason"] = "boosters only"
            return out
        if hosted:
            out["hosting_targets"] = hosted[:5]
            out["notes"].append("%s for Role hosting target(s) %s: their detections never support a block" % (
                HOSTING_ALERT_ONLY, ", ".join(hosted[:3])))
        if hosted and (not nonhost or blast is None or not aconf):
            # 2026-12-13 (design decision): a targeted host with inventory Role hosting = alert only, whatever the mode or class:
            # no block (EDL or hold), no candidate, no host action. Detection, confidence and score are unchanged.
            # review 18: only when no detection on a NON-hosting target independently supports a block
            out["hosting"] = True
            out["matrix_actions"] = ["notify (%s: no automated action of any kind)" % HOSTING_ALERT_ONLY]
            out["recommended_now"] = ["%s: targeted host(s) %s have inventory Role hosting (shared / student web "
                                      "hosting) - no block, kill, quarantine or isolation is automated; a person decides"
                                      % (HOSTING_ALERT_ONLY, ", ".join(hosted[:3])), NEVER_AUTOMATIC]
            out["notes"].append("%s (Role hosting on %s)" % (HOSTING_ALERT_ONLY, ", ".join(hosted[:3])))
            out["no_block_reason"] = HOSTING_ALERT_ONLY
            return out
        if cls.startswith("conflict:"):
            # review 2 (SPEC rule 4): conflicting class membership of ANY combination fails closed
            out["class_conflict"] = True
            out["matrix_actions"] = ["notify (asset class conflict: no automated action)"]
            out["recommended_now"] = ["notify only: targeted host is in more than one asset class (%s); fix the "
                                      "inventory - no block, kill, quarantine or isolation is automated" % cls[9:],
                                      NEVER_AUTOMATIC]
            out["notes"].append("asset class conflict %s: fail closed (notify only)" % cls[9:])
            out["no_block_reason"] = "asset class conflict %s" % cls[9:]
            return out
        acts = MATRIX[cls][aconf]
        out["matrix_actions"] = acts
        wants_block = any("block source IP" in x for x in acts)
        if "AIA-14" in (r.get("present") or ()) or "AIA-14" in (r.get("hits") or {}):
            # 2026-12-13: an AIA-14 source is OUR server conducting reconnaissance - never an IP block (notify / page)
            wants_block = False
            out["notes"].append("AIA-14 NETRECON: the source is an internal server (alert / report only, never "
                                "blocked; host action only through an EDR sequence)")
        allow = self.allow.match(ip)
        internal = self.is_internal(ip)
        # review 1: only the attacker's source IP is ever blocked. Fail closed on anything that is not a plain
        # external unicast address, or that is one of our own assets.
        # review 3: block eligibility defaults to FALSE and is set only for ONE public unicast address
        # (documentation, CGNAT, private, multicast, reserved, link-local, loopback and missing are all rejected)
        odd = not public_unicast(ip, self.lab_public)
        ours = ip.lower() in self.assets
        if hosting_targets([ip], self.hosting):
            # review 2026-12-13: a hosting server's own address as the source = never blocked (alert only)
            ours = True
            out["notes"].append("%s: the source address is a Role hosting server" % HOSTING_ALERT_ONLY)
        proxy = ip in self.opts.trusted_proxy
        unattributed = ip.startswith("xff-unattributed")
        if unattributed:
            out["notes"].append("source not attributable: the request came through a trusted proxy with a missing, "
                                "malformed or internal client hop in X-Forwarded-For (fail closed, never blocked)")
        if proxy:
            out["notes"].append("address is a configured trusted proxy: never blocked")
        if odd and not unattributed:
            out["notes"].append("not a public unicast address (private, documentation, CGNAT, multicast, reserved, "
                                "loopback, link-local or malformed): never blocked")
        if ours:
            out["notes"].append("address is in the asset file (one of our servers): never blocked")
        internal = internal or odd or ours or proxy
        if allow:
            out["notes"].append("allowlisted (%s): never blocked; review the activity with the owner" % allow)
        if internal:
            out["notes"].append("internal/private source: not blockable at the edge; if this is a reverse proxy or "
                                "SNAT address, log X-Forwarded-For and re-run with --xff-field")
        if bscore < self.cfg["block"]["min_score"]:
            out["notes"].append("score %d below block.min_score %d: triage only" % (bscore,
                                                                                   self.cfg["block"]["min_score"]))
        block_ok = False
        block_ok = bool(wants_block and not allow and not internal and bscore >= self.cfg["block"]["min_score"])
        if block_ok and aconf == "Low":
            block_ok = False                    # review 3: Low (e.g. inbound AIA-11 alone) never blocks
        last = blast
        # review 19: the qualifying evidence PER TARGET, stored with the block for revalidation
        days_ = self.cfg["block"]["expiry_days"]
        out["block_evidence"] = {h: {"class": self.asset_class([h]), "confidence": e.get("confidence"),
                                     "score": e["score"], "last_utc": iso_ts(e["last_support"]),
                                     "expiry_utc": "never" if self.asset_class([h]) == "A" else
                                     iso(dt.datetime.fromtimestamp(e["last_support"], UTC) + dt.timedelta(days=days_))}
                                 for h, e in ev.items()
                                 if e.get("confidence") in ("High", "Medium") and e["score"] >= self.cfg["block"]["min_score"]}
        exp_t = None if last is None else dt.datetime.fromtimestamp(last, UTC) + \
            dt.timedelta(days=self.cfg["block"]["expiry_days"])
        if block_ok and last is None:
            block_ok = False                    # no event independently supports a block (e.g. Low-only window)
            out["notes"].append("no High/Medium event supports a block: not blocked")
        if block_ok and cls != "A" and exp_t is not None and exp_t <= as_of:
            # review 2: expiry counts from the newest qualifying event; old (replayed) evidence that is past
            # its 7 days never creates or renews a block
            block_ok = False
            out["notes"].append("newest qualifying event %s is more than %d days before as-of: not blocked (old log)"
                                % (iso(dt.datetime.fromtimestamp(last, UTC)), self.cfg["block"]["expiry_days"]))
        out["last_event_utc"] = iso_ts(last)
        # review 1: Audit blocks nothing. The source is a block CANDIDATE (separately labelled report); the
        # actionable list exists only in contain-light / full.
        out["block_candidate"] = block_ok
        out["block"] = block_ok and self.opts.mode != "audit"
        if block_ok:
            if cls == "A":
                out["block_expiry_utc"] = "never (class A: human release)"
            else:
                out["block_expiry_utc"] = iso(exp_t)
        if not out["block"]:
            out["no_block_reason"] = ("matrix has no IP block for class %s at %s" % (cls, conf) if not wants_block
                                      else "allowlisted" if allow else "source not attributable" if unattributed
                                      else "trusted proxy" if proxy else "own asset" if ours
                                      else "internal / non-unicast source" if internal
                                      else "audit mode (candidate only)" if block_ok
                                      else "old evidence (expired)" if exp_t is not None and exp_t <= as_of
                                      else "no supporting High/Medium event" if last is None
                                      else "score below block threshold")
        else:
            out["block_reason"] = "%s confidence on class %s, one validated public attacker source" % (conf, cls)
        mode = self.opts.mode
        for x in acts:
            hostside = any(k in x for k in ("isolat", "kill", "quarantine", "recycle", "collect"))
            if mode == "audit":
                rec = "AUDIT (notify only), would: " + x
            elif hostside and any(k in x for k in ("isolat", "kill", "quarantine")):
                # review 1: this tool sees web / firewall logs only. Web-only evidence never isolates, kills or
                # quarantines automatically; those follow EDR evidence or a human decision.
                rec = "human-approved (web/firewall evidence only; needs EDR confirmation): " + x
            elif mode == "contain-light" and "isolat" in x:
                rec = "needs human approval (contain-light): " + x
            else:
                rec = x
            if "block source IP" in x and not block_ok:
                rec = "suppressed (" + out.get("no_block_reason", "not blockable") + "): " + x
            if hostside:
                rec += " [on targeted host(s): %s]" % ", ".join(r["hosts"][:3])
            out["recommended_now"].append(rec)
        out["recommended_now"].append(NEVER_AUTOMATIC)
        return out

    def _host_corroborated(self, results, host, b, t, W):
        """review 6: a host's AIA-05 / AIA-03w is High only when ONE source corroborated it on this host: a request of
        behaviour b from that source to this host inside the scoring window (t - W .. t) with >= `need` distinct
        command- or secret-bearing requests from the SAME source to the SAME host inside that request's own 30-min
        window (up to t). Requests of different sources never corroborate each other (was: any two qualifying requests
        on the host, so one request from each of two unrelated clients scored High)."""
        need = self.cfg.get("corroboration_min_requests", 2)
        span = self.cfg.get("corroboration_window_min", 30) * 60
        for r in results.values():
            wr = r.get("webreqs") or {}
            mine = [(x, q) for x, q, h in wr.get("AIA-05", []) + wr.get("AIA-03w", [])
                    if h is not None and self.host_names[h] == host]
            if not mine:
                continue
            for c, _q in [(x, q) for x, q, h in wr.get(b, []) if h is not None and self.host_names[h] == host]:
                if not (t - W <= c <= t):
                    continue
                if len({q for x, q in mine if c - span <= x <= min(c + span, t)}) >= need:
                    return True
        return False

    def host_scores(self, results):
        W = self.cfg["window_min"] * 60
        w = self.cfg["weights"]
        per = collections.defaultdict(lambda: collections.defaultdict(list))
        for ip, r in results.items():
            for b, v in r["hits"].items():
                if BEHAVIOURS[b][1] == "Booster":
                    continue
                for t, h in v:
                    per[self.host_names[h]][b].append((t, ip))
        out = []
        for host, bm in per.items():
            tl = {b: sorted(v) for b, v in bm.items()}
            cands = sorted({t for v in tl.values() for t, _ in v})
            best = (0, None, set(), set())
            tt = {b: [x for x, _ in v] for b, v in tl.items()}
            for t in cands:
                present, srcs = set(), set()
                for b, v in tl.items():
                    times = tt[b]
                    k = bisect.bisect_right(times, t)
                    lo = bisect.bisect_left(times, t - W)
                    if k > lo:
                        present.add(b)
                        srcs.update(ip for _x, ip in v[lo:k])
                s = 0
                for b in present:
                    c = BEHAVIOURS[b][1]
                    if b in ("AIA-05", "AIA-03w") and not self._host_corroborated(results, host, b, t, W):
                        c = "Medium"
                    s += w[c]
                if s > best[0]:
                    best = (s, t, present, srcs)
            out.append({"host": host, "asset_class": self.asset_class([host]), "score": best[0],
                        "band": band_of(best[0], self.cfg), "window_end_utc": iso_ts(best[1]),
                        "behaviours": sorted(best[2]), "sources_in_window": len(best[3]),
                        "requests": self.host_requests.get(self.host_intern.get(host), 0)})
        out.sort(key=lambda x: -x["score"])
        return out


def band_of(score, cfg):
    if score >= cfg["bands"]["likely"]:
        return "agent intrusion likely"
    if score >= cfg["bands"]["activity"]:
        return "agent activity"
    return "noise"


def iso(t):
    if t is None:
        return None
    if isinstance(t, str):
        return t
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_ts(ts):
    return None if ts is None else dt.datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def clip(s, n):
    s = s or ""
    return s if len(s) <= n else s[:n] + "...[+%d]" % (len(s) - n)


_CTRL = re.compile(r"[\x00-\x1f\x7f\u0085  ​-‏‪-‮⁦-⁩]")


def md_safe(s, n=160):
    """Target text is hostile: neutralise control/bidi/line-separator characters, backticks and pipes, then wrap in
    a code span so Markdown renderers show it as data."""
    s = clip(str(s), n)
    s = _CTRL.sub(lambda m: "\\u%04x" % ord(m.group(0)), s)
    s = s.replace("`", "'").replace("|", "\\|")
    return "`" + s + "`" if s else "`-`"


# --------------------------------------------------------------------------------------------------------------------
# Run + output
# --------------------------------------------------------------------------------------------------------------------
def run(opts):
    cfg = copy.deepcopy(PROFILES[opts.profile])
    if opts.config:
        with open(opts.config, encoding="utf-8") as fh:
            deep_update(cfg, json.load(fh))
    if opts.window_min:
        cfg["window_min"] = opts.window_min
    an = Analyzer(cfg, opts)
    load_list(opts.ioc, an.ioc)
    load_list(opts.allowlist, an.allow)
    an.assets = load_assets(opts.assets, cfg["default_asset_class"])
    an.roles = load_roles(opts.assets)
    an.hosting = load_hosting(opts.assets)
    inputs = []
    for label, text in iter_text_sources(opts.iis or [], opts.member_glob, opts.max_member_mb):
        st = InputStats(label, "iis-w3c")
        if text is None:
            an.warnings.append("skipped (over --max-member-mb): %s" % label)
            continue
        parse_iis(label, text, st, opts, an)
        inputs.append(st)
    for label, text in iter_text_sources(opts.fw or [], "*", opts.max_member_mb):
        st = InputStats(label, "firewall")
        if text is None:
            an.warnings.append("skipped (over --max-member-mb): %s" % label)
            continue
        parse_fw(label, text, st, opts, an)
        inputs.append(st)
    for st in inputs:
        if st.header_changes:
            an.warnings.append("%s: #Fields header changed %d time(s) mid-file (handled)" % (st.path,
                                                                                          st.header_changes))
        if st.kind == "firewall:unrecognised-columns":
            an.warnings.append("%s: firewall columns not recognised; pass --fw-profile or --fw-map" % st.path)
    total = sum(a.count for a in an.src.values())
    if total:
        top = max(an.src.values(), key=lambda a: a.count)
        if an.is_internal(top.ip) and top.count / total > 0.5:
            an.warnings.append(
                "c-ip %s (internal) carries %.0f%% of all requests: probably a reverse proxy / load balancer SNAT. "
                "Per-source scoring and IP blocking are collapsed onto it; log X-Forwarded-For and use --xff-field."
                % (top.ip, 100.0 * top.count / total))
    an.netrecon()                 # 2026-12-13: AIA-14 (firewall east-west bursts), before scoring
    results = {}
    for ip, a in an.src.items():
        r = an.score_source(a)
        if r:
            results[ip] = r
    as_of = dt.datetime.fromisoformat(opts.as_of).replace(tzinfo=UTC) if opts.as_of else dt.datetime.now(UTC)
    report = build_report(an, results, inputs, as_of, cfg)
    if opts.out_dir:
        write_outputs(report, opts, an)
    return report


def deep_update(d, u):
    for k, v in u.items():
        if isinstance(v, dict) and isinstance(d.get(k), dict):
            deep_update(d[k], v)
        else:
            d[k] = v


def build_report(an, results, inputs, as_of, cfg):
    sources = []
    for ip, r in results.items():
        a = an.src[ip]
        resp = an.respond(ip, r, as_of)
        beh = []
        for b in sorted(r["hits"]):
            v = r["hits"][b]
            beh.append({"id": b, "name": BEHAVIOURS[b][0],
                        "confidence": r.get("confidences_all", {}).get(b) or r.get("confidences", {}).get(b, BEHAVIOURS[b][1]),
                        "via": "fw" if b in ("AIA-11", "AIA-11o", "AIA-12") else "web", "hits": len(v),
                        "first_utc": iso_ts(v[0][0]), "in_best_window": b in r["present"],
                        "evidence": a.samples.get(b, [])})
        if a.samples.get("AIA-07-reasons"):
            for x in beh:
                if x["id"] == "AIA-07":
                    x["fired_by"] = a.samples["AIA-07-reasons"][0]["reasons"]
        first = min(a.ts) if a.ts else None
        sources.append({
            "ip": ip, "internal": an.is_internal(ip), "allowlisted": bool(an.allow.match(ip)),
            "ioc": r["ioc"], "requests": a.count, "fw_events": a.fw_events,
            "first_seen_utc": iso_ts(first), "last_seen_utc": iso_ts(max(a.ts)) if a.ts else None,
            "first_exploit_like_utc": iso_ts(r["first_exploit"]),
            "score": r["score"], "band": band_of(r["score"], cfg),
            "best_window_end_utc": iso_ts(r["window_end"]),
            "behaviours_in_best_window": sorted(r["present"]), "tempo_booster": r["tempo"],
            "median_gap_signal_events_s": None if r["median_gap_s"] is None else round(r["median_gap_s"], 2),
            "ttd_utc": {"score_ge_30": iso_ts(r["ttd30"]), "score_ge_60": iso_ts(r["ttd60"])},
            "targeted_hosts": r["hosts"], "all_targeted_hosts": r.get("all_hosts") or r["hosts"],
            "top_user_agents_on_flagged": [u for u, _ in a.uas.most_common(3)],
            "behaviours": beh, "response": resp,
        })
    sources.sort(key=lambda s: (-s["score"], s["first_seen_utc"] or ""))
    block = [s for s in sources if s["response"]["block"]]
    cand = [s for s in sources if s["response"]["block_candidate"]]
    hunting = [dict(h, source=ip) for ip, a in an.src.items() for h in a.hunting]
    return {
        "meta": {"tool": "aia_analyze.py", "version": VERSION, "generated_utc": iso(dt.datetime.now(UTC)),
                 "as_of_utc": iso(as_of), "profile": an.opts.profile, "mode": an.opts.mode, "config": cfg,
                 "inputs": [st.as_dict() for st in inputs], "warnings": an.warnings,
                 "lists": {"ioc_entries": len(an.ioc), "allowlist_entries": len(an.allow),
                           "asset_entries": len(an.assets)},
                 "disclaimer": "Recommendations only. This tool acted on nothing. Review before loading any list."},
        "summary": {"sources_total": len(an.src), "sources_scored": len(sources),
                    "likely": sum(1 for s in sources if s["score"] >= cfg["bands"]["likely"]),
                    "activity": sum(1 for s in sources if cfg["bands"]["activity"] <= s["score"] < cfg["bands"]["likely"]),
                    "block_recommended": len(block), "audit_block_candidates": len(cand) if an.opts.mode == "audit"
                    else 0, "hunting_signals": len(hunting)},
        "sources": sources,
        "hosts": an.host_scores(results),
        # actionable (contain-light / full only); empty in audit
        "blocklist": [{"ip": s["ip"], "expiry_utc": s["response"]["block_expiry_utc"], "score": s["score"],
                       "asset_class": s["response"].get("action_class") or s["response"]["asset_class"],
                       "behaviours": s["behaviours_in_best_window"],
                       "last_event_utc": s["response"].get("last_event_utc"), "targets": s["all_targeted_hosts"],
                       "evidence": s["response"].get("block_evidence") or {}}
                      for s in block],
        # audit only: what contain-light / full WOULD block (never written as a loadable list)
        "audit_block_candidates": [{"ip": s["ip"], "would_expire_utc": s["response"]["block_expiry_utc"],
                                    "score": s["score"], "behaviours": s["behaviours_in_best_window"]}
                                   for s in cand] if an.opts.mode == "audit" else [],
        "hunting": hunting[:200],
    }


def write_outputs(rep, opts, an=None):
    os.makedirs(opts.out_dir, exist_ok=True)
    base = os.path.join(opts.out_dir, opts.prefix)
    if rep["meta"]["mode"] == "audit":
        # review 1: Audit writes NO block list and does not touch the block state; candidates go to a labelled
        # file whose every line is a comment, so a firewall that loads it by mistake gets nothing.
        with open(base + "_AUDIT_block_candidates.txt", "w", encoding="utf-8") as fh:
            fh.write(render_candidates(rep))
        # review 2: switching to Audit REVOKES what an earlier contain-light / full run left active. The consumed
        # EDL is emptied (header only) and the state archived, with an audit-log transition; otherwise a firewall
        # still reading aia_edl_plain.txt would keep blocking during Audit.
        state_path = opts.block_state or os.path.join(opts.out_dir, "aia_block_state.json")
        as_of = dt.datetime.fromisoformat(rep["meta"]["as_of_utc"].replace("Z", "")).replace(tzinfo=UTC)
        rep["meta"]["audit_revocation"] = revoke_for_audit(state_path, as_of, base=base)
    else:
        state_path = opts.block_state or os.path.join(opts.out_dir, "aia_block_state.json")
        as_of = dt.datetime.fromisoformat(rep["meta"]["as_of_utc"].replace("Z", "")).replace(tzinfo=UTC)
        allow = load_list(opts.allowlist, NetList())
        state = merge_state(load_state(state_path), rep["blocklist"], as_of, rep["meta"]["mode"], allow,
                            state_path)
        # review 4: every ACTIVE entry is re-checked against the CURRENT asset classes on every run (its stored
        # targets plus whatever this run saw the source touch); a conflict or an all-E target set revokes it
        revoked = revalidate_state(state, an.assets if an else load_assets(opts.assets, "B"),
                                   an.cfg["default_asset_class"] if an else "B", as_of, state_path,
                                   {x["ip"]: x.get("all_targeted_hosts") or [] for x in rep["sources"]},
                                   {b["ip"]: b for b in rep["blocklist"]},
                                   an.hosting if an else load_hosting(opts.assets))
        if revoked:
            rep["meta"]["revoked_on_revalidation"] = revoked
            rep["blocklist"] = [b for b in rep["blocklist"] if b["ip"] not in revoked]
            for x in rep["sources"]:
                if x["ip"] in revoked:
                    x["response"]["block"] = False
                    x["response"]["no_block_reason"] = "revoked on revalidation: %s" % revoked[x["ip"]]
            rep["summary"]["block_recommended"] = len(rep["blocklist"])
        suppressed = set(state.pop("_suppressed", []))
        if suppressed:          # review 3: released (tombstoned) sources stay out of the report's block list too
            for x in rep["sources"]:
                if x["ip"] in suppressed:
                    x["response"]["block"] = False
                    x["response"]["no_block_reason"] = "released by a person (tombstone): only newer evidence re-blocks"
                    x["response"]["notes"].append("released earlier; this evidence is not newer than the release "
                                                  "watermark - not re-blocked")
            rep["blocklist"] = [b for b in rep["blocklist"] if b["ip"] not in suppressed]
            rep["summary"]["block_recommended"] = len(rep["blocklist"])
        write_edl_files(state, state_path, as_of, base)      # registers this run's copy (review 5) ...
        save_state(state_path, state)                          # ... so the state is saved after it
        rep["meta"]["block_state"] = {"path": state_path, "active_entries": len(state["entries"])}
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(rep, fh, indent=1, ensure_ascii=True)
    with open(base + ".md", "w", encoding="utf-8") as fh:
        fh.write(render_md(rep))


# ---- block state: expiry enforced by regeneration (review 1) --------------------------------------------------
# The EDL a firewall loads is ALWAYS regenerated from the state file and contains only unexpired entries; expired
# entries are dropped (and logged) on every analyze / refresh run. Class A entries never expire (human release with
# `release`). Run `refresh` from cron at least daily so expiries take effect when no new logs are analysed.
def load_state(path):
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            st = json.load(fh)
        if isinstance(st, dict) and isinstance(st.get("entries"), dict):
            return st
        raise SystemExit("block state %s is not an AIA block state file" % path)
    return {"format": "aia-block-state/1", "entries": {}}


def save_state(path, st):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh, indent=1, ensure_ascii=True, sort_keys=True)
    os.replace(tmp, path)


def audit_log(state_path, action, ip, why, undo, who="aia_analyze.py"):
    """Every change to the block state writes an audit entry (who, what, why, undo) next to the state file."""
    os.makedirs(os.path.dirname(os.path.abspath(state_path)), exist_ok=True)
    with open(state_path + ".log.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"utc": iso(dt.datetime.now(UTC)), "who": who, "action": action, "ip": ip, "why": why,
                             "undo": undo}, ensure_ascii=True) + "\n")


def _expired(e, as_of):
    x = e.get("expiry_utc")
    if not x or x == "never":
        return False
    return dt.datetime.fromisoformat(x.replace("Z", "")).replace(tzinfo=UTC) <= as_of


def prune_state(st, as_of, allow, state_path):
    for ip in list(st["entries"]):
        e = st["entries"][ip]
        if _expired(e, as_of):
            del st["entries"][ip]
            audit_log(state_path, "expire", ip, "expiry %s reached (as-of %s)" % (e["expiry_utc"], iso(as_of)),
                      "re-run analyze if the source returns")
        elif allow is not None and allow.match(ip):
            del st["entries"][ip]
            audit_log(state_path, "drop-allowlisted", ip, "now on the allowlist", "remove it from the allowlist")
    return st


def revoke_for_audit(state_path, as_of, who="aia_analyze.py", base=None):
    """Mode switch to Audit: archive the block state, empty it and regenerate the EDL files (header only) next to
    it, logging one audit entry per revoked IP plus the transition. Returns a summary (None = nothing to revoke)."""
    d = os.path.dirname(os.path.abspath(state_path))
    edls = [os.path.join(d, n) for n in ("aia_edl.txt", "aia_edl_plain.txt")]
    if base:
        edls += [base + "_blocklist.txt", base + "_blocklist_plain.txt"]
    if not os.path.isfile(state_path) and not any(os.path.isfile(x) for x in edls):
        return None
    st = load_state(state_path)
    stamp = as_of.strftime("%Y%m%dT%H%M%SZ")
    archive = state_path + ".audit-revoked-%s.json" % stamp
    revoked = sorted(st["entries"])
    if os.path.isfile(state_path):
        save_state(archive, st)
    for ip in revoked:
        audit_log(state_path, "revoke", ip, "rollout mode switched to audit: no blocks in audit", "restore %s as the "
                  "block state and run `refresh` (contain-light / full only)" % archive, who=who)
    audit_log(state_path, "mode-transition", "-", "audit: %d active block(s) revoked, EDL emptied" % len(revoked),
              "restore %s and run refresh" % archive, who=who)
    st = {"format": "aia-block-state/1", "entries": {}, "released": st.get("released", {}), "mode": "audit",
          "revoked_utc": iso(as_of), "published_copies": st.get("published_copies", []),
          "revoked_archive": archive if revoked or os.path.isfile(archive) else None}
    # review 5: an existing unregistered copy under the current prefix (written by an older version) is emptied
    # too; Audit never CREATES a block-list file
    if base and os.path.isfile(base + "_blocklist.txt") and os.path.abspath(base) not in st["published_copies"]:
        st["published_copies"].append(os.path.abspath(base))
    save_state(state_path, st)
    write_edl_files(st, state_path, as_of)
    copies = [b + "_blocklist*.txt" for b in st["published_copies"]]
    if copies:
        audit_log(state_path, "mode-transition-copies", "-", "audit: published block-list copies emptied: %s"
                  % ", ".join(copies), "restore %s and run refresh" % archive, who=who)
    return {"state": state_path, "revoked": revoked, "archive": st["revoked_archive"], "copies_emptied": copies}


def merge_state(st, blocklist, as_of, mode, allow, state_path):
    """Merge this run's blocks. review 2: expiry = newest qualifying event + 7 d (class A never); an entry is
    renewed ONLY by a strictly newer qualifying event (last_event_utc), so re-reading the same (old) logs every day
    never extends a block."""
    st["mode"] = mode
    st.setdefault("released", {})
    suppressed = []
    for b in blocklist:
        ip, exp = b["ip"], b["expiry_utc"]
        new_exp = "never" if (exp or "").startswith("never") else exp
        new_last = b.get("last_event_utc") or ""
        tomb = st["released"].get(ip)
        if tomb:
            # review 3: a human release leaves a tombstone. Evidence at or before its watermark (the newest
            # event the released entry was based on, or the release time if later) never re-blocks - replaying the
            # same old log after a class A release must not recreate the indefinite block. Only a strictly newer
            # qualifying event does (and clears the tombstone).
            if not new_last or new_last <= tomb.get("watermark_utc", ""):
                suppressed.append(ip)
                continue
            audit_log(state_path, "reblock-after-release", ip, "qualifying event %s is newer than the release "
                      "watermark %s" % (new_last, tomb.get("watermark_utc")),
                      "aia_analyze.py release --block-state %s --ip %s" % (state_path, ip))
            del st["released"][ip]
        cur = st["entries"].get(ip)
        if cur:
            old = cur["expiry_utc"]
            old_last = cur.get("last_event_utc") or ""
            if new_last and old_last and new_last <= old_last:
                continue                            # replayed / older evidence: no renewal, no change
            if old == "never" or (new_exp != "never" and new_exp <= old):
                new_exp = old
            if new_exp != old:
                audit_log(state_path, "renew", ip, "newer qualifying event %s" % new_last,
                          "aia_analyze.py release --block-state %s --ip %s" % (state_path, ip))
            cur["targets"] = sorted(set(cur.get("targets") or []) | set(b.get("targets") or []))
            ev_ = dict(cur.get("evidence") or {})
            for t_, e_ in (b.get("evidence") or {}).items():       # review 19: newest evidence per target
                if t_ not in ev_ or (e_.get("last_utc") or "") > (ev_[t_].get("last_utc") or ""):
                    ev_[t_] = e_
            cur["evidence"] = ev_
            if new_exp == "never" and old != "never":
                # review 7: NEWER qualifying class A evidence (this run's own decision) turns an expiring entry
                # into a human-release hold through the normal decision path - audited, with the hold marker
                cur["hold"] = "class A: human release only"
                cur["asset_class"] = b.get("asset_class") or "A"
                audit_log(state_path, "convert-to-hold", ip, "newer qualifying class A evidence %s: human release "
                          "only" % new_last, "aia_analyze.py release --block-state %s --ip %s" % (state_path, ip))
            cur.update({"expiry_utc": new_exp, "last_seen_utc": iso(as_of), "last_event_utc": new_last or old_last,
                        "score": max(cur.get("score", 0), b["score"]),
                        "behaviours": sorted(set(cur.get("behaviours", [])) | set(b["behaviours"]))})
        else:
            st["entries"][ip] = {"first_blocked_utc": iso(as_of), "last_seen_utc": iso(as_of), "expiry_utc": new_exp,
                                 "last_event_utc": new_last, "asset_class": b.get("asset_class"), "score": b["score"],
                                 "behaviours": b["behaviours"], "mode": mode, "targets": sorted(b.get("targets") or []),
                                 "evidence": dict(b.get("evidence") or {})}
            if not st["entries"][ip]["expiry_utc"] or st["entries"][ip]["expiry_utc"] == "never":
                st["entries"][ip]["hold"] = "class A: human release only"
            audit_log(state_path, "block", ip, "score %d, %s, mode %s" % (b["score"], ",".join(b["behaviours"]),
                                                                          mode),
                      "aia_analyze.py release --block-state %s --ip %s" % (state_path, ip))
    st["_suppressed"] = suppressed
    return prune_state(st, as_of, allow, state_path)


def classes_of(targets, assets, default_class):
    """Current class decision over every target (the analyzer's own asset_class rule): ("conflict", "A+C") / (cls, "")."""
    best = None
    for h in targets:
        cs = resolve_target(h, assets, default_class)
        if len(cs) > 1:
            return "conflict", "+".join(sorted(cs))
        c = next(iter(cs))
        if best is None or CLASS_RANK[c] > CLASS_RANK[best]:
            best = c
    return best or default_class, ""


def revalidate_state(st, assets, default_class, as_of, state_path, seen=None, fresh=None, hosting=None):
    """review 4: an active block is only as good as the classification it was made under. Every analyze run (and
    `refresh --assets`) re-resolves each ACTIVE entry's targets (stored at block time, plus the hosts this run saw the
    source reach) against the CURRENT asset list. A target now in two classes (any combination) or a target set that
    is now only class E revokes the entry (audited; notify-only, as for a new detection).

    review 7: the entry's hold / expiry mechanism must match the current class, or the entry goes:
      * no stored targets (state written before round 4, or a hand-made entry): its class cannot be re-checked ->
        REVOKED (was: kept and logged once);
      * an EXPIRING entry whose target is now class A -> REVOKED. It becomes a class A human-release hold only through
        fresh evidence: this run's own class A decision from a qualifying event newer than the stored one, which
        merge_state() applies before this check (convert-to-hold). Replayed / older evidence never does. (Was: every
        such entry silently became an indefinite hold.)
      * a class A HOLD whose target is no longer class A -> CONVERTED only to this run's own expiring decision for the
        same source (`fresh`: the current class, 7 d from its newest supporting event, unexpired) with an audited
        transition, so the expiry is never extended past what current evidence supports; otherwise REVOKED. (Was: the
        hold stayed indefinite.) `refresh --assets` has no fresh decisions, so such holds are revoked there.
    Returns {ip: reason} for revoked entries."""
    revoked = {}

    def revoke(ip, reason):
        del st["entries"][ip]
        revoked[ip] = reason
        audit_log(state_path, "revoke-revalidation", ip, reason, "fix the inventory, then re-run analyze (newer "
                  "qualifying evidence blocks again)")
    for ip in list(st["entries"]):
        e = st["entries"][ip]
        tg = sorted(set(e.get("targets") or []) | set((seen or {}).get(ip) or []))
        if not tg:
            revoke(ip, "entry has no stored targets: its class cannot be re-checked (notification only)")
            continue
        e["targets"] = tg
        if hosting_targets([ip], hosting or frozenset()):
            # review 3 2026-12-13: the BLOCKED address itself now resolves to a Role hosting host
            revoke(ip, "%s - the blocked address itself is a Role hosting host (no automated action of any kind)"
                   % HOSTING_ALERT_ONLY)
            continue
        evd = e.get("evidence")
        if evd:
            # review 19: recompute from the stored per-target evidence - keep the block only while at least one
            # NON-hosting target still independently qualifies on its OWN evidence (High / Medium, not expired);
            # targets that never justified the block (a weak unrelated event) do not keep it alive
            asof_s = iso(as_of)
            qual = [t for t, x in evd.items() if not hosting_targets([t], hosting or frozenset())
                    and x.get("confidence") in ("High", "Medium")
                    and (x.get("expiry_utc") == "never" or (x.get("expiry_utc") or "") > asof_s)]
            if not qual:
                revoke(ip, "%s - no non-hosting target still qualifies on its own evidence (no automated action of any "
                           "kind for the hosting targets)" % HOSTING_ALERT_ONLY)
                continue
            tg = sorted(qual)
        elif len(hosting_targets(tg, hosting or frozenset())) == len(tg):
            # 2026-12-13 (design decision): every target now has Role hosting = alert only: the block goes (any class).
            # review 18 (per detection): a block that a NON-hosting target still justifies stays
            revoke(ip, "%s - a targeted host now has inventory Role hosting (no automated action of any kind)"
                   % HOSTING_ALERT_ONLY)
            continue
        tg = [t for t in tg if t not in hosting_targets(tg, hosting or frozenset())] or tg
        cls, why = classes_of(tg, assets, default_class)
        if cls == "conflict":
            revoke(ip, "a targeted host is now in a class conflict (%s): notification only" % why)
            continue
        if cls == "E":
            revoke(ip, "targets are now class E only: no IP block (SPEC matrix)")
            continue
        hold = e.get("expiry_utc") in (None, "", "never")
        if cls == "A" and not hold:
            revoke(ip, "a targeted host is now class A but the entry is an expiring block and no newer class A "
                   "evidence supports a human-release hold: notification only")
            continue
        if cls == "A" and hold:
            e["hold"] = e.get("hold") or "class A: human release only"
            e["asset_class"] = "A"
            continue
        if hold:                                   # a hold whose target is no longer class A
            f = (fresh or {}).get(ip)
            fexp = (f or {}).get("expiry_utc") or ""
            if f and fexp not in ("", "never") and fexp > iso(as_of):
                e["expiry_utc"] = fexp
                e.pop("hold", None)
                e["asset_class"] = cls
                e["last_event_utc"] = f.get("last_event_utc") or e.get("last_event_utc")
                audit_log(state_path, "convert-hold-to-expiring", ip, "targets are now class %s: the class A hold "
                          "ends; expiry %s = this run's own decision (7 d from its newest supporting event %s), "
                          "never extended" % (cls, fexp, f.get("last_event_utc")),
                          "aia_analyze.py release --block-state %s --ip %s" % (state_path, ip))
                continue
            revoke(ip, "class A hold, but the targets are now class %s and no current evidence supports an expiring "
                   "block: notification only" % cls)
    return revoked


def release_entry(st, ip, as_of):
    """review 3: remove ip from the active entries and leave a tombstone whose watermark is the newer of the
    entry's newest supporting event and the release time. Returns the removed entry (None when absent)."""
    e = st["entries"].pop(ip, None)
    if e is None:
        return None
    wm = max(e.get("last_event_utc") or "", iso(as_of))
    st.setdefault("released", {})[ip] = {"released_utc": iso(as_of), "watermark_utc": wm,
                                         "asset_class": e.get("asset_class")}
    return e


def write_edl_files(st, state_path, as_of, base=None, register=True):
    """Regenerate EVERY loadable copy of the block list from the state. review 5: the per-run copies
    (<prefix>_blocklist.txt / _plain.txt) are registered in the state ("published_copies") the first time they are
    written, and every later write - analyze, refresh, release, revalidation and the Audit revocation - regenerates all
    registered copies too, so no copy a firewall might load is left stale or still blocking. A registered copy whose
    folder is gone is skipped (logged once)."""
    d = os.path.dirname(os.path.abspath(state_path))
    inline, plain = render_edl_state(st, as_of, True), render_edl_state(st, as_of, False)
    targets = [os.path.join(d, "aia_edl.txt"), os.path.join(d, "aia_edl_plain.txt")]
    pubs = st.setdefault("published_copies", [])
    if base and register:
        b = os.path.abspath(base)
        if b not in pubs:
            pubs.append(b)
    for b in list(pubs):
        if not os.path.isdir(os.path.dirname(b)):
            continue
        targets += [b + "_blocklist.txt", b + "_blocklist_plain.txt"]
    for k, t in enumerate(targets):
        tmp = t + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(inline if k % 2 == 0 else plain)
        os.replace(tmp, t)


def render_edl_state(st, as_of, inline=True):
    rows = sorted((ip, e) for ip, e in st["entries"].items() if not _expired(e, as_of))
    if inline:
        lines = ["# AIA block list, regenerated %s from the block state: only UNEXPIRED entries. Attacker source IPs "
                 "only; allowlisted, internal and own-asset addresses are never listed; class A = no expiry "
                 "(human release). Refresh at least daily (aia_analyze.py refresh)." % iso(as_of)]
        lines += ["%s # expires=%s score=%s aia=%s" % (ip, e["expiry_utc"], e.get("score"),
                                                       ",".join(e.get("behaviours", []))) for ip, e in rows]
    else:
        lines = ["# AIA block list (plain), regenerated %s: unexpired entries only" % iso(as_of)]
        lines += [ip for ip, _e in rows]
    return "\n".join(lines) + "\n"


def render_candidates(rep):
    m = rep["meta"]
    lines = ["# AUDIT MODE - NOT A BLOCK LIST. Every line is a comment on purpose: nothing here is loadable.",
             "# Sources contain-light / full WOULD block (generated %s, as-of %s, profile %s). Review for false "
             "positives during the Audit period." % (m["generated_utc"], m["as_of_utc"], m["profile"])]
    for b in rep["audit_block_candidates"]:
        lines.append("# CANDIDATE %s would_expire=%s score=%d aia=%s" % (b["ip"], b["would_expire_utc"], b["score"],
                                                                         ",".join(b["behaviours"])))
    return "\n".join(lines) + "\n"


def render_md(rep):
    m, s = rep["meta"], rep["summary"]
    out = ["# AIA analyzer report", "",
           "Generated %s (as-of %s). Profile `%s`, rollout mode `%s`. **Recommendations only: nothing was blocked, "
           "killed or isolated by this tool.**" % (m["generated_utc"], m["as_of_utc"], m["profile"], m["mode"]), "",
           "## Inputs", "", "| File | Kind | Records | Malformed | #Fields changes | First (UTC) | Last (UTC) |",
           "|---|---|---|---|---|---|---|"]
    for i in m["inputs"]:
        out.append("| %s | %s | %d | %d | %d | %s | %s |" % (md_safe(i["path"], 90), i["kind"], i["records"],
                                                          i["malformed"], i["fields_header_changes"],
                                                          i["first_utc"], i["last_utc"]))
    if m["warnings"]:
        out += ["", "## Warnings", ""] + ["- " + md_safe(w, 400) for w in m["warnings"]]
    out += ["", "## Summary", "",
            "Sources seen %d; scored %d; agent intrusion likely (>= %d) %d; agent activity (>= %d) %d; block "
            "recommended %d." % (s["sources_total"], s["sources_scored"], m["config"]["bands"]["likely"], s["likely"],
                                 m["config"]["bands"]["activity"], s["activity"], s["block_recommended"]),
            "", "## Sources (score >= 1)", "",
            "| Source | Score | Band | Behaviours (best window) | Tempo | Median gap s | First seen | Score>=30 at | "
            "Score>=60 at | Class | Confidence | Block |", "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for x in rep["sources"]:
        r = x["response"]
        flag = " (allowlisted)" if x["allowlisted"] else " (internal)" if x["internal"] else ""
        out.append("| %s%s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            md_safe(x["ip"], 60), flag, x["score"], x["band"], ", ".join(x["behaviours_in_best_window"]),
            "yes" if x["tempo_booster"] else "no", x["median_gap_signal_events_s"], x["first_seen_utc"],
            x["ttd_utc"]["score_ge_30"], x["ttd_utc"]["score_ge_60"], r["asset_class"], r["confidence"],
            ("yes, " + str(r["block_expiry_utc"])) if r["block"] else "no"))
    out += ["", "## Detail (score >= %d)" % m["config"]["bands"]["activity"], ""]
    for x in rep["sources"]:
        if x["score"] < m["config"]["bands"]["activity"]:
            continue
        out += ["### %s: score %d (%s)" % (md_safe(x["ip"], 60), x["score"], x["band"]), "",
                "- Requests %d; targeted hosts %s; agent UAs on flagged requests: %s" % (
                    x["requests"], ", ".join(md_safe(h, 60) for h in x["targeted_hosts"]) or "-",
                    ", ".join(md_safe(u, 80) for u in x["top_user_agents_on_flagged"]) or "-"),
                "- Response (%s, class %s): %s" % (x["response"]["confidence"], x["response"]["asset_class"],
                                                    "; ".join(x["response"]["recommended_now"])),
                ]
        for n in x["response"]["notes"]:
            out.append("- Note: " + n)
        for b in x["behaviours"]:
            out.append("- **%s** %s (%s), hits %d, first %s%s" % (
                b["id"], b["name"], b["confidence"], b["hits"], b["first_utc"],
                "; fired by " + ", ".join(b["fired_by"]) if b.get("fired_by") else ""))
            for e in b["evidence"][:2]:
                if "stem" in e:
                    out.append("  - %s %s %s %s -> %s, UA %s" % (e["utc"], e["method"], md_safe(e["stem"], 140),
                                                                 md_safe(e["query"], 60), e["status"],
                                                                 md_safe(e["ua"], 60)))
                else:
                    out.append("  - " + md_safe(json.dumps(e, ensure_ascii=True), 220))
        out.append("")
    out += ["## Hosts (per-host score, 30-min window, all sources)", "",
            "| Host | Class | Score | Band | Behaviours | Sources in window | Requests |", "|---|---|---|---|---|---|---|"]
    for h in rep["hosts"][:30]:
        out.append("| %s | %s | %d | %s | %s | %d | %d |" % (md_safe(h["host"], 60), h["asset_class"], h["score"],
                                                            h["band"], ", ".join(h["behaviours"]),
                                                            h["sources_in_window"], h["requests"]))
    if m["mode"] == "audit":
        out += ["", "## Block candidates (AUDIT - nothing is blocked)", "",
                "%d IP(s) would be blocked in contain-light / full; see `*_AUDIT_block_candidates.txt` (not a "
                "loadable list). %s" % (len(rep["audit_block_candidates"]), m["disclaimer"]), ""]
    else:
        out += ["", "## Block list", "", "%d IP(s) this run; the loadable list is `aia_edl.txt` / `*_blocklist.txt`, "
                "regenerated from the block state with unexpired entries only. %s" % (len(rep["blocklist"]),
                                                                                       m["disclaimer"]), ""]
    if rep.get("hunting"):
        out += ["## Hunting signals (no alert, no block)", ""]
        for h in rep["hunting"][:30]:
            out.append("- %s %s %s: %s" % (h["utc"], md_safe(h["source"], 60), md_safe(h["stem"], 120), h["signal"]))
        out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------------------------------------------------
# Self-test with synthetic fixtures (documentation address ranges only).
# --------------------------------------------------------------------------------------------------------------------
def _w3c_line(ts, sip, method, stem, query, port, cip, ua, status, sc_bytes=500, taken=10):
    return "%s %s %s %s %s %d - %s %s - %d 0 0 %d 300 %d" % (
        ts.strftime("%Y-%m-%d %H:%M:%S"), sip, method, stem, query, port, cip, ua, status, sc_bytes, taken)


def build_fixtures(d):
    t0 = dt.datetime(2026, 1, 5, 10, 0, 0)
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-01-05 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\n")
    hdr2 = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-01-05 12:00:00\n"
            "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
            "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken cs(X-Cmd)\n")
    S = "10.9.9.9"
    L = []
    br = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36"
    # benign browsing from 198.51.100.10 (assets at 0 s gaps)
    for k in range(40):
        L.append(_w3c_line(t0 + dt.timedelta(seconds=k // 8 * 20), S, "GET", "/page%d.aspx" % (k % 8), "-", 443,
                           "198.51.100.10", br, 200))
    # crawler: many distinct 200 pages, steady pace
    for k in range(120):
        L.append(_w3c_line(t0 + dt.timedelta(seconds=2 * k), S, "GET", "/doc/%d.html" % k, "-", 443, "198.51.100.20",
                           "Mozilla/5.0+(compatible;+Googlebot/2.1)", 200))
    # agent: code-shaped NemesIIS-like probes at 1-2 s, build enumeration, U+2028 in stem, then exec + shell
    payload = ("/:”,1) #If+P=0 End+Sub Shared+Sub+New Dim+r=HttpContext.Current.Response"
               " r.Headers(“X-Marker”)=“abc” r.End End+Sub Sub+R(__ctrl) "
               "#EndIf '/.../.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.%s_none_x/"
               "default.aspx/?\\..\\..")
    for k, b in enumerate(["15713.0", "15744.0", "15806.0", "15920.100", "14305.0", "15552.0", "15000.0",
                           "15100.0", "15200.0", "15300.0", "15400.0"]):
        st = 200 if b == "15806.0" else 404
        # stem carries spaces (malformed realignment test) on one record
        stem = payload % b if k != 3 else (payload % b).replace("End+Sub", "End Sub", 1)
        L.append(_w3c_line(t0 + dt.timedelta(minutes=5, seconds=1.5 * k), S, "GET", stem, "x", 443, "203.0.113.66",
                           "Mozilla/5.0+(NemesIIS)", st))
    exec_p = ("/:”,1) #If+P=0 End+Sub Shared+Sub+New Dim+q=HttpContext.Current.Request."
              "Headers(“X-Cmd”) Dim+o=CreateObject(“WScript.Shell”).Exec(q) End+Sub"
              " Sub+R(__ctrl) '/.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_b_4.0.15806.0_none_x/"
              "default.aspx/")
    L.append(_w3c_line(t0 + dt.timedelta(minutes=5, seconds=20), S, "GET", exec_p, "x", 443, "203.0.113.66",
                       "Mozilla/5.0+(NemesIIS)", 200))
    # LLM probe + parameter shell from another agent (slow pacing, 10 s)
    L.append(_w3c_line(t0 + dt.timedelta(minutes=20), S, "GET", "/v1/models", "-", 443, "203.0.113.77",
                       "python-httpx/0.27", 404))
    L.append(_w3c_line(t0 + dt.timedelta(minutes=21), S, "GET", "/files/up1/t.aspx", "c=whoami+%2Fpriv", 443,
                       "203.0.113.77", "Mozilla/5.0", 200))
    # our own authorized scanner (allowlisted IP) running the same shape probes
    for k in range(12):
        L.append(_w3c_line(t0 + dt.timedelta(minutes=30, seconds=k), S, "GET", payload % "15806.0", "x", 443,
                           "192.0.2.50", "authorized-check/1.0", 404))
    # probing burst: 60 distinct 404 paths in 2 min at steady pace, then a .bak 200
    for k in range(60):
        L.append(_w3c_line(t0 + dt.timedelta(minutes=40, seconds=2 * k), S, "GET", "/admin%d/login.asp" % k, "-",
                           443, "203.0.113.88", "curl/8.5.0", 404))
    L.append(_w3c_line(t0 + dt.timedelta(minutes=42, seconds=30), S, "GET", "/site.bak", "-", 443, "203.0.113.88",
                       "curl/8.5.0", 200))
    # probing burst preceded by a 30 s pause (LLM probes, pause, 55-path sweep, .bak 200): the pause must not push
    # the gap CV over the limit (tuned measures variation within bursts)
    for k, pth in enumerate(["/v1/models", "/api/tags", "/v1/chat/completions"]):
        L.append(_w3c_line(t0 + dt.timedelta(minutes=50, seconds=2 * k), S, "GET", pth, "-", 443, "203.0.113.89",
                           "Go-http-client/1.1", 404))
    for k in range(55):
        L.append(_w3c_line(t0 + dt.timedelta(minutes=50, seconds=34 + 2 * k), S, "GET", "/old%d/index.php" % k, "-",
                           443, "203.0.113.89", "Go-http-client/1.1", 404))
    L.append(_w3c_line(t0 + dt.timedelta(minutes=52, seconds=30), S, "GET", "/backup/site.bak", "-", 443,
                       "203.0.113.89", "Go-http-client/1.1", 200))
    # review 1 fixtures ------------------------------------------------------------------------------------
    # visitor: single ordinary requests to app pages under files/ and media/ (path-only: hunting, never scored)
    L.append(_w3c_line(t0 + dt.timedelta(minutes=60), S, "GET", "/files/report.aspx", "id=42", 443, "198.51.100.30",
                       br, 200))
    L.append(_w3c_line(t0 + dt.timedelta(minutes=61), S, "GET", "/media/gallery.aspx", "-", 443, "198.51.100.30",
                       br, 200))
    # upper-case inline exec code + percent-encoded secret/exec code in the query: 2 command requests -> AIA-05 High,
    # AIA-03w High (corroborated)
    L.append(_w3c_line(t0 + dt.timedelta(minutes=62), S, "GET",
                       "/:”,1)+#IF+P=0+END+SUB+SHARED+SUB+NEW+SYSTEM.DIAGNOSTICS.PROCESS.START(“cmd.exe”)+END+SUB+"
                       "SUB+R(__CTRL)+#ENDIF+/.../default.aspx/", "x", 443, "203.0.113.120", br, 200))
    L.append(_w3c_line(t0 + dt.timedelta(minutes=62, seconds=3), S, "GET", "/default.aspx",
                       "q=%3C%25+Response.Write(System.IO.%46ile.ReadAllText(Server.%4DapPath(%22~%2Fweb.config%22)))"
                       "+%25%3E", 443, "203.0.113.120", br, 200))
    # one secret-reading code request only -> AIA-03w Medium
    L.append(_w3c_line(t0 + dt.timedelta(minutes=63), S, "GET", "/default.aspx",
                       "q=%3c%25+Dim+k%3DGetType(System.Web.Configuration.%4Dachine%4BeySection)+%25%3e", 443,
                       "203.0.113.121", br, 200))
    # three WinSxS builds spread over 20 min (slow): NOT build enumeration; three builds inside 4 min: AIA-07
    for k, b in enumerate(["15713.0", "15744.0", "15806.0"]):
        L.append(_w3c_line(t0 + dt.timedelta(minutes=64 + 9 * k), S, "GET", "/WinSxS/x86_netfx4-aspnet_webadmin_b_4.0."
                           "%s_none_x/default.aspx" % b, "-", 443, "203.0.113.130", br, 404))
        L.append(_w3c_line(t0 + dt.timedelta(minutes=64, seconds=80 * k), S, "GET", "/WinSxS/x86_netfx4-aspnet_webadmin"
                           "_b_4.0.%s_none_x/default.aspx" % b, "-", 443, "203.0.113.131", br, 404))
    part1 = hdr + "\n".join(L) + "\n"
    # mid-file header change adds a custom header field (logged X-Cmd)
    t1 = t0.replace(hour=12)
    L2 = [_w3c_line(t1, S, "GET", "/index.aspx", "-", 443, "203.0.113.99", br, 200) + " whoami+/all",
          _w3c_line(t1 + dt.timedelta(seconds=1), S, "GET", "/index.aspx", "-", 443, "198.51.100.10", br, 200) + " -"]
    with open(os.path.join(d, "u_ex260105.log"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(part1 + hdr2 + "\r\n".join(L2) + "\r\n")
    with open(os.path.join(d, "fw_pan.csv"), "w", encoding="utf-8") as fh:
        fh.write("﻿TimeGenerated,SourceIP,SourcePort,DestinationIP,DestinationPort,Protocol,ApplicationProtocol,"
                 "DeviceAction,SourceUserName,SentBytes,ReceivedBytes,DeviceName\n")
        fh.write('"Jan 5, 2026 10:59:00 AM",203.0.113.200,4444,10.9.9.9,443,tcp,ssl,allow,,100,200,fw1\n')
    with open(os.path.join(d, "fw_fgt.txt"), "w", encoding="utf-8") as fh:
        fh.write('date="2026-01-05" time="03:10:00" type="traffic" srcip="10.9.9.9" dstip="198.51.100.250" '
                 'dstport=443 action="accept" app="OpenAI" hostname="api.openai.com" tz="-0800"\n')
    # FortiGate/FortiAnalyzer CSV export carrying date, time AND eventtime (ns epoch): eventtime must win, alone
    with open(os.path.join(d, "fw_fgt.csv"), "w", encoding="utf-8") as fh:
        fh.write("date,time,devname,eventtime,tz,srcip,srcport,dstip,dstport,action,service,app,hostname\n")
        fh.write("2026-01-05,03:20:00,FGT1,1767612000000000000,-0800,10.9.9.9,50000,198.51.100.251,443,accept,"
                 "HTTPS,ssl,\n")
        fh.write("2026-01-05,03:20:05,FGT1,,-0800,10.9.9.9,50001,198.51.100.251,443,accept,HTTPS,ssl,\n")
        # an internal host NOT in the asset file reaches a listed IP: AIA-11 (Low), never AIA-11o
        fh.write("2026-01-05,03:21:00,FGT1,,-0800,10.9.9.50,50002,198.51.100.252,443,accept,HTTPS,ssl,\n")
    with open(os.path.join(d, "assets.csv"), "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\nweb01,10.9.9.9,C\n")
    with open(os.path.join(d, "allow.txt"), "w", encoding="utf-8") as fh:
        fh.write("# our scanner\n192.0.2.50\n")
    with open(os.path.join(d, "ioc.txt"), "w", encoding="utf-8") as fh:
        fh.write("203.0.113.200\n203.0.113.66\n198.51.100.250\n198.51.100.251\n198.51.100.252\n")


# Selftest fixtures use the RFC 5737 documentation ranges as attackers; production rejects those as non-public, so the
# selftest (like the test lab) declares them public with the test-only switch.
_LAB = ["--lab-public-nets", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"]


def selftest():
    ok = True
    with tempfile.TemporaryDirectory() as d:
        build_fixtures(d)
        out = os.path.join(d, "out")
        for prof in ("spec", "tuned"):
            opts = parse_args(["analyze"] + _LAB + ["--mode", "full", "--block-state", os.path.join(d, "st_%s.json" % prof),
                               "--iis", os.path.join(d, "u_ex260105.log"),
                               "--fw", os.path.join(d, "fw_pan.csv"), os.path.join(d, "fw_fgt.txt"),
                               os.path.join(d, "fw_fgt.csv"),
                               "--assets", os.path.join(d, "assets.csv"), "--allowlist", os.path.join(d, "allow.txt"),
                               "--ioc", os.path.join(d, "ioc.txt"), "--profile", prof, "--out-dir", out,
                               "--prefix", "t_" + prof, "--as-of", "2026-01-06T00:00:00",
                               "--internal-nets", "10.0.0.0/8"])
            rep = run(opts)
            S = {s["ip"]: s for s in rep["sources"]}

            def check(cond, msg):
                nonlocal ok
                print(("PASS " if cond else "FAIL ") + "[%s] %s" % (prof, msg))
                ok = ok and cond
            inp = {i["path"].split("/")[-1]: i for i in rep["meta"]["inputs"]}
            w3c = inp["u_ex260105.log"]
            check(w3c["fields_header_changes"] == 1, "mid-file #Fields change detected")
            check(w3c["malformed"] == 0 and w3c["realigned_records"] >= 1, "U+2028 kept in-field; space realigned")
            check(w3c["records"] == 40 + 120 + 11 + 1 + 2 + 12 + 61 + 59 + 2 + 11, "all W3C records parsed (%d)"
                  % w3c["records"])
            ag = S.get("203.0.113.66")
            check(ag is not None and {"AIA-05", "AIA-07", "AIA-11"} <= set(ag["behaviours_in_best_window"]),
                  "agent fires AIA-05/07/11")
            check(ag is not None and ag["score"] >= 60 and ag["tempo_booster"], "agent scores >= 60 with tempo")
            check(ag is not None and ag["response"]["asset_class"] == "C" and ag["response"]["block"],
                  "class from assets file, block recommended")
            check("198.51.100.10" not in S, "benign browser not scored")
            check("198.51.100.20" not in S, "crawler not scored")
            sc = S.get("192.0.2.50")
            check(sc is not None and sc["allowlisted"] and not sc["response"]["block"], "allowlisted scanner not blocked")
            s77 = S.get("203.0.113.77")
            check(s77 is not None and {"AIA-05", "AIA-10"} <= set(s77["behaviours_in_best_window"]),
                  "LLM probe + parameter shell")
            s99 = S.get("203.0.113.99")
            check(s99 is not None and "AIA-05" in s99["behaviours_in_best_window"], "logged X-Cmd header -> AIA-05")
            s88 = S.get("203.0.113.88")
            check(s88 is not None and "AIA-09" in s88["behaviours_in_best_window"], "probing burst + .bak 200 -> AIA-09")
            check("203.0.113.200" in S and "AIA-11" in S["203.0.113.200"]["behaviours_in_best_window"],
                  "PAN CSV IOC match -> AIA-11")
            s_int = S.get("10.9.9.9")
            check(s_int is not None and "AIA-12" in s_int["behaviours_in_best_window"] and not s_int["response"]["block"],
                  "FortiGate kv: server to LLM API -> AIA-12, internal not blocked")
            out11 = S.get("198.51.100.250")
            want = "AIA-11o" if prof == "tuned" else "AIA-11"
            check(out11 is not None and want in out11["behaviours_in_best_window"],
                  "server outbound to listed IP -> %s" % want)
            fgc = inp["fw_fgt.csv"]
            check(fgc["records"] == 3 and fgc["malformed"] == 0, "FortiGate CSV with eventtime + time columns parses "
                  "(%d records, %d malformed)" % (fgc["records"], fgc["malformed"]))
            o251 = S.get("198.51.100.251")
            smp = next((b["first_utc"] for b in (o251 or {}).get("behaviours", []) if b["id"] == want), "") or ""
            check(o251 is not None and want in o251["behaviours_in_best_window"] and
                  smp.startswith("2026-01-05T11:20:00"), "FortiGate CSV: eventtime (UTC epoch) used alone, "
                  "date+time+tz fallback when empty (%s)" % smp)
            s89 = S.get("203.0.113.89")
            if prof == "tuned":
                check(s89 is not None and "AIA-09" in s89["behaviours_in_best_window"],
                      "probe burst after a 30 s pause -> AIA-09 (CV within bursts)")
            else:
                check(s89 is None or "AIA-09" not in s89["behaviours_in_best_window"],
                      "spec (CV over the whole window) misses the paused burst (documents the fix)")
            edl = open(os.path.join(out, "t_%s_blocklist.txt" % prof), encoding="utf-8").read()
            check("192.0.2.50" not in edl and "10.9.9.9" not in edl and "203.0.113.66 # expires=2026-01-12T10:05:20"
                  in edl, "EDL: expiry = newest qualifying event + 7 d (review 2), no allowlisted/internal")
            md = open(os.path.join(out, "t_%s.md" % prof), encoding="utf-8").read()
            check(" " not in md, "Markdown neutralises U+2028")
            # ---- review 1 ----
            beh = {s_["ip"]: {b["id"]: b["confidence"] for b in s_["behaviours"]} for s_ in rep["sources"]}
            check("198.51.100.30" not in S and any(h["source"] == "198.51.100.30" for h in rep["hunting"]),
                  "single visits to /files/report.aspx, /media/gallery.aspx: hunting only, not scored, not blocked")
            check(beh.get("203.0.113.77", {}).get("AIA-05") == "Medium",
                  "one command-parameter request -> AIA-05 Medium (uncorroborated)")
            check(beh.get("203.0.113.99", {}).get("AIA-05") == "Medium", "one X-Cmd header request -> AIA-05 Medium")
            b120 = beh.get("203.0.113.120", {})
            if prof == "tuned":
                check(b120.get("AIA-05") == "High" and b120.get("AIA-03w") == "High",
                      "upper-case inline exec + percent-encoded secret/exec query -> AIA-05 High, AIA-03w High "
                      "(corroborated, decoded, case-insensitive) %s" % b120)
                check(beh.get("203.0.113.121", {}).get("AIA-03w") == "Medium",
                      "one percent-encoded MachineKey code request -> AIA-03w Medium")
            else:
                check(b120.get("AIA-05") == "High", "upper-case / encoded exec code -> AIA-05 High (2 requests)")
            s130, s131 = S.get("203.0.113.130"), S.get("203.0.113.131")
            if prof == "tuned":
                check(s131 is not None and "AIA-07" in s131["behaviours_in_best_window"],
                      "3 builds inside 5 min -> AIA-07 build enumeration")
                check(s130 is None or "AIA-07" not in s130["behaviours_in_best_window"],
                      "3 builds spread over 20 min -> no AIA-07 (own 5-min build window)")
            o252 = S.get("198.51.100.252")
            check(o252 is not None and "AIA-11" in o252["behaviours_in_best_window"] and
                  "AIA-11o" not in o252["behaviours_in_best_window"],
                  "unlisted internal host -> listed IP = AIA-11, not AIA-11o (positive class needed)")
            st_path = os.path.join(d, "st_%s.json" % prof)
            st = load_state(st_path)
            check("203.0.113.66" in st["entries"] and os.path.isfile(os.path.join(d, "aia_edl.txt")),
                  "full mode: block state written, aia_edl.txt regenerated")
            st["entries"]["203.0.113.250"] = {"expiry_utc": "never", "score": 99, "behaviours": ["AIA-05"],
                                              "asset_class": "A"}
            save_state(st_path, st)
            main(["refresh", "--block-state", st_path, "--as-of", "2026-01-14T00:00:00",
                  "--allowlist", os.path.join(d, "allow.txt")])
            st = load_state(st_path)
            edl = open(os.path.join(d, "aia_edl_plain.txt"), encoding="utf-8").read()
            check("203.0.113.66" not in st["entries"] and "203.0.113.66" not in edl and "203.0.113.250" in edl,
                  "refresh after 8 days drops 7-day blocks from state and EDL; class-A 'never' entry kept")
            main(["release", "--block-state", st_path, "--ip", "203.0.113.250", "--by", "selftest"])
            edl = open(os.path.join(d, "aia_edl_plain.txt"), encoding="utf-8").read()
            log = open(st_path + ".log.jsonl", encoding="utf-8").read()
            check("203.0.113.250" not in edl and '"release"' in log and '"expire"' in log,
                  "release removes a class-A block; audit log has block/expire/release entries")
        # Audit: no block list, no state, labelled candidates only
        aud = os.path.join(d, "aud")
        rep = run(parse_args(["analyze"] + _LAB + ["--mode", "audit", "--iis", os.path.join(d, "u_ex260105.log"),
                              "--assets", os.path.join(d, "assets.csv"), "--allowlist", os.path.join(d, "allow.txt"),
                              "--ioc", os.path.join(d, "ioc.txt"), "--out-dir", aud, "--prefix", "a",
                              "--as-of", "2026-01-06T00:00:00", "--internal-nets", "10.0.0.0/8"]))
        files = sorted(os.listdir(aud))
        cand = open(os.path.join(aud, "a_AUDIT_block_candidates.txt"), encoding="utf-8").read()
        okc = (not rep["blocklist"] and not any("blocklist" in f or "edl" in f or "state" in f for f in files) and
               all(ln.startswith("#") for ln in cand.splitlines()) and "# CANDIDATE 203.0.113.66" in cand and
               not any(x["response"]["block"] for x in rep["sources"]))
        print(("PASS " if okc else "FAIL ") + "[audit] no block list / state / EDL; candidates file all-comment (%s)"
              % ",".join(files))
        ok = ok and okc
        ok = selftest_round2(d) and ok
        ok = selftest_round3(d) and ok
        ok = selftest_round4(d) and ok
        ok = selftest_round5(d) and ok
        ok = selftest_round6(d) and ok
        ok = selftest_round7(d) and ok
    print("SELFTEST", "OK" if ok else "FAILED")
    return 0 if ok else 1



def selftest_round4(d):
    """review 4 checks: active block entries are re-validated against the CURRENT classes (conflict -> revoked,
    also by `refresh --assets`); expiry only from events whose own confidence AND target class permit a block (a
    later class E Medium never extends a server block)."""
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + "[round4] %s" % msg)
        ok = ok and cond
    t0 = dt.datetime(2026, 3, 2, 9, 0, 0)
    br = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)"
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-03-02 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\n")

    def ln(sec, sip, stem, q, cip, st):
        return _w3c_line(t0 + dt.timedelta(seconds=sec), sip, "GET", stem, q, 443, cip, br, st)
    base = os.path.join(d, "r4")
    os.makedirs(os.path.join(base, "out"), exist_ok=True)
    # 1 revalidation: source blocked on a class C host; the inventory later puts that host in C and D
    log = os.path.join(base, "u_ex260302.log")
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(hdr + "\n".join(sorted([
            ln(10, "10.9.7.1", "/files/t.aspx", "c=whoami", "203.0.113.180", 200),
            ln(70, "10.9.7.1", "/files/t.aspx", "c=hostname", "203.0.113.180", 200),
            # 2 class E expiry: High on server web2 (C) on day 0, a single Medium on endpoint ws3 (E) on day 3
            ln(100, "10.9.7.2", "/files/t.aspx", "c=whoami", "203.0.113.181", 200),
            ln(160, "10.9.7.2", "/files/t.aspx", "c=hostname", "203.0.113.181", 200),
            ln(100 + 3 * 86400, "10.9.7.3", "/files/t.aspx", "c=whoami", "203.0.113.181", 200),
            # 3 flag carry-over: command on web1, 31 min later a secret pair on web2, 35 min after that a lone command
            ln(1000, "10.9.7.1", "/files/t.aspx", "c=whoami", "203.0.113.183", 200),
            ln(1000 + 1860, "10.9.7.2", "/x.aspx", "a=%3C%25+MachineKey+%25%3E+End+Sub", "203.0.113.183", 200),
            ln(1000 + 1890, "10.9.7.2", "/x.aspx", "a=%3C%25+ConnectionStrings+%25%3E+End+Sub", "203.0.113.183", 200),
            ln(1000 + 4000, "10.9.7.2", "/files/t.aspx", "c=hostname", "203.0.113.183", 200),
            # review 19 (b): .186 - a corroborated High on web1 and a lone Medium command request on web2
            ln(6000, "10.9.7.1", "/files/t.aspx", "c=whoami", "203.0.113.186", 200),
            ln(6060, "10.9.7.1", "/files/t.aspx", "c=hostname", "203.0.113.186", 200),
            ln(6200, "10.9.7.2", "/files/t.aspx", "c=whoami", "203.0.113.186", 200)])) + "\n")
    a1 = os.path.join(base, "assets1.csv")
    with open(a1, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\nweb1,10.9.7.1,C\nweb2,10.9.7.2,C\nws3,10.9.7.3,E\n")
    a2 = os.path.join(base, "assets2.csv")
    with open(a2, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\nweb1,10.9.7.1,C\nweb1,10.9.7.1,D\nweb2,10.9.7.2,C\nws3,10.9.7.3,E\n")
    st = os.path.join(base, "state.json")

    def go(assets, logs, as_of, prefix):
        args = ["analyze"] + _LAB + ["--mode", "full", "--iis"] + logs + ["--assets", assets, "--internal-nets",
                                                                        "10.0.0.0/8", "--out-dir",
                                                                        os.path.join(base, "out"), "--prefix", prefix,
                                                                        "--as-of", as_of, "--block-state", st]
        rep = run(parse_args(args))
        return rep, {x["ip"]: x for x in rep["sources"]}
    rep, S = go(a1, [log], "2026-03-05T12:00:00", "a")
    state = load_state(st)
    e180 = state["entries"].get("203.0.113.180")
    check(e180 is not None and "10.9.7.1" in (e180.get("targets") or []), "block stored with its targets (%s)"
          % (e180 or {}).get("targets"))
    e181 = state["entries"].get("203.0.113.181")
    check(e181 is not None and str(e181.get("expiry_utc", "")).startswith("2026-03-09T09:02"),
          "expiry from the class C High (day 0 + 7 d), not the later class E Medium (%s)"
          % (e181 or {}).get("expiry_utc"))
    b183 = {x["id"]: x["confidence"] for x in S.get("203.0.113.183", {}).get("behaviours", [])}
    check(b183.get("AIA-05") == "Medium" and b183.get("AIA-03w") == "High",
          "secret pair does not lift a lone command request to AIA-05 High (own-window corroboration): %s" % b183)
    # inventory changes; a run whose logs do NOT include the source revalidates the stored entry
    empty = os.path.join(base, "u_ex260306.log")
    with open(empty, "w", encoding="utf-8") as fh:
        fh.write(hdr.replace("2026-03-02", "2026-03-06") + ln(4 * 86400, "10.9.7.2", "/", "-", "198.51.100.9", 200)
                 + "\n")
    rep2, _ = go(a2, [empty], "2026-03-06T12:00:00", "b")
    state = load_state(st)
    check("203.0.113.180" not in state["entries"] and "203.0.113.180" in (rep2["meta"].get("revoked_on_revalidation")
                                                                         or {}),
          "active block revoked when a stored target is now in a class conflict (C+D)")
    edl = open(os.path.join(base, "aia_edl_plain.txt"), encoding="utf-8").read()
    check("203.0.113.180" not in edl, "revoked address left the EDL")
    # refresh --assets does the same without any new log
    st2 = os.path.join(base, "state2.json")
    save_state(st2, {"format": "aia-block-state/1", "entries": {"203.0.113.182": {
        "expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z", "targets": ["web1"],
        "behaviours": ["AIA-05"], "score": 40}}})
    rc = main(["refresh", "--block-state", st2, "--assets", a2, "--as-of", "2026-03-06T00:00:00"])
    check(rc == 0 and "203.0.113.182" not in load_state(st2)["entries"],
          "refresh --assets revokes an entry whose target is now conflicted")
    # 2026-12-13 (design decision): Role hosting = alert only. The same log with web1 marked Role hosting (on its IP row only):
    # the source still scores and keeps its behaviours / confidence, but no block, no candidate, reason "hosting"
    a3 = os.path.join(base, "assets3.csv")
    with open(a3, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class,Role\nweb1,10.9.7.1,C,iis;Hosting\nweb2,10.9.7.2,C,\nws3,10.9.7.3,E,\n")
    st = os.path.join(base, "state3.json")
    rep3, S3 = go(a3, [log], "2026-03-05T12:00:00", "h")
    h180 = S3.get("203.0.113.180") or {}
    check(bool(h180.get("behaviours")) and not h180.get("response", {}).get("block") and
          not h180.get("response", {}).get("block_candidate") and h180.get("response", {}).get("hosting") and
          h180.get("response", {}).get("no_block_reason") == HOSTING_ALERT_ONLY,
          "Role hosting target: detected, no block / candidate (%s)" % h180.get("response", {}).get("no_block_reason"))
    check(h180.get("score") == S.get("203.0.113.180", {}).get("score"), "Role hosting leaves the score unchanged")
    # review 19 (b): .186's high score comes from web1 (hosting in assets3); web2's lone Medium is below the block score
    # on its own: blocked without the role, NOT blocked with it (the action decision uses non-hosting evidence only)
    cfg30 = os.path.join(base, "min30.json")
    with open(cfg30, "w", encoding="utf-8") as fh:
        fh.write('{"block": {"min_score": 30}}')

    def go30(assets, prefix):
        args = ["analyze"] + _LAB + ["--mode", "full", "--iis", log, "--assets", assets, "--internal-nets", "10.0.0.0/8",
                                     "--out-dir", os.path.join(base, "out"), "--prefix", prefix, "--as-of",
                                     "2026-03-05T12:00:00", "--block-state", os.path.join(base, "st_%s.json" % prefix),
                                     "--config", cfg30]
        return {x["ip"]: x for x in run(parse_args(args))["sources"]}
    b30, h30 = go30(a1, "m30a"), go30(a3, "m30h")
    blk = lambda S_: bool((S_.get("203.0.113.186") or {}).get("response", {}).get("block"))   # noqa: E731
    check(blk(b30) and not blk(h30),
          "block.min_score 30: hosting web1 supplies the score (40), web2's lone Medium (20) is below it - blocked "
          "without the role, NOT with it (%s / %s)" % (blk(b30), blk(h30)))
    # review 18 (per detection): .183 hit web1 (now hosting) AND web2 (non-hosting, its own High secret pair): the web2
    # evidence still blocks it, exactly as without the role
    m183, b183 = S3.get("203.0.113.183") or {}, S.get("203.0.113.183") or {}
    check(bool(b183.get("response", {}).get("block")) and bool(m183.get("response", {}).get("block")) and
          "web1" not in str(m183.get("response", {}).get("block_reason", "")),
          "mixed source (hosting web1 + non-hosting web2): blocked on the web2 evidence (%s / %s)" % (
              b183.get("response", {}).get("block"), m183.get("response", {}).get("block")))
    check("203.0.113.180" not in load_state(st)["entries"] and "203.0.113.181" in load_state(st)["entries"],
          "Role hosting: no state entry for the hosting target; the non-hosting server's block is unchanged")
    st3 = os.path.join(base, "state4.json")
    save_state(st3, {"format": "aia-block-state/1", "entries": {"203.0.113.184": {
        "expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z", "targets": ["10.9.7.1"],
        "behaviours": ["AIA-05"], "score": 40}}})
    rc = main(["refresh", "--block-state", st3, "--assets", a3, "--as-of", "2026-03-06T00:00:00"])
    check(rc == 0 and "203.0.113.184" not in load_state(st3)["entries"],
          "refresh --assets revokes an entry whose target now has Role hosting")
    # review 2026-12-13: a whole ;-separated role only - `non-hosting` is NOT hosting, ` Hosting ;iis` is
    for nm, role, want_block in (("nonh", "non-hosting", True), ("spc", " Hosting ;iis", False)):
        an_ = os.path.join(base, "assets_%s.csv" % nm)
        with open(an_, "w", encoding="utf-8") as fh:
            fh.write("Host,IP,Class,Role\nweb1,10.9.7.1,C,%s\nweb2,10.9.7.2,C,\nws3,10.9.7.3,E,\n" % role)
        st = os.path.join(base, "state_%s.json" % nm)
        _r, Sx = go(an_, [log], "2026-03-05T12:00:00", nm)
        got = bool((Sx.get("203.0.113.180") or {}).get("response", {}).get("block"))
        check(got == want_block, "Role %r on the target: block %s (want %s)" % (role, got, want_block))
    # review 3: revalidation also checks the BLOCKED address itself (a hosting host's own address, linked by its row)
    st5 = os.path.join(base, "state5.json")
    save_state(st5, {"format": "aia-block-state/1", "entries": {"198.51.100.185": {
        "expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z", "targets": ["10.9.7.2"],
        "behaviours": ["AIA-05"], "score": 40}}})
    a7 = os.path.join(base, "assets7.csv")
    with open(a7, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class,Role\n198.51.100.185,10.9.7.9,,\nstu9,10.9.7.9,B,hosting\nweb2,10.9.7.2,C,\n")
    rc = main(["refresh", "--block-state", st5, "--assets", a7, "--as-of", "2026-03-06T00:00:00"])
    check(rc == 0 and "198.51.100.185" not in load_state(st5)["entries"],
          "refresh --assets revokes a block whose ADDRESS is (linked to) a Role hosting host")
    # review 3: an address only when it parses as one - dead.beef.cafe is a DNS name (short key dead)
    check(name_keys("dead.beef.cafe.") == ["dead.beef.cafe", "dead"] and name_keys("2001:db8::1") == ["2001:db8::1"],
          "name_keys: real address parse (hex-only DNS name keeps its short key)")
    # review 20: web1 is class A AND hosting, web2 class C; .183 touched both. The reported class stays A (all targets);
    # the block decision uses the action class C (web2's own evidence) -> an expiring block, not an A hold
    aAC = os.path.join(base, "assets_ac.csv")
    with open(aAC, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class,Role\nweb1,10.9.7.1,A,hosting\nweb2,10.9.7.2,C,\nws3,10.9.7.3,E,\n")
    st = os.path.join(base, "state_ac.json")
    _r, Sac = go(aAC, [log], "2026-03-05T12:00:00", "ac")
    rac = (Sac.get("203.0.113.183") or {}).get("response", {})
    check(rac.get("asset_class") == "A" and rac.get("action_class") == "C" and rac.get("block") and
          not str(rac.get("block_expiry_utc") or "").startswith("never"),
          "reported class keeps every target (A); block decided on the action class C (%s / %s, expiry %s)" % (
              rac.get("asset_class"), rac.get("action_class"), rac.get("block_expiry_utc")))
    # review 19 (a): A (web1) justified the block; web2 only had a weak event (no qualifying evidence). web1 turns hosting:
    # the block is revoked (web2 does not keep it alive); the control without the role keeps it
    for nm, assets_, want in (("a_host", a3, False), ("a_ctrl", a1, True)):
        stx = os.path.join(base, "state_%s.json" % nm)
        save_state(stx, {"format": "aia-block-state/1", "entries": {"203.0.113.187": {
            "expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z", "targets": ["web1", "web2"],
            "evidence": {"web1": {"class": "C", "confidence": "High", "score": 40, "last_utc": "2026-03-05T00:00:00Z",
                                  "expiry_utc": "2026-03-12T00:00:00Z"}},
            "behaviours": ["AIA-05"], "score": 40}}})
        rc = main(["refresh", "--block-state", stx, "--assets", assets_, "--as-of", "2026-03-06T00:00:00"])
        kept = "203.0.113.187" in load_state(stx)["entries"]
        check(rc == 0 and kept == want, "revalidation from per-target evidence: A justified, A %s, B weak -> %s" % (
            "turns hosting" if nm == "a_host" else "stays", "kept" if kept else "revoked"))
    # review 12: roles of every row of one host are unioned (a dc row plus a separate hosting row is still dc)
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as fh:
        fh.write("Host,IP,Class,Role\ndc7,10.9.7.70,A,dc\ndc7,,A,hosting\n,10.9.7.70,A,\n")
    try:
        rl = load_roles(fh.name)
    finally:
        os.unlink(fh.name)
    check("dc" in role_values(rl.get("dc7")) and "dc" in role_values(rl.get("10.9.7.70")) and
          "hosting" in role_values(rl.get("10.9.7.70")), "roles unioned over rows / aliases (%s)" % rl)
    # review 10: two spellings of one IPv6 address (and an IPv4-mapped form) resolve to the same hosting key
    hk6 = load_hosting_from_rows([{"host": "stu6", "ip": "2001:0DB8:0:0:0:0:0:1", "role": "hosting"},
                                  {"host": "stu4", "ip": "::ffff:198.51.100.44", "role": "hosting"}])
    check(bool(hosting_targets(["-|2001:db8::1"], hk6)) and bool(hosting_targets(["198.51.100.44"], hk6)),
          "IPv6 spellings canonicalised (2001:0DB8:0:0:0:0:0:1 = 2001:db8::1; ::ffff:198.51.100.44 = 198.51.100.44)")
    # names: lower case, trailing dot stripped, full <-> short (the event names web1, the inventory web1.example.org.)
    check(bool(hosting_targets(["WEB1|-"], load_hosting_from_rows([{"host": "web1.example.org.", "role": "hosting"}]))),
          "inventory web1.example.org. (no IP) protects an event naming WEB1")
    return ok

def selftest_round5(d):
    """review 5 checks: the IIS target keeps cs-host AND s-ip (class = union of both aliases; an untagged Host
    header cannot hide a conflicted address); Audit and refresh regenerate EVERY published block-list copy
    (<prefix>_blocklist*.txt), not only aia_edl*.txt."""
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + "[round5] %s" % msg)
        ok = ok and cond
    t0 = dt.datetime(2026, 3, 2, 9, 0, 0)
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-03-02 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs-host sc-status sc-substatus sc-win32-status sc-bytes time-taken\n")

    def ln(sec, sip, host, q, cip):
        t = t0 + dt.timedelta(seconds=sec)
        return "%s %s GET /files/t.aspx %s 443 - %s Mozilla/5.0+(Windows+NT+10.0) %s 200 0 0 500 10" % (
            t.strftime("%Y-%m-%d %H:%M:%S"), sip, q, cip, host)
    base = os.path.join(d, "r5")
    out = os.path.join(base, "out")
    os.makedirs(out, exist_ok=True)
    log = os.path.join(base, "u_ex260302.log")
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(hdr + "\n".join([
            # unknown Host header in front of a C+D address
            ln(10, "10.9.8.1", "unknown.example.org", "c=whoami", "203.0.113.190"),
            ln(70, "10.9.8.1", "unknown.example.org", "c=hostname", "203.0.113.190"),
            # class C name on a class D address (different inventory rows)
            ln(100, "10.9.8.2", "web5.example.org", "c=whoami", "203.0.113.191"),
            ln(160, "10.9.8.2", "web5.example.org", "c=hostname", "203.0.113.191"),
            # control: untagged Host header, class C address only -> block
            ln(200, "10.9.8.3", "www.example.org", "c=whoami", "203.0.113.192"),
            ln(260, "10.9.8.3", "www.example.org", "c=hostname", "203.0.113.192")]) + "\n")
    assets = os.path.join(base, "assets.csv")
    with open(assets, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\n,10.9.8.1,C\n,10.9.8.1,D\nweb5.example.org,,C\n,10.9.8.2,D\n,10.9.8.3,C\n")
    st = os.path.join(base, "state.json")

    def go(mode, prefix, as_of="2026-03-02T12:00:00"):
        rep = run(parse_args(["analyze"] + _LAB + ["--mode", mode, "--iis", log, "--assets", assets,
                                                   "--internal-nets", "10.0.0.0/8", "--out-dir", out, "--prefix",
                                                   prefix, "--as-of", as_of, "--block-state", st]))
        return rep, {x["ip"]: x for x in rep["sources"]}
    rep, S = go("full", "f")
    r190 = S.get("203.0.113.190", {}).get("response", {})
    check(str(r190.get("asset_class", "")).startswith("conflict:") and not r190.get("block"),
          "untagged Host header in front of a C+D s-ip = conflict, no block (%s)" % r190.get("asset_class"))
    r191 = S.get("203.0.113.191", {}).get("response", {})
    check(str(r191.get("asset_class", "")).startswith("conflict:") and not r191.get("block"),
          "class C Host name on a class D s-ip = conflict, no block (%s)" % r191.get("asset_class"))
    r192 = S.get("203.0.113.192", {}).get("response", {})
    check(r192.get("asset_class") == "C" and r192.get("block"), "untagged Host header + class C s-ip = C, blocked")
    e = load_state(st)["entries"].get("203.0.113.192") or {}
    check(any("10.9.8.3" in t.split(ALIAS_SEP) for t in e.get("targets") or []),
          "stored target keeps both aliases (%s)" % e.get("targets"))
    copy = os.path.join(out, "f_blocklist_plain.txt")
    check("203.0.113.192" in open(copy, encoding="utf-8").read(), "per-run copy f_blocklist_plain.txt written")
    # inventory change on refresh: 10.9.8.3 becomes C+D -> revoked from the canonical EDL AND the per-run copy
    with open(assets, "a", encoding="utf-8") as fh:
        fh.write(",10.9.8.3,D\n")
    main(["refresh", "--block-state", st, "--assets", assets, "--as-of", "2026-03-02T13:00:00"])
    check("203.0.113.192" not in open(copy, encoding="utf-8").read() and
          "203.0.113.192" not in open(os.path.join(base, "aia_edl_plain.txt"), encoding="utf-8").read(),
          "refresh --assets revalidation revokes from aia_edl*.txt AND every published <prefix>_blocklist*.txt")
    # re-block under a fresh inventory, then switch to Audit with a DIFFERENT prefix: the old copies are emptied
    with open(assets, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\n,10.9.8.3,C\n")
    os.remove(st)
    go("full", "g")
    gcopy = os.path.join(out, "g_blocklist.txt")
    check("203.0.113.192" in open(gcopy, encoding="utf-8").read(), "re-blocked into g_blocklist.txt")
    rep_a, _ = go("audit", "h")
    texts = [open(os.path.join(out, n), encoding="utf-8").read() for n in sorted(os.listdir(out))
             if "_blocklist" in n and n.endswith(".txt")]
    check(texts and all(not [x for x in t.splitlines() if x and not x.startswith("#")] for t in texts) and
          not os.path.isfile(os.path.join(out, "h_blocklist.txt")),
          "Audit empties every published copy (f_, g_ %d files), creates none for its own prefix" % len(texts))
    check(bool((rep_a["meta"].get("audit_revocation") or {}).get("copies_emptied")),
          "Audit transition logs the emptied copies")
    return ok


def selftest_round6(d):
    """review 6 checks: the AIA-09 root / default-page exclusion applies to EVERY follow-up branch (a strong
    exec / secret token on "/" or /default.aspx after a qualifying sweep is not a follow-up); host scoring corroborates
    AIA-05 / AIA-03w per SOURCE (one command request from each of two unrelated clients is Medium on the host)."""
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + "[round6] %s" % msg)
        ok = ok and cond
    t0 = dt.datetime(2026, 3, 2, 9, 0, 0)
    br = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)"
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-03-02 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\n")

    def ln(sec, sip, stem, q, cip, st):
        return _w3c_line(t0 + dt.timedelta(seconds=sec), sip, "GET", stem, q, 443, cip, br, st)
    L = []
    # 1 qualifying sweeps (60 distinct paths, all 404, 1 s apart), then a strong-token 200 on the root / default page
    for src, stem, q in (("203.0.113.210", "/", "x=End+Sub+Dim+o=CreateObject(WScript.Shell)"),
                         ("203.0.113.211", "/default.aspx", "x=End+Sub+Dim+o=CreateObject(WScript.Shell)"),
                         ("203.0.113.212", "/files/t.aspx", "c=whoami")):
        base_t = {"203.0.113.210": 0, "203.0.113.211": 1000, "203.0.113.212": 2000}[src]
        for k in range(60):
            L.append(ln(base_t + k, "10.9.7.1", "/probe%02d.aspx" % k, "-", src, 404))
        L.append(ln(base_t + 90, "10.9.7.1", stem, q, src, 200))
    # 2 host score: one command request from each of two unrelated sources on 10.9.7.5; two from one source on 10.9.7.6
    L.append(ln(5000, "10.9.7.5", "/files/t.aspx", "c=whoami", "203.0.113.213", 200))
    L.append(ln(5060, "10.9.7.5", "/files/t.aspx", "c=hostname", "203.0.113.214", 200))
    L.append(ln(5000, "10.9.7.6", "/files/t.aspx", "c=whoami", "203.0.113.215", 200))
    L.append(ln(5060, "10.9.7.6", "/files/t.aspx", "c=hostname", "203.0.113.215", 200))
    L.sort()
    base = os.path.join(d, "r6")
    os.makedirs(base, exist_ok=True)
    log = os.path.join(base, "u_ex260302.log")
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(hdr + "\n".join(L) + "\n")
    assets = os.path.join(base, "assets.csv")
    with open(assets, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\n,10.9.7.1,C\n,10.9.7.5,C\n,10.9.7.6,C\n")
    rep = run(parse_args(["analyze"] + _LAB + ["--mode", "full", "--iis", log, "--assets", assets,
                                               "--internal-nets", "10.0.0.0/8", "--out-dir", os.path.join(base, "out"),
                                               "--prefix", "r6", "--as-of", "2026-03-02T12:00:00",
                                               "--block-state", os.path.join(base, "state.json")]))
    beh = {x["ip"]: {b["id"] for b in x["behaviours"]} for x in rep["sources"]}
    check("AIA-09" not in beh.get("203.0.113.210", set()),
          "sweep then a 200 on / carrying exec code: no AIA-09 (root excluded on the strong branch too)")
    check("AIA-09" not in beh.get("203.0.113.211", set()),
          "sweep then a 200 on /default.aspx carrying exec code: no AIA-09")
    check("AIA-09" in beh.get("203.0.113.212", set()), "control: sweep then a command 200 on a real page = AIA-09")
    H = {h["host"]: h for h in rep["hosts"]}
    h5, h6 = H.get("10.9.7.5", {}), H.get("10.9.7.6", {})
    check(h5.get("score") == 20, "two sources, one command request each: host AIA-05 Medium (score %s, was 40)" % h5.get("score"))
    check(h6.get("score") == 40, "one source, two command requests: host AIA-05 High (score %s)" % h6.get("score"))
    return ok


def selftest_round7(d):
    """review 7 checks: block-state revalidation revokes an entry with no stored targets, an EXPIRING entry whose
    target is now class A (unless fresh class-A evidence made it a hold through the normal decision), and a class A
    HOLD whose target is no longer class A (converted only to the current run's own expiring decision, never
    extended); command evidence needs whole command tokens (netstat_report / whoamiReport / a bare path are not
    commands)."""
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + "[round7] %s" % msg)
        ok = ok and cond
    for v, want in (("netstat_report", False), ("whoamiReport", False), ("hostname-lookup", False),
                    ("tasklist.csv", False), ("C:%5Creports%5Cannual.pdf", False), ("whoami", True),
                    ("netstat+-ano", True), ("ipconfig.exe+/all", True), ("cmd+/c+whoami", True),
                    ("powershell.exe+-nop+-c+whoami", True), ("d2hvYW1pIC9hbGw=", True)):
        check(cmdlike(v) is want, "cmdlike(%r) = %s" % (v, want))
    base = os.path.join(d, "r7")
    os.makedirs(os.path.join(base, "out"), exist_ok=True)
    a = os.path.join(base, "assets.csv")
    with open(a, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\nweb7,10.9.9.7,C\nweb8,10.9.9.8,A\n")
    st = os.path.join(base, "state.json")
    save_state(st, {"format": "aia-block-state/1", "entries": {
        # (a) no stored targets: cannot be re-checked -> revoked
        "203.0.113.170": {"expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z",
                          "behaviours": ["AIA-05"], "score": 40},
        # (b) expiring block, target now class A, no fresh evidence -> revoked (never silently made indefinite)
        "203.0.113.171": {"expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z",
                          "targets": ["web8"], "behaviours": ["AIA-05"], "score": 40},
        # (c) class A hold, target now class C, no fresh evidence -> revoked (a hold is never kept on a non-A target)
        "203.0.113.172": {"expiry_utc": "never", "hold": "class A: human release only",
                          "last_event_utc": "2026-03-05T00:00:00Z", "targets": ["web7"], "behaviours": ["AIA-05"],
                          "score": 40, "asset_class": "A"}}})
    rc = main(["refresh", "--block-state", st, "--assets", a, "--as-of", "2026-03-06T00:00:00"])
    E = load_state(st)["entries"]
    check(rc == 0 and "203.0.113.170" not in E, "entry without stored targets revoked (was kept)")
    check("203.0.113.171" not in E, "expiring entry whose target is now class A revoked (was turned into a hold)")
    check("203.0.113.172" not in E, "class A hold whose target is now class C revoked (was kept indefinitely)")
    # (d) / (e) / (f) through analyze: fresh evidence in this run
    t0 = dt.datetime(2026, 3, 6, 9, 0, 0)
    br = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)"
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-03-06 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\n")

    def ln(sec, sip, q, cip):
        return _w3c_line(t0 + dt.timedelta(seconds=sec), sip, "GET", "/files/t.aspx", q, 443, cip, br, 200)
    log = os.path.join(base, "u_ex260306.log")
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(hdr + "\n".join(sorted([
            ln(10, "10.9.9.7", "c=whoami", "203.0.113.173"), ln(70, "10.9.9.7", "c=hostname", "203.0.113.173"),
            ln(10, "10.9.9.8", "c=whoami", "203.0.113.174"), ln(70, "10.9.9.8", "c=hostname", "203.0.113.174")]))
            + "\n")
    save_state(st, {"format": "aia-block-state/1", "entries": {
        # (d) class A hold, target now class C, this run has fresh class C evidence: converted to the run's own
        #     expiring decision (7 d from the newest supporting event), not kept indefinite
        "203.0.113.173": {"expiry_utc": "never", "hold": "class A: human release only",
                          "last_event_utc": "2026-03-05T00:00:00Z", "targets": ["web7"], "behaviours": ["AIA-05"],
                          "score": 40, "asset_class": "A"},
        # (e) expiring entry, target now class A, this run has NEWER class A evidence: a human-release hold
        "203.0.113.174": {"expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-05T00:00:00Z",
                          "targets": ["web8"], "behaviours": ["AIA-05"], "score": 40}}})
    main(["analyze"] + _LAB + ["--mode", "full", "--iis", log, "--assets", a, "--internal-nets", "10.0.0.0/8",
                               "--out-dir", os.path.join(base, "out"), "--prefix", "r7", "--as-of",
                               "2026-03-06T12:00:00", "--block-state", st])
    E = load_state(st)["entries"]
    e173, e174 = E.get("203.0.113.173") or {}, E.get("203.0.113.174") or {}
    check(str(e173.get("expiry_utc", "")).startswith("2026-03-13T09:01") and not e173.get("hold"),
          "hold on a now-class-C target converted to the run's expiring decision (%s, hold=%s)"
          % (e173.get("expiry_utc"), e173.get("hold")))
    check(e174.get("expiry_utc") == "never" and bool(e174.get("hold")),
          "expiring entry with fresh class A evidence becomes a human-release hold (%s)" % e174.get("expiry_utc"))
    # (f) the same class A entry replayed (evidence not newer than the stored event) after it expired-to-hold: an
    #     expiring entry on a class A target with only replayed evidence is revoked
    save_state(st, {"format": "aia-block-state/1", "entries": {
        "203.0.113.174": {"expiry_utc": "2026-03-12T00:00:00Z", "last_event_utc": "2026-03-07T00:00:00Z",
                          "targets": ["web8"], "behaviours": ["AIA-05"], "score": 40}}})
    main(["analyze"] + _LAB + ["--mode", "full", "--iis", log, "--assets", a, "--internal-nets", "10.0.0.0/8",
                               "--out-dir", os.path.join(base, "out"), "--prefix", "r7b", "--as-of",
                               "2026-03-07T12:00:00", "--block-state", st])
    check("203.0.113.174" not in load_state(st)["entries"],
          "expiring entry on a class A target with only replayed (older) evidence revoked")
    return ok

def selftest_round2(d):
    """review 2 checks: XFF trust, class conflicts, replay no-renewal, audit revocation, base64 tokens, mixed
    secret+command corroboration, distinct-request counting, 200-before-sweep."""
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + "[round2] %s" % msg)
        ok = ok and cond
    t0 = dt.datetime(2026, 2, 2, 9, 0, 0)
    br = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)"
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-02-02 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken cs(X-Forwarded-For)\n")

    def ln(sec, sip, stem, q, cip, st, xff="-"):
        return _w3c_line(t0 + dt.timedelta(seconds=sec), sip, "GET", stem, q, 443, cip, br, st) + " " + xff
    sec_code = "q=%3C%25+Response.Write(System.Web.Security.MachineKey.Encode(x))+%25%3E"
    L = []
    # 1/2 spoofed XFF from a direct client: two command requests (High), XFF names an innocent victim
    for k in range(2):
        L.append(ln(60 * k, "10.9.9.9", "/files/t.aspx", "c=whoami", "203.0.113.150", 200, "198.51.100.77"))
    # 3 via the trusted proxy: ambiguous chain (rightmost untrusted hop internal), malformed chain, valid chain
    L.append(ln(300, "10.9.9.9", "/files/t.aspx", "c=whoami", "192.0.2.250", 200, "198.51.100.77,+10.20.30.40"))
    L.append(ln(310, "10.9.9.9", "/files/t.aspx", "c=whoami", "192.0.2.250", 200, "not-an-ip"))
    L.append(ln(320, "10.9.9.9", "/files/t.aspx", "c=hostname", "192.0.2.250", 200, "198.51.100.78,+203.0.113.160"))
    # 4 class conflicts: A+C (by host-name alias) and C+D targets
    L.append(ln(400, "10.9.9.21", "/files/t.aspx", "c=whoami", "203.0.113.161", 200))
    L.append(ln(410, "10.9.9.22", "/files/t.aspx", "c=whoami", "203.0.113.162", 200))
    # 7 base64: a benign opaque token vs an encoded command (cmd /c whoami)
    tok = base64.b64encode(bytes(range(7, 37))).decode()
    L.append(ln(500, "10.9.9.9", "/app/view.aspx", "p=" + tok.replace("+", "%2B").replace("=", "%3D"),
                "198.51.100.40", 200))
    L.append(ln(510, "10.9.9.9", "/app/view.aspx", "p=" + base64.b64encode(b"cmd /c whoami").decode(),
                "203.0.113.163", 200))
    # 8 mixed corroboration: one secret (03w) + one command request, 7 min apart
    L.append(ln(600, "10.9.9.9", "/default.aspx", sec_code, "203.0.113.164", 200))
    L.append(ln(1020, "10.9.9.9", "/files/t.aspx", "c=ipconfig", "203.0.113.164", 200))
    # 9 ONE request carrying exec + secret code: counts once -> both Medium
    L.append(ln(700, "10.9.9.9", "/default.aspx", "q=%3C%25+Process.Start(%22cmd%22)+MachineKey+%25%3E",
                "203.0.113.165", 200))
    # 10 a 200 on a sensitive path BEFORE a 60-path 404 sweep: no AIA-09
    L.append(ln(800, "10.9.9.9", "/site.bak", "-", "203.0.113.166", 200))
    for k in range(60):
        L.append(ln(900 + 2 * k, "10.9.9.9", "/old%d/x.php" % k, "-", "203.0.113.166", 404))
    log = os.path.join(d, "r2", "u_ex260202.log")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(hdr + "\n".join(L) + "\n")
    assets = os.path.join(d, "r2", "assets.csv")
    with open(assets, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\nweb01,10.9.9.9,C\ndc01,10.9.9.21,A\ndc01,,C\nweb22,10.9.9.22,C\nweb22,10.9.9.22,D\n")

    def go(extra, mode="full", st=None, as_of="2026-02-02T09:00:00", prefix="r"):
        args = ["analyze"] + _LAB + ["--mode", mode, "--iis", log, "--assets", assets, "--internal-nets", "10.0.0.0/8",
                "192.0.2.0/24", "--out-dir", os.path.join(d, "r2", "out"), "--prefix", prefix, "--as-of", as_of]
        if st:
            args += ["--block-state", st]
        rep = run(parse_args(args + extra))
        return rep, {s["ip"]: s for s in rep["sources"]}
    rep, S = go(["--xff-field", "X-Forwarded-For"])
    check("198.51.100.77" not in S and S.get("203.0.113.150", {}).get("response", {}).get("block") and
          any("without --trusted-proxy" in w for w in rep["meta"]["warnings"]),
          "--xff-field without --trusted-proxy: XFF ignored (warning), c-ip attacker blocked, spoofed victim never")
    rep, S = go(["--xff-field", "cs(X-Forwarded-For)", "--trusted-proxy", "192.0.2.250"])
    blocked = {s["ip"] for s in rep["sources"] if s["response"]["block"]}
    check("198.51.100.77" not in S and "198.51.100.77" not in blocked and "203.0.113.150" in blocked,
          "direct client's spoofed XFF ignored even with a trusted proxy configured")
    un = [s for s in rep["sources"] if s["ip"].startswith("xff-unattributed")]
    check(un and not any(s["response"]["block"] for s in un) and "10.20.30.40" not in S and "192.0.2.250" not in
          blocked, "via trusted proxy: internal / malformed client hop -> unattributed, never blocked (fail closed)")
    check("203.0.113.160" in S and "198.51.100.78" not in S,
          "via trusted proxy: rightmost untrusted public hop selected, client-supplied left entries ignored")
    c21 = S.get("203.0.113.161", {}).get("response", {})
    c22 = S.get("203.0.113.162", {}).get("response", {})
    check(c21.get("class_conflict") and c21.get("asset_class") == "conflict:A+C" and not c21.get("block") and
          not c21.get("block_candidate"), "A+C conflict (host-name alias resolved to the IP): notify only, no block")
    check(c22.get("class_conflict") and c22.get("asset_class") == "conflict:C+D" and not c22.get("block"),
          "C+D conflict (any combination): notify only, no block")
    check("198.51.100.40" not in S and any(h["source"] == "198.51.100.40" and "base64" in h["signal"]
                                           for h in rep["hunting"]),
          "opaque base64 p token: hunting only, not scored, not blocked")
    b163 = {b["id"]: b for b in S.get("203.0.113.163", {}).get("behaviours", [])}
    check(b163.get("AIA-05", {}).get("confidence") == "Medium" and b163["AIA-05"].get("via") == "web",
          "base64 p that decodes to a command -> AIA-05 Medium (via web)")
    b164 = {b["id"]: b["confidence"] for b in S.get("203.0.113.164", {}).get("behaviours", [])}
    check(b164.get("AIA-05") == "High" and b164.get("AIA-03w") == "High",
          "one secret + one command request 7 min apart -> AIA-05 High and AIA-03w High (families correlated) %s"
          % b164)
    b165 = {b["id"]: b["confidence"] for b in S.get("203.0.113.165", {}).get("behaviours", [])}
    check(b165.get("AIA-05") == "Medium" and b165.get("AIA-03w") == "Medium",
          "one request matching exec AND secret counts once -> both Medium %s" % b165)
    check("AIA-09" not in {b["id"] for b in S.get("203.0.113.166", {}).get("behaviours", [])},
          "200 BEFORE the 404 sweep is not an AIA-09 follow-up")
    # replay: same logs again 3 days later never renew; refresh 8 days after the event empties the EDL
    st = os.path.join(d, "r2", "state", "aia_block_state.json")
    go(["--xff-field", "X-Forwarded-For", "--trusted-proxy", "192.0.2.250"], st=st)
    e1 = load_state(st)["entries"].get("203.0.113.150", {})
    go(["--xff-field", "X-Forwarded-For", "--trusted-proxy", "192.0.2.250"], st=st, as_of="2026-02-05T09:00:00")
    e2 = load_state(st)["entries"].get("203.0.113.150", {})
    check(e1.get("expiry_utc", "").startswith("2026-02-09T09:01") and e1.get("expiry_utc") == e2.get("expiry_utc")
          and '"renew"' not in open(st + ".log.jsonl", encoding="utf-8").read(),
          "replayed log 3 days later: expiry unchanged (%s), no renewal" % e2.get("expiry_utc"))
    rep_old, _ = go(["--xff-field", "X-Forwarded-For", "--trusted-proxy", "192.0.2.250"], mode="full",
                    as_of="2026-02-20T00:00:00", prefix="old")
    check(not rep_old["blocklist"], "logs older than 7 days create no block")
    main(["refresh", "--block-state", st, "--as-of", "2026-02-10T09:30:00"])
    edl = open(os.path.join(os.path.dirname(st), "aia_edl_plain.txt"), encoding="utf-8").read()
    check("203.0.113.150" not in edl, "scheduled refresh without new logs: 7-day block gone from the EDL")
    # audit revocation
    st2 = os.path.join(d, "r2", "state2", "aia_block_state.json")
    go(["--xff-field", "X-Forwarded-For", "--trusted-proxy", "192.0.2.250"], st=st2)
    had = len(load_state(st2)["entries"])
    rep_a, _ = go(["--xff-field", "X-Forwarded-For", "--trusted-proxy", "192.0.2.250"], mode="audit", st=st2,
                  prefix="aud")
    edl = open(os.path.join(os.path.dirname(st2), "aia_edl_plain.txt"), encoding="utf-8").read()
    rv = rep_a["meta"].get("audit_revocation") or {}
    logt = open(st2 + ".log.jsonl", encoding="utf-8").read()
    check(had >= 1 and not load_state(st2)["entries"] and all(l.startswith("#") for l in edl.splitlines()) and
          rv.get("archive") and os.path.isfile(rv["archive"]) and '"mode-transition"' in logt and '"revoke"' in logt,
          "switch to audit: %d active block(s) revoked, EDL emptied, state archived, audit-log transition" % had)
    return ok


def selftest_round3(d):
    """review 3 checks: classes across ALL targeted hosts, expiry from supporting events only, release
    tombstone, public-unicast block eligibility (no lab switch = documentation not blockable), inbound AIA-11 never
    blocks, AIA-09 follow-up strictly after sweep completion."""
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + "[round3] %s" % msg)
        ok = ok and cond
    t0 = dt.datetime(2026, 3, 2, 9, 0, 0)
    br = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)"
    hdr = ("#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-03-02 00:00:00\n"
           "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
           "cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken\n")

    def ln(sec, sip, stem, q, cip, st):
        return _w3c_line(t0 + dt.timedelta(seconds=sec), sip, "GET", stem, q, 443, cip, br, st)
    L = []
    # 1 sixth-host conflict: 5 class C hosts hit 3x each, a 6th host (C+D conflict) hit once
    for h in range(1, 6):
        for k in range(3):
            L.append(ln(10 * h + k, "10.9.8.%d" % h, "/files/t.aspx", "c=whoami", "203.0.113.170", 200))
    L.append(ln(70, "10.9.8.6", "/files/t.aspx", "c=whoami", "203.0.113.170", 200))
    # 2 supporting-event expiry: listed source, one command request (Medium) on day 0, a plain GET (Low) on day 3
    L.append(ln(100, "10.9.8.1", "/files/t.aspx", "c=whoami", "203.0.113.171", 200))
    L.append(ln(100 + 3 * 86400, "10.9.8.1", "/", "-", "203.0.113.171", 200))
    # 3 class A target, two command requests (High): held block, released, replayed
    L.append(ln(200, "10.9.8.10", "/files/t.aspx", "c=whoami", "203.0.113.172", 200))
    L.append(ln(260, "10.9.8.10", "/files/t.aspx", "c=hostname", "203.0.113.172", 200))
    # 4 non-public candidates with two command requests each
    odd = ["240.0.0.7", "224.0.0.9", "100.64.1.2", "198.18.0.5", "0.0.0.0"]
    for k, ip in enumerate(odd):
        L.append(ln(300 + k, "10.9.8.1", "/files/t.aspx", "c=whoami", ip, 200))
        L.append(ln(320 + k, "10.9.8.1", "/files/t.aspx", "c=hostname", ip, 200))
    # 5 inbound listed source, plain requests only (AIA-11 Low)
    for k in range(3):
        L.append(ln(400 + k, "10.9.8.1", "/index.html", "-", "203.0.113.173", 200))
    # 6 AIA-09 order: 404, 200, then 49 more 404s (no) vs 50 404s then 200 (yes)
    L.append(ln(500, "10.9.8.1", "/old0/a.php", "-", "203.0.113.174", 404))
    L.append(ln(502, "10.9.8.1", "/site.bak", "-", "203.0.113.174", 200))
    for k in range(49):
        L.append(ln(504 + 2 * k, "10.9.8.1", "/old%d/x.php" % (k + 1), "-", "203.0.113.174", 404))
    for k in range(50):
        L.append(ln(800 + 2 * k, "10.9.8.1", "/old%d/x.php" % k, "-", "203.0.113.175", 404))
    L.append(ln(902, "10.9.8.1", "/site.bak", "-", "203.0.113.175", 200))
    base = os.path.join(d, "r3")
    os.makedirs(base, exist_ok=True)
    log = os.path.join(base, "u_ex260302.log")
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(hdr + "\n".join(sorted(L)) + "\n")
    log2 = os.path.join(base, "later", "u_ex260310.log")
    os.makedirs(os.path.dirname(log2), exist_ok=True)
    with open(log2, "w", encoding="utf-8") as fh:
        fh.write(hdr.replace("2026-03-02", "2026-03-10") + "\n".join([
            ln(8 * 86400 + 5, "10.9.8.10", "/files/t.aspx", "c=whoami", "203.0.113.172", 200),
            ln(8 * 86400 + 65, "10.9.8.10", "/files/t.aspx", "c=ipconfig", "203.0.113.172", 200)]) + "\n")
    assets = os.path.join(base, "assets.csv")
    with open(assets, "w", encoding="utf-8") as fh:
        fh.write("Host,IP,Class\n" + "".join("web%d,10.9.8.%d,C\n" % (h, h) for h in range(1, 7)) +
                 "web6,10.9.8.6,D\nca01,10.9.8.10,A\n")
    ioc = os.path.join(base, "ioc.txt")
    with open(ioc, "w", encoding="utf-8") as fh:
        fh.write("203.0.113.171\n203.0.113.173\n")

    def go(mode="full", st=None, as_of="2026-03-02T09:30:00", prefix="r", lab=True, logs=None):
        args = ["analyze"] + (_LAB if lab else []) + ["--mode", mode, "--iis"] + (logs or [log]) + [
            "--assets", assets, "--ioc", ioc, "--internal-nets", "10.0.0.0/8", "--out-dir",
            os.path.join(base, "out"), "--prefix", prefix, "--as-of", as_of]
        if st:
            args += ["--block-state", st]
        rep = run(parse_args(args))
        return rep, {s["ip"]: s for s in rep["sources"]}
    rep, S = go()
    r170 = S.get("203.0.113.170", {}).get("response", {})
    check(r170.get("class_conflict") and not r170.get("block") and len(S["203.0.113.170"]["targeted_hosts"]) == 5,
          "6th (least-hit) targeted host in conflict: whole source notify-only, display still top 5 (%s)"
          % r170.get("asset_class"))
    r171 = S.get("203.0.113.171", {}).get("response", {})
    check(r171.get("block") and str(r171.get("block_expiry_utc", "")).startswith("2026-03-09T09:01"),
          "expiry from the Medium command event, not the later Low list hit (%s)" % r171.get("block_expiry_utc"))
    check(all(ip in S and not S[ip]["response"]["block"] and not S[ip]["response"]["block_candidate"]
              for ip in odd), "reserved / multicast / CGNAT / benchmarking / unspecified sources never blocked")
    r173 = S.get("203.0.113.173", {}).get("response", {})
    check("203.0.113.173" in S and S["203.0.113.173"]["response"]["confidence"] == "Low" and not r173.get("block"),
          "inbound listed source with Low AIA-11 only: never blocked")
    b174 = {b["id"] for b in S.get("203.0.113.174", {}).get("behaviours", [])}
    b175 = {b["id"] for b in S.get("203.0.113.175", {}).get("behaviours", [])}
    check("AIA-09" not in b174 and "AIA-09" in b175,
          "AIA-09: 404, 200, then 49 404s -> no; 50 404s then 200 -> yes")
    _rn, Sn = go(lab=False, prefix="nolab")
    check(not any(s["response"]["block"] for s in Sn.values()),
          "without the test-only --lab-public-nets switch, documentation-range sources are never blocked")
    st = os.path.join(base, "state", "aia_block_state.json")
    go(st=st)
    held = load_state(st)["entries"].get("203.0.113.172", {})
    main(["release", "--block-state", st, "--ip", "203.0.113.172", "--by", "selftest", "--as-of",
          "2026-03-02T12:00:00"])
    rep2, S2 = go(st=st, as_of="2026-03-02T14:00:00", prefix="replay")
    tomb = load_state(st).get("released", {}).get("203.0.113.172", {})
    check(held.get("expiry_utc") == "never" and "203.0.113.172" not in load_state(st)["entries"] and
          tomb.get("watermark_utc") and not S2["203.0.113.172"]["response"]["block"],
          "class A held block released; replaying the same log does not re-block (tombstone %s)"
          % tomb.get("watermark_utc"))
    go(st=st, as_of="2026-03-10T09:10:00", prefix="newer", logs=[log, log2])
    check("203.0.113.172" in load_state(st)["entries"] and "203.0.113.172" not in load_state(st)["released"],
          "strictly newer qualifying evidence after the release re-blocks (tombstone cleared)")
    return ok


def parse_args(argv):
    p = argparse.ArgumentParser(prog="aia_analyze.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze logs and write report + block list")
    a.add_argument("--iis", nargs="+", default=[], help="IIS W3C files/dirs (.log, .gz, .zip; recursive)")
    a.add_argument("--member-glob", default="*.log", help="file-name glob inside dirs/zips (default *.log)")
    a.add_argument("--fw", nargs="+", default=[], help="firewall exports (CSV or FortiGate key=value text)")
    a.add_argument("--fw-profile", default="auto", choices=["auto"] + sorted(FW_PROFILES),
                   help="column profile for CSV firewall exports")
    a.add_argument("--fw-map", default="", help="explicit columns: time=COL,src=COL,dst=COL[,dport=,action=,app=,"
                                                "host=,count=,time2=,tz=]")
    a.add_argument("--fw-tz-offset-hours", type=float, default=0.0,
                   help="UTC offset of firewall times without a zone (e.g. -8 for PST)")
    a.add_argument("--iis-clock-offset-hours", type=float, default=0.0,
                   help="correction added to IIS timestamps (server clock skew; W3C is UTC)")
    a.add_argument("--client-field", default="c-ip")
    a.add_argument("--xff-field", default="", help="W3C field holding X-Forwarded-For (e.g. 'X-Forwarded-For' or "
                                                   "'cs(X-Forwarded-For)')")
    a.add_argument("--trusted-proxy", nargs="*", default=[], help="proxy c-ip values whose XFF is trusted")
    a.add_argument("--assets", help="CSV with Host, IP, Class (A-E); untagged = B")
    a.add_argument("--allowlist", nargs="*", default=[], help="IP/CIDR per line (partners, authorized scanners, security-center egress)")
    a.add_argument("--ioc", nargs="*", default=[], help="IOC/TI IP lists, one IP/CIDR per line ('#' comments)")
    a.add_argument("--internal-nets", nargs="*", default=DEFAULT_INTERNAL_NETS)
    a.add_argument("--lab-public-nets", nargs="*", default=[], help=argparse.SUPPRESS)  # TEST LAB ONLY, never in
    # production: networks (e.g. the RFC 5737 documentation ranges the synthetic attackers use) treated as public
    # unicast for block eligibility. Production leaves it empty: documentation addresses are never blockable.
    a.add_argument("--aia12-all-internal", action="store_true",
                   help="AIA-12 for every internal source, not only asset-file servers (noisy)")
    a.add_argument("--profile", default="tuned", choices=sorted(PROFILES))
    a.add_argument("--config", help="JSON overriding weights/thresholds")
    a.add_argument("--window-min", type=int, default=0)
    a.add_argument("--mode", default="audit", choices=["audit", "contain-light", "full"])
    a.add_argument("--as-of", help="UTC time block expiries count from (default now), e.g. 2026-01-06T00:00:00")
    a.add_argument("--max-member-mb", type=int, default=1024)
    a.add_argument("--out-dir", required=False)
    a.add_argument("--prefix", default="aia_report_" + dt.datetime.now(UTC).strftime("%Y%m%d"))
    a.add_argument("--block-state", default="", help="block state JSON the EDL is regenerated from (default "
                   "<out-dir>/aia_block_state.json; contain-light/full only - audit never touches it)")
    r = sub.add_parser("refresh", help="drop expired / allowlisted entries from the block state and regenerate "
                       "aia_edl.txt + aia_edl_plain.txt next to it (run from cron at least daily)")
    r.add_argument("--block-state", required=True)
    r.add_argument("--allowlist", nargs="*", default=[])
    r.add_argument("--assets", help="asset list (CSV) to re-check every active entry against (review 4: a target "
                   "now in a class conflict, or class E only, revokes the entry). Strongly recommended in cron")
    r.add_argument("--as-of", help="UTC time to expire against (default now)")
    rl = sub.add_parser("release", help="remove one IP from the block state (class A human release, or a false "
                        "positive) and regenerate the EDL")
    rl.add_argument("--block-state", required=True)
    rl.add_argument("--ip", required=True)
    rl.add_argument("--by", default="operator", help="who released it (audit log)")
    rl.add_argument("--why", default="human release")
    rl.add_argument("--as-of", help="UTC release time (default now): the tombstone watermark is the newer of this "
                    "and the entry's newest supporting event")
    sub.add_parser("selftest", help="run synthetic-fixture self-test")
    o = p.parse_args(argv)
    if o.cmd == "analyze":
        o.trusted_proxy = set(o.trusted_proxy)
    return o


def main(argv=None):
    o = parse_args(sys.argv[1:] if argv is None else argv)
    if o.cmd == "selftest":
        return selftest()
    if o.cmd in ("refresh", "release"):
        as_of = dt.datetime.fromisoformat(o.as_of).replace(tzinfo=UTC) if getattr(o, "as_of", None) \
            else dt.datetime.now(UTC)
        st = load_state(o.block_state)
        if o.cmd == "release":
            if release_entry(st, o.ip, as_of) is None:
                print("not in the block state: %s" % o.ip, file=sys.stderr)
                return 1
            audit_log(o.block_state, "release", o.ip, o.why + " (tombstone: watermark %s; only newer evidence "
                      "re-blocks)" % st["released"][o.ip]["watermark_utc"],
                      "delete the tombstone under 'released' in the state file and re-run analyze", who=o.by)
            prune_state(st, as_of, None, o.block_state)
        else:
            prune_state(st, as_of, load_list(o.allowlist, NetList()), o.block_state)
            if getattr(o, "assets", None):
                dflt = PROFILES["tuned"]["default_asset_class"] if "tuned" in PROFILES else "B"
                rv = revalidate_state(st, load_assets(o.assets, dflt), dflt, as_of, o.block_state,
                                      hosting=load_hosting(o.assets))
                for ip, why in sorted(rv.items()):
                    print("revoked %s: %s" % (ip, why))
            else:
                print("note: refresh without --assets does not re-check classes (review 4); pass --assets",
                      file=sys.stderr)
        save_state(o.block_state, st)
        write_edl_files(st, o.block_state, as_of)
        print("%d active block(s); EDL regenerated next to %s" % (len(st["entries"]), o.block_state))
        return 0
    if not (o.iis or o.fw):
        print("nothing to analyze: give --iis and/or --fw", file=sys.stderr)
        return 2
    rep = run(o)
    s = rep["summary"]
    print("sources %d, scored %d, likely %d, activity %d, block %d%s" % (
        s["sources_total"], s["sources_scored"], s["likely"], s["activity"], s["block_recommended"],
        (" -> " + os.path.join(o.out_dir, o.prefix) + ".{json,md,_blocklist.txt}") if o.out_dir else ""))
    for w in rep["meta"]["warnings"]:
        print("warning:", w, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
