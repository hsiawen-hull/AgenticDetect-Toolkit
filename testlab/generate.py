#!/usr/bin/env python3
"""generate.py - render AIA test-lab scenarios into synthetic telemetry (standard library only; run with python3 -I).

Everything here is SYNTHETIC: documentation address ranges (RFC 5737 / RFC 3849), generic host names, fake hashes.
Nothing is sent anywhere and nothing is executed; command lines are strings written into log rows.

For each scenarios/<id>.yaml it writes out/<id>/:
  timeline.json                 normalised, expanded event list with absolute UTC times (debug / emulations)
  sysmon.jsonl                  Sysmon-style flattened events: EventID 1, 3, 6, 11, 22
  powershell.jsonl              PowerShell Operational 4104 script blocks (script_block events; Sigma ps_script)
  windows_defender.jsonl        Windows Defender Operational 1116/1117 (AV detections)
  windows_system.jsonl          System 7045 (service installed)
  defender/<Table>.jsonl        Defender XDR advanced-hunting rows: DeviceProcessEvents, DeviceFileEvents,
                                DeviceNetworkEvents, DeviceEvents, AlertEvidence, DeviceInfo
  falcon.jsonl                  Falcon-style events (ProcessRollup2, NetworkConnectIP4, NetworkReceiveAcceptIP4,
                                DnsRequest, NewScriptWritten / WebScriptFileWritten / NewExecutableWritten /
                                GenericFileWritten, DriverLoad, ServiceStarted, DetectionSummaryEvent)
  iis/<host>/u_exYYMMDD.log     IIS W3C logs (#Fields header; custom cs(<Header>) fields for logged custom headers)
  sentinel/W3CIISLog.jsonl      the same requests as Sentinel W3CIISLog rows (no custom header columns: AMA has none)
  sentinel/CommonSecurityLog.jsonl  firewall sessions as CEF rows (PAN)
  fw/pan_traffic.csv            Palo Alto traffic log CSV (web UI export column names)
  fw/fortigate_traffic.csv      FortiGate / FortiAnalyzer traffic log CSV
  fixtures/assets.csv, fixtures/ioc.txt, fixtures/allowlist.txt   detector inputs from the scenario
  fixtures/placeholders.txt (2026-12-13)  the district's placeholder values (scenario key `placeholders`)
  fixtures/config.csv (v0.1.2-test)  the Sentinel AIA_Config watchlist rows Key,Value (scenario key `config`)
  manifest.json                 seed, start time, file list with SHA-256 and record count per file

Usage:
  python3 -I generate.py [--start 2026-03-02T17:00:00Z] [--only ID ...] [--out DIR] [--check]
"""
import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import random
import re
import shutil
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import miniyaml  # noqa: E402

UTC = dt.timezone.utc


def role_is_hosting(v):
    """review 2026-12-13: the Role cell is split on ';', each role trimmed and compared WHOLE, case-insensitive,
    to `hosting` (` Hosting ;iis` = hosting; `non-hosting`, `webhosting` = not)."""
    return any(x.strip().lower() == "hosting" for x in str(v or "").split(";"))


DEFAULT_START = "2026-03-02T17:00:00Z"   # a Monday, 09:00 PST
EVENT_TYPES = {"process_create", "file_create", "network_conn", "web_request", "dns", "av_detection",
               "driver_load", "service_install", "script_block", "auth_failure"}
STD_HEADERS = {"user-agent", "referer", "cookie", "host", "accept", "accept-language", "accept-encoding",
               "content-type", "content-length", "origin", "authorization", "connection"}
SYS32 = "C:\\Windows\\System32\\"
KNOWN_IMAGES = {
    "w3wp.exe": SYS32 + "inetsrv\\w3wp.exe", "cmd.exe": SYS32 + "cmd.exe",
    "powershell.exe": SYS32 + "WindowsPowerShell\\v1.0\\powershell.exe", "svchost.exe": SYS32 + "svchost.exe",
    "services.exe": SYS32 + "services.exe", "explorer.exe": "C:\\Windows\\explorer.exe",
    "csc.exe": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe",
    "vbc.exe": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\vbc.exe",
    "cvtres.exe": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\cvtres.exe",
    "msmpeng.exe": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25010.11-0\\MsMpEng.exe",
    "system": "System", "wininit.exe": SYS32 + "wininit.exe", "userinit.exe": SYS32 + "userinit.exe",
    "ccmexec.exe": "C:\\Windows\\CCM\\CcmExec.exe", "taskhostw.exe": SYS32 + "taskhostw.exe",
    "msdeploy.exe": "C:\\Program Files\\IIS\\Microsoft Web Deploy V3\\msdeploy.exe",
    "wmsvc.exe": SYS32 + "inetsrv\\WMSvc.exe",
}
BASE_PROCS = {
    # role -> list of (image, cmdline, user, parent image)
    "iis": [("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\system32\\svchost.exe -k iissvcs",
             "NT AUTHORITY\\SYSTEM", "services.exe"),
            ("C:\\Windows\\System32\\inetsrv\\w3wp.exe",
             'c:\\windows\\system32\\inetsrv\\w3wp.exe -ap "DefaultAppPool" -v "v4.0" -l "webengine4.dll" '
             '-a \\\\.\\pipe\\iisipm${guid} -h "C:\\inetpub\\temp\\apppools\\DefaultAppPool\\DefaultAppPool.config" '
             '-w "" -m 0 -t 20 -ta 0', "IIS APPPOOL\\DefaultAppPool", "svchost.exe")],
    "workstation": [("C:\\Windows\\explorer.exe", "C:\\Windows\\Explorer.EXE", "EXAMPLE\\${user}", "userinit.exe")],
    "server": [],
}


# ----------------------------------------------------------------------------------------------------------------
# Scenario loading and expansion
# ----------------------------------------------------------------------------------------------------------------
def load_scenario(path):
    sc = miniyaml.load_file(path)
    if not isinstance(sc, dict) or "id" not in sc:
        raise ValueError("%s: not a scenario (no id)" % path)
    if os.path.splitext(os.path.basename(path))[0] != sc["id"]:
        raise ValueError("%s: id %r does not match the file name" % (path, sc["id"]))
    for k in ("kind", "title", "assets", "events", "expected"):
        if k not in sc:
            raise ValueError("%s: missing %r" % (path, k))
    if sc["kind"] not in ("attack", "benign"):
        raise ValueError("%s: kind must be attack|benign" % path)
    return sc


_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::(\d+))?\}")


def _subst(v, vars_, rng):
    if isinstance(v, str):
        def rep(m):
            name, arg = m.group(1), m.group(2)
            if name == "hex":
                return "%0*x" % (int(arg or 8), rng.getrandbits(4 * int(arg or 8)))
            if name == "guid":
                return str(uuid.UUID(int=rng.getrandbits(128), version=4))
            if name in vars_:
                return str(vars_[name])
            return m.group(0)
        return _VAR.sub(rep, v)
    if isinstance(v, dict):
        return {k: _subst(x, vars_, rng) for k, x in v.items()}
    if isinstance(v, list):
        return [_subst(x, vars_, rng) for x in v]
    return v


def expand(sc):
    """Expand repeat/every/jitter/vary/dt into a flat, time-sorted list of events with t (seconds from start)."""
    rng = random.Random("aialab:%s:%s" % (sc["id"], sc.get("seed", 0)))
    actors = sc.get("actors") or {}
    hosts = {a["host"]: a for a in sc["assets"]}
    default_host = sc.get("default_host") or sc["assets"][0]["host"]
    out = []
    last_t = 0.0
    for n, ev in enumerate(sc["events"]):
        if ev.get("type") not in EVENT_TYPES:
            raise ValueError("%s event %d: unknown type %r" % (sc["id"], n, ev.get("type")))
        reps = int(ev.get("repeat", 1))
        every = float(ev.get("every", 0))
        jitter = float(ev.get("jitter", 0))
        vary = ev.get("vary") or {}
        if "t" in ev:
            t0 = float(ev["t"])
        else:
            t0 = last_t + float(ev.get("dt", 1))
        t = t0
        for i in range(reps):
            if i:
                t = t + every + (rng.uniform(-jitter, jitter) if jitter else 0.0)
                t = max(t, t0)
            vars_ = {"i": i, "n": i + 1}
            for k, lst in vary.items():
                vars_[k] = lst[i % len(lst)]
            e = {k: v for k, v in ev.items() if k not in ("repeat", "every", "jitter", "vary", "t", "dt")}
            e = _subst(e, vars_, rng)
            e["t"] = round(t + (rng.uniform(0, 0.4) if ev.get("ms_noise", True) else 0), 3)
            e.setdefault("host", default_host)
            if e["host"] not in hosts:
                raise ValueError("%s event %d: unknown host %r" % (sc["id"], n, e["host"]))
            for f in ("src", "dst"):
                if f in e and e[f] in actors:
                    e[f] = actors[e[f]]
            e["_seq"] = len(out)
            out.append(e)
        last_t = t
    out.sort(key=lambda e: (e["t"], e["_seq"]))
    return out, rng


# ----------------------------------------------------------------------------------------------------------------
# Process model (pids, guids, parent / grandparent resolution)
# ----------------------------------------------------------------------------------------------------------------
def full_image(img):
    if not img:
        return ""
    if "\\" in img or "/" in img:
        return img
    return KNOWN_IMAGES.get(img.lower(), SYS32 + img)


def base(p):
    return re.split(r"[\\/]", p)[-1] if p else ""


def fake_hash(kind, s):
    h = hashlib.sha256(("aialab-synthetic:" + kind + ":" + s.lower()).encode()).hexdigest()
    return {"sha256": h, "sha1": h[:40], "md5": h[:32]}[kind]


class Proc:
    __slots__ = ("pid", "guid", "image", "cmdline", "user", "ctime", "parent", "integrity")

    def __init__(self, pid, guid, image, cmdline, user, ctime, parent, integrity):
        self.pid, self.guid, self.image, self.cmdline = pid, guid, image, cmdline
        self.user, self.ctime, self.parent, self.integrity = user, ctime, parent, integrity


def integrity_for(user):
    u = (user or "").upper()
    if "SYSTEM" in u or u.startswith("NT AUTHORITY\\LOCAL SERVICE") or u.startswith("NT AUTHORITY\\NETWORK"):
        return "System"
    if u.startswith("IIS APPPOOL"):
        return "High"
    return "Medium"


class HostState:
    def __init__(self, asset, rng, start):
        self.asset = asset
        self.rng = rng
        self.start = start
        self.next_pid = rng.randrange(1200, 4000, 4)
        self.procs = {}          # basename lower -> latest Proc
        self.device_id = hashlib.sha1(("aialab-device:" + asset["host"]).encode()).hexdigest()
        self.aid = hashlib.md5(("aialab-aid:" + asset["host"]).encode()).hexdigest()
        boot = start - dt.timedelta(days=3, hours=rng.randrange(1, 20))
        self.procs["system"] = Proc(4, self.guid(), "System", "", "NT AUTHORITY\\SYSTEM", boot, None, "System")
        self.procs["services.exe"] = Proc(self.pid(), self.guid(), SYS32 + "services.exe", SYS32 + "services.exe",
                                          "NT AUTHORITY\\SYSTEM", boot, self.procs["system"], "System")
        self.procs["userinit.exe"] = Proc(self.pid(), self.guid(), SYS32 + "userinit.exe", SYS32 + "userinit.exe",
                                          "NT AUTHORITY\\SYSTEM", boot, self.procs["system"], "System")
        role = asset.get("role", "server")
        for img, cmd, user, parent in BASE_PROCS.get(role, []):
            user = user.replace("${user}", asset.get("user", "user1"))
            cmd = cmd.replace("${guid}", str(uuid.UUID(int=rng.getrandbits(128), version=4)))
            p = Proc(self.pid(), self.guid(), img, cmd, user, start - dt.timedelta(hours=rng.randrange(1, 30)),
                     self.procs.get(parent.lower()), integrity_for(user))
            self.procs[base(img).lower()] = p

    def pid(self):
        self.next_pid += 4 * self.rng.randrange(1, 60)
        return self.next_pid

    def guid(self):
        return "{%s}" % uuid.UUID(int=self.rng.getrandbits(128), version=4)

    def lookup(self, img, when, user=None, cmdline=None):
        """Latest process with that image, or a synthetic one started a minute earlier under services.exe."""
        if not img:
            img = "System"
        key = base(full_image(img)).lower()
        p = self.procs.get(key)
        if p is None:
            fi = full_image(img)
            u = user or "NT AUTHORITY\\SYSTEM"
            p = Proc(self.pid(), self.guid(), fi, cmdline or ('"%s"' % fi), u, when - dt.timedelta(minutes=1),
                     self.procs["services.exe"], integrity_for(u))
            self.procs[key] = p
        return p

    def spawn(self, ev, when):
        parent = self.lookup(ev.get("parent_image"), when, cmdline=ev.get("parent_cmdline"))
        if ev.get("parent_cmdline"):
            parent.cmdline = ev["parent_cmdline"]
        user = ev.get("user") or parent.user
        fi = full_image(ev["image"])
        p = Proc(self.pid(), self.guid(), fi, ev.get("cmdline") or ('"%s"' % fi), user, when, parent,
                 ev.get("integrity") or integrity_for(user))
        self.procs[base(fi).lower()] = p
        return p


# ----------------------------------------------------------------------------------------------------------------
# Renderers
# ----------------------------------------------------------------------------------------------------------------
def iso_z(t, frac=6):
    s = t.strftime("%Y-%m-%dT%H:%M:%S")
    if frac:
        s += ".%06d" % t.microsecond if frac == 6 else ".%03d" % (t.microsecond // 1000)
    return s + "Z"


def sysmon_time(t):
    return t.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (t.microsecond // 1000)


def split_user(u):
    if "\\" in (u or ""):
        d, n = u.split("\\", 1)
        return d, n
    return "", u or ""


def falcon_image(p):
    if not p or p == "System" or ":" not in p:
        return p
    return "\\Device\\HarddiskVolume3" + p[2:]


def w3c(v):
    if v is None or v == "":
        return "-"
    return str(v).replace(" ", "+")


class Renderer:
    def __init__(self, sc, events, rng, start):
        self.sc, self.events, self.rng, self.start = sc, events, rng, start
        self.assets = {a["host"]: a for a in sc["assets"]}
        self.state = {h: HostState(a, random.Random("%s:%s" % (sc["id"], h)), start) for h, a in self.assets.items()}
        self.sysmon, self.windef, self.winsys, self.falcon = [], [], [], []
        self.pwsh = []           # PowerShell Operational 4104 script blocks (Sigma ps_script; review 2)
        self.mde = {k: [] for k in ("DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceEvents",
                                    "AlertEvidence", "DeviceInfo", "IdentityLogonEvents")}
        self.winsec = []         # 2026-12-13: Windows Security 4625 / 4771 on the authenticating DC (auth_failure events)
        self.secevent = []       # the same as Sentinel SecurityEvent rows
        self.iis = {}            # host -> list of (t, rowdict)
        self.iis_asset = {}      # IIS log folder -> asset
        self.fw = []             # firewall sessions
        self.timeline = []
        self.report_id = 1000

    def rid(self):
        self.report_id += self.rng.randrange(1, 9)
        return self.report_id

    def sport(self):
        return self.rng.randrange(49152, 65535)

    # ---- common column blocks ----
    def mde_base(self, a, st, when, action):
        return {"Timestamp": iso_z(when), "TimeGenerated": iso_z(when), "DeviceId": st.device_id, "DeviceName": a.get("fqdn_internal") or
                a.get("fqdn") or (a["host"] + "." + self.sc.get("domain", "corp.example.org")), "ActionType": action}

    def mde_initiating(self, p):
        d, n = split_user(p.user)
        par = p.parent
        return {"InitiatingProcessAccountDomain": d, "InitiatingProcessAccountName": n,
                "InitiatingProcessFileName": base(p.image), "InitiatingProcessFolderPath": p.image,
                "InitiatingProcessId": p.pid, "InitiatingProcessCommandLine": p.cmdline,
                "InitiatingProcessCreationTime": iso_z(p.ctime),
                "InitiatingProcessIntegrityLevel": p.integrity,
                "InitiatingProcessSHA256": fake_hash("sha256", p.image),
                "InitiatingProcessSHA1": fake_hash("sha1", p.image),
                "InitiatingProcessParentId": par.pid if par else 0,
                "InitiatingProcessParentFileName": base(par.image) if par else "",
                "InitiatingProcessParentCreationTime": iso_z(par.ctime) if par else None}

    def sysmon_base(self, a, eid, when):
        return {"EventID": eid, "Channel": "Microsoft-Windows-Sysmon/Operational",
                "Provider_Name": "Microsoft-Windows-Sysmon", "Computer": a.get("fqdn") or (a["host"] + "." +
                self.sc.get("domain", "corp.example.org")), "UtcTime": sysmon_time(when), "RuleName": "-"}

    def falcon_base(self, st, name, when):
        return {"event_simpleName": name, "timestamp": str(int(when.timestamp() * 1000)), "aid": st.aid,
                "ComputerName": (st.asset.get("fqdn") or st.asset["host"]).split(".")[0].upper(), "event_platform": "Win",
                "cid": "0" * 32,
                # review 9 (host identity): the aid_master MachineDomain enrichment (full name = ComputerName.MachineDomain)
                "MachineDomain": (st.asset["fqdn"].split(".", 1)[1] if "." in (st.asset.get("fqdn") or "")
                                  else self.sc.get("domain", "corp.example.org"))}

    # ---- event handlers ----
    def process_create(self, ev, a, st, when):
        p = st.spawn(ev, when)
        par = p.parent
        gpar = par.parent if par else None
        d, n = split_user(p.user)
        s = self.sysmon_base(a, 1, when)
        s.update({"ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image, "FileVersion": "-",
                  "Description": "-", "Product": "-", "Company": "-", "OriginalFileName": base(p.image).upper(),
                  "CommandLine": p.cmdline, "CurrentDirectory": ev.get("cwd", "C:\\Windows\\system32\\"),
                  "User": p.user, "LogonGuid": "{00000000-0000-0000-0000-000000000000}", "LogonId": "0x3e7",
                  "TerminalSessionId": 0, "IntegrityLevel": p.integrity,
                  "Hashes": "SHA256=%s" % fake_hash("sha256", p.image).upper(),
                  "ParentProcessGuid": par.guid, "ParentProcessId": par.pid, "ParentImage": par.image,
                  "ParentCommandLine": par.cmdline, "ParentUser": par.user})
        self.sysmon.append(s)
        r = self.mde_base(a, st, when, "ProcessCreated")
        r.update({"FileName": base(p.image), "FolderPath": p.image, "SHA1": fake_hash("sha1", p.image),
                  "SHA256": fake_hash("sha256", p.image), "MD5": fake_hash("md5", p.image), "ProcessId": p.pid,
                  "ProcessCommandLine": p.cmdline, "ProcessIntegrityLevel": p.integrity,
                  "ProcessCreationTime": iso_z(when), "AccountDomain": d, "AccountName": n,
                  "AccountSid": "S-1-5-82-0000000000-0000000000" if d.upper() == "IIS APPPOOL" else "S-1-5-18",
                  "LogonId": 999})
        r.update(self.mde_initiating(par))
        r["ReportId"] = self.rid()
        self.mde["DeviceProcessEvents"].append(r)
        f = self.falcon_base(st, "ProcessRollup2", when)
        f.update({"TargetProcessId": str(p.pid * 1000 + 7), "RawProcessId": str(p.pid),
                  "ParentProcessId": str(par.pid * 1000 + 7), "ImageFileName": falcon_image(p.image),
                  "CommandLine": p.cmdline, "ParentBaseFileName": base(par.image),
                  "GrandParentBaseFileName": base(gpar.image) if gpar else "",
                  "ParentCommandLine": par.cmdline, "UserName": n, "UserSid": r["AccountSid"],
                  "IntegrityLevel": {"System": "16384", "High": "12288", "Medium": "8192"}.get(p.integrity, "8192"),
                  "SHA256HashData": fake_hash("sha256", p.image), "MD5HashData": fake_hash("md5", p.image)})
        self.falcon.append(f)
        return {"pid": p.pid, "parent": base(par.image), "grandparent": base(gpar.image) if gpar else ""}

    def file_create(self, ev, a, st, when):
        p = st.lookup(ev.get("image"), when, user=ev.get("user"), cmdline=ev.get("image_cmdline"))
        path = ev["path"]
        s = self.sysmon_base(a, 11, when)
        s.update({"ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image, "TargetFilename": path,
                  "CreationUtcTime": sysmon_time(when), "User": p.user})
        self.sysmon.append(s)
        r = self.mde_base(a, st, when, ev.get("action", "FileCreated"))
        r.update({"FileName": base(path), "FolderPath": path, "SHA1": fake_hash("sha1", path),
                  "SHA256": fake_hash("sha256", path), "MD5": fake_hash("md5", path),
                  "FileSize": int(ev.get("size", 1024)), "FileOriginUrl": ev.get("origin_url", ""),
                  "RequestAccountName": "", "RequestProtocol": "Local"})
        r.update(self.mde_initiating(p))
        r["ReportId"] = self.rid()
        self.mde["DeviceFileEvents"].append(r)
        ext = os.path.splitext(path)[1].lower()
        if ext in (".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cshtml"):
            name = "WebScriptFileWritten"
        elif ext in (".ps1", ".bat", ".cmd", ".vbs", ".js", ".vb", ".cs", ".psm1"):
            name = "NewScriptWritten"
        elif ext in (".exe", ".dll", ".sys"):
            name = "NewExecutableWritten"
        else:
            name = "GenericFileWritten"
        f = self.falcon_base(st, name, when)
        f.update({"TargetFileName": "\\Device\\HarddiskVolume3" + path[2:] if ":" in path else path,
                  "FileName": base(path), "FilePath": path.rsplit("\\", 1)[0] + "\\",
                  "ContextProcessId": str(p.pid * 1000 + 7), "ContextBaseFileName": base(p.image),
                  "ContextImageFileName": falcon_image(p.image), "Size": str(ev.get("size", 1024)),
                  "SHA256HashData": fake_hash("sha256", path)})
        self.falcon.append(f)
        return {"pid": p.pid, "image": base(p.image)}

    def network_conn(self, ev, a, st, when):
        direction = ev.get("direction", "outbound")
        p = st.lookup(ev.get("image", "System"), when, user=ev.get("user"))
        hip = a["ip"]
        if direction == "outbound":
            lip, lport, rip, rport = hip, ev.get("src_port") or self.sport(), ev["dst"], int(ev.get("dst_port", 443))
        else:
            lip, lport, rip, rport = hip, int(ev.get("dst_port", 443)), ev["src"], ev.get("src_port") or self.sport()
        action = ev.get("action", "allow")
        s = self.sysmon_base(a, 3, when)
        s.update({"ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image, "User": p.user,
                  "Protocol": ev.get("proto", "tcp"), "Initiated": "true" if direction == "outbound" else "false",
                  "SourceIsIpv6": "true" if ":" in (lip if direction == "outbound" else rip) else "false",
                  "SourceIp": lip if direction == "outbound" else rip,
                  "SourcePort": lport if direction == "outbound" else rport,
                  "DestinationIsIpv6": "true" if ":" in (rip if direction == "outbound" else lip) else "false",
                  "DestinationIp": rip if direction == "outbound" else lip,
                  "DestinationHostname": ev.get("remote_host", "-") if direction == "outbound" else "-",
                  "DestinationPort": rport if direction == "outbound" else lport})
        if action == "allow" or direction == "inbound":
            self.sysmon.append(s)
        r = self.mde_base(a, st, when, {"outbound": "ConnectionSuccess" if action == "allow" else "ConnectionFailed",
                                        "inbound": "InboundConnectionAccepted"}[direction])
        r.update({"RemoteIP": rip, "RemotePort": int(rport), "RemoteUrl": ev.get("remote_host", ""),
                  "LocalIP": lip, "LocalPort": int(lport), "Protocol": {"tcp": "Tcp", "udp": "Udp", "icmp": "Icmp"}.get(
                      ev.get("proto", "tcp"), "Tcp"), "LocalIPType": "Private",
                  # 2026-12-13: a destination in the lab's internal range is Private (east-west traffic from the server)
                  "RemoteIPType": ev.get("remote_ip_type", "Private" if str(rip).startswith("192.0.2.") else "Public")})
        r.update(self.mde_initiating(p))
        r["ReportId"] = self.rid()
        self.mde["DeviceNetworkEvents"].append(r)
        f = self.falcon_base(st, "NetworkConnectIP4" if direction == "outbound" else "NetworkReceiveAcceptIP4", when)
        if ":" in rip:
            f["event_simpleName"] = f["event_simpleName"].replace("IP4", "IP6")
        f.update({"RemoteAddressIP4" if ":" not in rip else "RemoteAddressIP6": rip, "RemotePort": str(rport),
                  "LocalAddressIP4": lip, "LocalPort": str(lport),
                  "Protocol": {"tcp": "6", "udp": "17", "icmp": "1"}.get(ev.get("proto", "tcp"), "6"),
                  "ContextProcessId": str(p.pid * 1000 + 7), "ContextBaseFileName": base(p.image),
                  "ConnectionDirection": "0" if direction == "outbound" else "1"})
        self.falcon.append(f)
        self.fw.append({"when": when, "src": lip if direction == "outbound" else rip,
                        "sport": lport if direction == "outbound" else rport,
                        "dst": rip if direction == "outbound" else lip,
                        "dport": rport if direction == "outbound" else lport, "proto": ev.get("proto", "tcp"),
                        "action": action, "app": ev.get("app") or default_app(rport if direction == "outbound"
                                                                              else lport),
                        "hostname": ev.get("remote_host", "") if direction == "outbound" else "",
                        "sent": int(ev.get("bytes_out", 900)), "rcvd": int(ev.get("bytes_in", 4200)),
                        "duration": int(ev.get("duration", 1)), "direction": direction})
        return {"pid": p.pid}

    def web_request(self, ev, a, st, when):
        sport = ev.get("src_port") or self.sport()
        dport = int(ev.get("dst_port", 443))
        headers = ev.get("headers") or {}
        uri = ev.get("uri", "/")
        query = ev.get("query", "")
        row = {"date": when.strftime("%Y-%m-%d"), "time": when.strftime("%H:%M:%S"), "s-ip": a["ip"],
               "cs-method": ev.get("method", "GET"), "cs-uri-stem": uri, "cs-uri-query": query,
               "s-port": dport, "cs-username": ev.get("username", ""), "c-ip": ev["src"],
               "cs(User-Agent)": ev.get("ua", ""), "cs(Referer)": ev.get("referer", ""),
               # review 5: host_header = a client-chosen Host header (cs-host), e.g. a name not in the inventory
               "cs-host": ev.get("host_header") or a.get("site") or a["host"], "sc-status": int(ev.get("status", 200)),
               "sc-substatus": int(ev.get("substatus", 0)), "sc-win32-status": int(ev.get("win32", 0)),
               "sc-bytes": int(ev.get("bytes", 1200)), "cs-bytes": int(ev.get("cs_bytes", 420 + len(uri) + len(query))),
               "time-taken": int(ev.get("time_taken", 15)), "_headers": headers, "_when": when}
        # 2026-12-13 (review 9, host identity): the raw IIS log folder = the name the log source reports
        # (`iis_source`, e.g. a short name shared by two servers), default the lab host key
        self.iis.setdefault(a.get("iis_source") or a["host"], []).append(row)
        self.iis_asset[a.get("iis_source") or a["host"]] = a
        # the web server's EDR sees an accepted inbound connection (http.sys -> System); one per request
        self.network_conn({"direction": "inbound", "src": ev["src"], "src_port": sport, "dst_port": dport,
                           "image": "System", "action": "allow", "app": ev.get("app"),
                           "bytes_out": row["sc-bytes"], "bytes_in": row["cs-bytes"]}, a, st, when)
        return {}

    def dns(self, ev, a, st, when):
        p = st.lookup(ev.get("image"), when, user=ev.get("user"))
        s = self.sysmon_base(a, 22, when)
        s.update({"ProcessGuid": p.guid, "ProcessId": p.pid, "Image": p.image, "User": p.user,
                  "QueryName": ev["query"], "QueryStatus": ev.get("status", "0"),
                  "QueryResults": ev.get("answer", "") and "::ffff:%s;" % ev["answer"] if ev.get("answer") else ""})
        self.sysmon.append(s)
        r = self.mde_base(a, st, when, "DnsQueryResponse")
        r.update({"FileName": "", "FolderPath": "", "RemoteIP": ev.get("resolver", "192.0.2.53"), "RemotePort": 53,
                  "AdditionalFields": json.dumps({"DnsQueryString": ev["query"], "DnsQueryResult": [
                      {"DnsQueryType": "A", "Answer": ev.get("answer", "")}]})})
        r.update(self.mde_initiating(p))
        r["ReportId"] = self.rid()
        self.mde["DeviceEvents"].append(r)
        f = self.falcon_base(st, "DnsRequest", when)
        f.update({"DomainName": ev["query"], "RequestType": "1", "ContextProcessId": str(p.pid * 1000 + 7),
                  "ContextBaseFileName": base(p.image), "IP4Records": ev.get("answer", "")})
        self.falcon.append(f)
        return {}

    def av_detection(self, ev, a, st, when):
        p = st.lookup(ev.get("image", "w3wp.exe"), when)
        path = ev["path"]
        threat = ev["threat"]
        act = ev.get("action", "quarantine")
        self.windef.append({"EventID": 1116, "Channel": "Microsoft-Windows-Windows Defender/Operational",
                            "Computer": a["host"], "UtcTime": sysmon_time(when), "Threat Name": threat,
                            "Severity Name": ev.get("severity", "Severe"), "Category Name": ev.get("category",
                                                                                                   "Exploit"),
                            "Path": "file:_" + path, "Detection Origin Name": "Local machine",
                            "Process Name": p.image, "Detection User": p.user,
                            "Action Name": "Not Applicable"})
        self.windef.append({"EventID": 1117, "Channel": "Microsoft-Windows-Windows Defender/Operational",
                            "Computer": a["host"], "UtcTime": sysmon_time(when + dt.timedelta(seconds=1)),
                            "Threat Name": threat, "Path": "file:_" + path, "Process Name": p.image,
                            "Action Name": {"quarantine": "Quarantine", "block": "Block", "remove": "Remove"}.get(
                                act, act)})
        r = self.mde_base(a, st, when, "AntivirusDetection")
        r.update({"FileName": base(path), "FolderPath": path, "SHA1": fake_hash("sha1", path),
                  "SHA256": fake_hash("sha256", path),
                  "AdditionalFields": json.dumps({"ThreatName": threat, "WasRemediated": act in ("quarantine",
                                                                                                "block", "remove"),
                                                  "WasExecutingWhileDetected": False, "Action": act,
                                                  "ReportSource": "Antivirus", "Category": ev.get("category",
                                                                                                  "Exploit")})})
        r.update(self.mde_initiating(p))
        r["ReportId"] = self.rid()
        self.mde["DeviceEvents"].append(r)
        alert_id = "da%s_%d" % (fake_hash("md5", threat + path)[:24], int(when.timestamp()))
        title = ev.get("alert_title", "'%s' %s was prevented" % (threat.split(":")[-1].split("/")[-1],
                                                                 ev.get("category", "exploit").lower()))
        for role, ent in (("Impacted", "Machine"), ("Related", "File"), ("Related", "Process")):
            ae = {"Timestamp": iso_z(when + dt.timedelta(seconds=15)),
                  "TimeGenerated": iso_z(when + dt.timedelta(seconds=15)), "AlertId": alert_id, "Title": title,
                  "Categories": json.dumps([ev.get("category", "Exploit")]), "AttackTechniques": "",
                  "ServiceSource": "Microsoft Defender for Endpoint", "DetectionSource": "Antivirus",
                  "EntityType": ent, "EvidenceRole": role, "EvidenceDirection": "", "Severity":
                  ev.get("alert_severity", "Medium"), "DeviceId": st.device_id,
                  "DeviceName": self.mde_base(a, st, when, "")["DeviceName"],
                  "FileName": base(path) if ent == "File" else (base(p.image) if ent == "Process" else ""),
                  "FolderPath": path if ent == "File" else (p.image if ent == "Process" else ""),
                  "SHA1": fake_hash("sha1", path) if ent == "File" else "",
                  "SHA256": fake_hash("sha256", path) if ent == "File" else "",
                  "ProcessCommandLine": p.cmdline if ent == "Process" else "", "RemoteIP": "", "RemoteUrl": "",
                  "AccountName": split_user(p.user)[1] if ent == "Process" else "",
                  "AdditionalFields": json.dumps({"ThreatName": threat})}
            self.mde["AlertEvidence"].append(ae)
        f = self.falcon_base(st, "DetectionSummaryEvent", when)
        f.update({"DetectName": threat, "Tactic": "Execution", "Technique": ev.get("category", "Exploit"),
                  "FileName": base(path), "FilePath": path, "ParentImageFileName": falcon_image(p.image),
                  "PatternDispositionDescription": "Prevention, file quarantined" if act == "quarantine" else act,
                  "Severity": "4", "_approximation": "Falcon would raise its own detection, not Defender's AV verdict"})
        self.falcon.append(f)
        return {}

    def driver_load(self, ev, a, st, when):
        path = ev["path"]
        s = self.sysmon_base(a, 6, when)
        s.update({"ImageLoaded": path, "Hashes": "SHA256=%s" % fake_hash("sha256", path).upper(),
                  "Signed": "true" if ev.get("signed") else "false", "Signature": ev.get("signer", ""),
                  "SignatureStatus": "Valid" if ev.get("signed") else "Unavailable"})
        self.sysmon.append(s)
        r = self.mde_base(a, st, when, "DriverLoad")
        p = st.lookup(ev.get("image", "System"), when)
        r.update({"FileName": base(path), "FolderPath": path, "SHA1": fake_hash("sha1", path),
                  "SHA256": fake_hash("sha256", path), "AdditionalFields": json.dumps({"Signer": ev.get("signer", ""),
                                                                                     "Signed": bool(ev.get("signed"))})})
        r.update(self.mde_initiating(p))
        r["ReportId"] = self.rid()
        self.mde["DeviceEvents"].append(r)
        f = self.falcon_base(st, "DriverLoad", when)
        f.update({"ImageFileName": falcon_image(path), "SHA256HashData": fake_hash("sha256", path),
                  "CertificateIssuer": ev.get("signer", "")})
        self.falcon.append(f)
        return {}

    def script_block(self, ev, a, st, when):
        """PowerShell script-block logging (Microsoft-Windows-PowerShell/Operational 4104) for an already-running
        powershell process (looked up like file_create), plus the Falcon script-content telemetry that LogScale 03b
        reads (ScriptControlScanTelemetry; ContextProcessId links it to the ProcessRollup2 TargetProcessId).
        review 2: gives the Sigma ps_script category lab input."""
        p = st.lookup(ev.get("image", "powershell.exe"), when, user=ev.get("user"), cmdline=ev.get("image_cmdline"))
        text = ev["script"]
        self.pwsh.append({"EventID": 4104, "Channel": "Microsoft-Windows-PowerShell/Operational",
                          "Provider_Name": "Microsoft-Windows-PowerShell", "Computer": a.get("fqdn") or a["host"] + "." +
                          self.sc.get("domain", "corp.example.org"), "UtcTime": sysmon_time(when),
                          "MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": text,
                          "ScriptBlockId": str(uuid.UUID(int=self.rng.getrandbits(128), version=4)),
                          "Path": ev.get("script_path", ""), "ProcessId": p.pid,
                          "_lineage_note": "4104 carries no parent: lineage needs a join on ProcessId"})
        f = self.falcon_base(st, "ScriptControlScanTelemetry", when)
        f.update({"ScriptContent": text, "ScriptContentName": ev.get("script_path", ""),
                  "ContextProcessId": str(p.pid * 1000 + 7), "FileName": base(p.image),
                  "_approximation": "Falcon script-content event name/fields are [ASSUMPTION]"})
        self.falcon.append(f)
        return {"pid": p.pid}

    def service_install(self, ev, a, st, when):
        p = st.lookup(ev.get("image", "services.exe"), when)
        self.winsys.append({"EventID": 7045, "Channel": "System", "Provider_Name": "Service Control Manager",
                            "Computer": a["host"], "UtcTime": sysmon_time(when), "ServiceName": ev["name"],
                            "ImagePath": ev["path"], "ServiceType": "user mode service",
                            "StartType": ev.get("start", "auto start"), "AccountName": "LocalSystem"})
        r = self.mde_base(a, st, when, "ServiceInstalled")
        r.update({"FileName": base(ev["path"].strip('"').split(" ")[0]), "FolderPath": ev["path"],
                  "AdditionalFields": json.dumps({"ServiceName": ev["name"], "ServiceStartType": ev.get("start", "2"),
                                                  "ServiceType": "16", "ServiceAccount": "LocalSystem"})})
        r.update(self.mde_initiating(p))
        r["ReportId"] = self.rid()
        self.mde["DeviceEvents"].append(r)
        f = self.falcon_base(st, "ServiceStarted", when)
        f.update({"ServiceDisplayName": ev["name"], "ImageFileName": falcon_image(ev["path"].strip('"')),
                  "_approximation": "Falcon has no single 'service installed' event; ServiceStarted used"})
        self.falcon.append(f)
        return {}

    def auth_failure(self, ev, a, st, when):
        """2026-12-13 (NETRECON identity form): one failed authentication attempted FROM host `a` (the source, e.g. the
        compromised web server) against the domain controller `target` (a scenario asset). Rendered where each platform
        sees it: Windows Security 4625 (NTLM) / 4771 (Kerberos pre-auth) on the DC (windows_security.jsonl, Sentinel
        SecurityEvent), Defender for Identity IdentityLogonEvents (DeviceName = the SOURCE host), Falcon UserLogonFailed2
        on the DC with RemoteAddressIP4 = the source."""
        dc = self.assets[ev["target"]]
        dst = self.state[ev["target"]]
        dom = self.sc.get("domain", "corp.example.org")
        dc_fqdn = dc.get("fqdn") or (dc["host"] + "." + dom)
        src_fqdn = a.get("fqdn") or (a["host"] + "." + dom)
        acct = ev["account"]
        kerb = ev.get("proto", "ntlm") == "kerberos"
        eid = 4771 if kerb else 4625
        row = {"EventID": eid, "Channel": "Security", "Provider_Name": "Microsoft-Windows-Security-Auditing",
               "Computer": dc_fqdn, "UtcTime": sysmon_time(when), "TargetUserName": acct,
               "TargetDomainName": dom.split(".")[0].upper(),
               "IpAddress": ("::ffff:" + a["ip"]) if kerb else a["ip"],
               "WorkstationName": "" if kerb else a["host"].upper(), "LogonType": "" if kerb else 3,
               "Status": "0x18" if kerb else "0xc000006d", "SubStatus": "" if kerb else "0xc000006a",
               "AuthenticationPackageName": "" if kerb else "NTLM"}
        self.winsec.append(row)
        se = dict(row)
        se.pop("UtcTime")
        se.update({"TimeGenerated": iso_z(when), "Account": "%s\\%s" % (row["TargetDomainName"], acct),
                   "Activity": "%d - %s" % (eid, "A Kerberos authentication ticket request failed." if kerb
                                            else "An account failed to log on.")})
        self.secevent.append(se)
        self.mde["IdentityLogonEvents"].append({
            "Timestamp": iso_z(when), "TimeGenerated": iso_z(when), "ActionType": "LogonFailed",
            "Application": "Active Directory", "LogonType": "Resource access" if not kerb else "Credentials validation",
            "Protocol": "Kerberos" if kerb else "Ntlm", "FailureReason": "WrongPassword", "AccountName": acct,
            "AccountDomain": dom, "AccountUpn": "%s@%s" % (acct, dom), "DeviceName": src_fqdn, "IPAddress": a["ip"],
            "DestinationDeviceName": dc_fqdn, "DestinationIPAddress": dc["ip"], "ReportId": self.rid()})
        f = self.falcon_base(dst, "UserLogonFailed2", when)
        f.update({"UserName": acct, "LogonDomain": dom.split(".")[0].upper(), "LogonType": "3",
                  "RemoteAddressIP4": a["ip"], "AuthenticationPackage": "Kerberos" if kerb else "NTLM",
                  "SubStatus": "" if kerb else "3221225578",
                  "_approximation": "Falcon UserLogonFailed2 field set [ASSUMPTION]"})
        self.falcon.append(f)
        return {"source": a["host"], "target": dc["host"]}

    def run(self):
        for ev in self.events:
            a = self.assets[ev["host"]]
            st = self.state[ev["host"]]
            when = self.start + dt.timedelta(seconds=ev["t"])
            info = getattr(self, ev["type"])(ev, a, st, when)
            tl = {k: v for k, v in ev.items() if not k.startswith("_")}
            tl["utc"] = iso_z(when, 3)
            tl.update({"_" + k: v for k, v in (info or {}).items()})
            self.timeline.append(tl)
        for h, a in self.assets.items():
            st = self.state[h]
            cls = asset_classes(a)
            self.mde["DeviceInfo"].append({
                "Timestamp": iso_z(self.start), "TimeGenerated": iso_z(self.start), "DeviceId": st.device_id,
                "DeviceName": self.mde_base(a, st, self.start, "")["DeviceName"],
                "OSPlatform": a.get("os", "WindowsServer2019"),
                "DeviceType": "Workstation" if a.get("role") == "workstation" else "Server",
                "DeviceCategory": "Endpoint",
                # class 'untagged' = in no inventory / group / tag (response treats it as B; AIA-11o does not)
                # review 2: a host in two classes lands in the top-ranked AIA-Conflict group (no isolation)
                "MachineGroup": "" if not cls else ("AIA-Conflict" if len(cls) > 1 else "AIA-Class" + cls[0]),
                "PublicIP": a.get("public_ip", ""), "OnboardingStatus": "Onboarded",
                "DeviceManualTags": json.dumps(["AIA-Class" + c for c in cls]), "AssetValue": {
                    "A": "High", "B": "High", "C": "Normal", "D": "Low", "E": "Low"}.get(
                    min(cls) if cls else "B", "")})


def default_app(port):
    return {80: "web-browsing", 443: "ssl", 53: "dns", 445: "ms-ds-smb", 22: "ssh"}.get(int(port), "unknown-tcp")


# ----------------------------------------------------------------------------------------------------------------
# Writers
# ----------------------------------------------------------------------------------------------------------------
IIS_FIELDS = ["date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port", "cs-username", "c-ip",
              "cs(User-Agent)", "cs(Referer)", "cs-host", "sc-status", "sc-substatus", "sc-win32-status", "sc-bytes",
              "cs-bytes", "time-taken"]


def write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False, sort_keys=False) + "\n")


def write_iis(outdir, sc, r):
    logged = sc.get("iis_logged_headers")   # None = log every non-standard header the scenario uses
    files = []
    for host, rows in r.iis.items():
        custom = []
        for row in rows:
            for h in row["_headers"]:
                if h.lower() in STD_HEADERS:
                    continue
                if logged is not None and h not in logged:
                    continue
                if h not in custom:
                    custom.append(h)
        fields = IIS_FIELDS + ["cs(%s)" % h for h in custom]
        by_day = {}
        for row in sorted(rows, key=lambda x: x["_when"]):
            by_day.setdefault(row["_when"].strftime("%y%m%d"), []).append(row)
        for day, drows in by_day.items():
            p = os.path.join(outdir, "iis", host, "u_ex%s.log" % day)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n")
                fh.write("#Date: %s 00:00:00\r\n" % drows[0]["_when"].strftime("%Y-%m-%d"))
                fh.write("#Fields: %s\r\n" % " ".join(fields))
                for row in drows:
                    vals = [w3c(row[f]) for f in IIS_FIELDS]
                    hl = {k.lower(): v for k, v in row["_headers"].items()}
                    vals += [w3c(hl.get(h.lower())) for h in custom]
                    fh.write(" ".join(vals) + "\r\n")
            files.append(p)
    # Sentinel W3CIISLog rows (the AMA IIS table has no custom-header columns)
    rows = []
    for host, hrows in r.iis.items():
        a = r.iis_asset[host]
        for row in hrows:
            rows.append({"TimeGenerated": iso_z(row["_when"]), "Computer": a.get("fqdn") or (host + "." + sc.get(
                             "domain", "corp.example.org")),
                         "sSiteName": "W3SVC1", "sComputerName": (a.get("fqdn") or host).split(".")[0].upper(),
                         "sIP": row["s-ip"],
                         "csMethod": row["cs-method"], "csUriStem": row["cs-uri-stem"],
                         "csUriQuery": row["cs-uri-query"] or "-", "sPort": row["s-port"],
                         "csUserName": row["cs-username"] or "-", "cIP": row["c-ip"],
                         "csUserAgent": w3c(row["cs(User-Agent)"]), "csReferer": w3c(row["cs(Referer)"]),
                         "csHost": row["cs-host"], "scStatus": str(row["sc-status"]),
                         "scSubStatus": str(row["sc-substatus"]), "scWin32Status": str(row["sc-win32-status"]),
                         "scBytes": row["sc-bytes"], "csBytes": row["cs-bytes"], "TimeTaken": row["time-taken"],
                         "Type": "W3CIISLog"})
    rows.sort(key=lambda x: x["TimeGenerated"])
    write_jsonl(os.path.join(outdir, "sentinel", "W3CIISLog.jsonl"), rows)
    return files


PAN_COLS = ["Receive Time", "Serial #", "Type", "Threat/Content Type", "Generate Time", "Source address",
            "Destination address", "NAT Source IP", "NAT Destination IP", "Rule", "Source User", "Application",
            "Virtual System", "Source Zone", "Destination Zone", "Inbound Interface", "Outbound Interface",
            "Session ID", "Repeat Count", "Source Port", "Destination Port", "Protocol", "Action", "Bytes",
            "Bytes Sent", "Bytes Received", "Packets", "Start Time", "Elapsed Time (sec)", "Category",
            "Session End Reason"]
FGT_COLS = ["date", "time", "devname", "devid", "logid", "type", "subtype", "level", "vd", "eventtime", "tz",
            "srcip", "srcport", "srcintf", "dstip", "dstport", "dstintf", "sessionid", "proto", "action", "policyid",
            "service", "app", "appcat", "hostname", "url", "sentbyte", "rcvdbyte", "duration", "crlevel"]


def pan_action(a):
    return {"allow": "allow", "deny": "deny", "block": "deny", "drop": "drop", "reset": "reset-both"}.get(a, a)


def fgt_action(a):
    return {"allow": "accept", "deny": "deny", "block": "deny", "drop": "deny", "reset": "server-rst"}.get(a, a)


def write_fw(outdir, sc, r, rng):
    os.makedirs(os.path.join(outdir, "fw"), exist_ok=True)
    fw_tz_h = float(sc.get("fw_tz_offset_hours", 0))   # FW clock offset vs UTC (e.g. -8 for PST)
    rows = sorted(r.fw, key=lambda x: x["when"])
    sid = 400000 + rng.randrange(0, 100000)
    pan_p, fgt_p = os.path.join(outdir, "fw", "pan_traffic.csv"), os.path.join(outdir, "fw", "fortigate_traffic.csv")
    cef = []
    with open(pan_p, "w", encoding="utf-8", newline="") as ph, open(fgt_p, "w", encoding="utf-8", newline="") as fh:
        pw, fw = csv.writer(ph), csv.writer(fh)
        pw.writerow(PAN_COLS)
        fw.writerow(FGT_COLS)
        for x in rows:
            sid += rng.randrange(1, 40)
            local = x["when"] + dt.timedelta(hours=fw_tz_h)
            start = local - dt.timedelta(seconds=x["duration"])
            inbound = x["direction"] == "inbound"
            pw.writerow([local.strftime("%Y/%m/%d %H:%M:%S"), "0123456789AB", "TRAFFIC", "end",
                         local.strftime("%Y/%m/%d %H:%M:%S"), x["src"], x["dst"], "", "",
                         "inbound-web" if inbound else "server-egress", "", x["app"], "vsys1",
                         "untrust" if inbound else "dmz", "dmz" if inbound else "untrust",
                         "ethernet1/1" if inbound else "ethernet1/2", "ethernet1/2" if inbound else "ethernet1/1",
                         sid, 1, x["sport"], x["dport"], x["proto"], pan_action(x["action"]),
                         x["sent"] + x["rcvd"], x["sent"], x["rcvd"], 12, start.strftime("%Y/%m/%d %H:%M:%S"),
                         x["duration"], "any" if not x["hostname"] else "computer-and-internet-info",
                         "tcp-fin" if x["action"] == "allow" else "policy-deny"])
            tz = "%+03d00" % int(fw_tz_h)
            fw.writerow([local.strftime("%Y-%m-%d"), local.strftime("%H:%M:%S"), "FGT-EDGE-01", "FG100FTK00000000",
                         "0000000013", "traffic", "forward", "notice", "root",
                         str(int(x["when"].timestamp() * 1e9)), tz, x["src"], x["sport"],
                         "wan1" if inbound else "dmz", x["dst"], x["dport"], "dmz" if inbound else "wan1", sid,
                         6 if x["proto"] == "tcp" else 17, fgt_action(x["action"]), 12 if inbound else 21,
                         {80: "HTTP", 443: "HTTPS", 53: "DNS"}.get(int(x["dport"]), "tcp/%s" % x["dport"]),
                         x["app"], "Web.Client" if not inbound else "", x["hostname"],
                         ("/" if x["hostname"] else ""), x["sent"], x["rcvd"], x["duration"],
                         "high" if x["action"] != "allow" and not inbound else ""])
            cef.append({"TimeGenerated": iso_z(x["when"]), "DeviceVendor": "Palo Alto Networks",
                        "DeviceProduct": "PAN-OS", "Activity": "TRAFFIC", "DeviceAction": pan_action(x["action"]),
                        "SourceIP": x["src"], "SourcePort": x["sport"], "DestinationIP": x["dst"],
                        "DestinationPort": x["dport"], "Protocol": x["proto"], "ApplicationProtocol": x["app"],
                        "DestinationHostName": x["hostname"], "RequestURL": x["hostname"], "SentBytes": x["sent"],
                        "ReceivedBytes": x["rcvd"], "DeviceName": "PA-EDGE-01",
                        "CommunicationDirection": "Inbound" if inbound else "Outbound"})
    write_jsonl(os.path.join(outdir, "sentinel", "CommonSecurityLog.jsonl"), cef)
    return [pan_p, fgt_p]


def asset_classes(a):
    """Scenario asset class(es): 'untagged' -> [], a letter -> [letter], a list -> every membership (conflict)."""
    c = a.get("class", "B")
    if c == "untagged":
        return []
    return [str(x).upper() for x in (c if isinstance(c, list) else [c])]


def count_records(path):
    """Record count per generated file (review 2: the emulation framework validates it against the manifest):
    jsonl = lines, csv = data rows, IIS = request lines (non-#), json = 1."""
    if path.endswith(".jsonl"):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.strip())
    if path.endswith(".csv"):
        with open(path, encoding="utf-8", newline="") as fh:
            return max(0, sum(1 for _ in csv.reader(fh)) - 1)
    if path.endswith(".log"):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.strip() and not l.startswith("#"))
    if path.endswith(".txt"):
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.split("#")[0].strip())
    return 1


def write_fixtures(outdir, sc):
    d = os.path.join(outdir, "fixtures")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "assets.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        # 2026-12-13: Role = the inventory's declared role (scanner / management / dc: never a NETRECON source)
        # v0.1.2-test: Pilot = the optional AIA_AssetClass column (asset key `pilot: yes`; Sentinel pilot scoping)
        w.writerow(["Host", "IP", "Class", "Owner", "Role", "Pilot"])
        for a in sc["assets"]:
            # 'untagged' = not in the asset list at all; a list of classes = one row per membership (review 2:
            # duplicate / conflicting memberships are written as they would appear in a real inventory)
            pilot = "yes" if str(a.get("pilot", "")).strip().lower() in ("yes", "true") else ""
            for c in asset_classes(a):
                w.writerow([a.get("fqdn") or a["host"], a["ip"], c, "synthetic", a.get("inventory_role", ""), pilot])
                if a.get("site"):
                    # 2026-12-13 (design decision): a Role hosting server's site row carries the role too (the site IS that server)
                    srole = a.get("inventory_role", "") if role_is_hosting(a.get("inventory_role", "")) else ""
                    w.writerow([a["site"], "", c, "synthetic", srole, pilot])
        # v0.1.2-test: scenario key `inventory_rows` - extra inventory rows as written (e.g. an IP-only pilot row:
        # {ip, class, pilot}); a row without a Host is never a pilot row for the Sentinel rules
        for x in sc.get("inventory_rows") or []:
            w.writerow([x.get("host", ""), x.get("ip", ""), str(x.get("class", "B")).upper(), "synthetic", x.get("role", ""),
                        "yes" if str(x.get("pilot", "")).strip().lower() in ("yes", "true") else ""])
    with open(os.path.join(d, "ioc.txt"), "w", encoding="utf-8") as fh:
        fh.write("# synthetic TI list for this scenario (documentation ranges only)\n")
        for ip in sc.get("ioc") or []:
            fh.write("%s\n" % ip)
    with open(os.path.join(d, "allowlist.txt"), "w", encoding="utf-8") as fh:
        fh.write("# synthetic allowlist for this scenario\n")
        for ip in sc.get("allowlist") or []:
            fh.write("%s\n" % ip)
    with open(os.path.join(d, "java_appservers.txt"), "w", encoding="utf-8") as fh:
        # review 4: the district's VERIFIED app-server JVM image paths (Sigma %aia_java_appserver_images%)
        fh.write("# synthetic verified Java app-server JVM images for this scenario\n")
        for img in sc.get("java_appserver_images") or []:
            fh.write("%s\n" % img)
    with open(os.path.join(d, "placeholders.txt"), "w", encoding="utf-8") as fh:
        # 2026-12-13: the district's placeholder values for this scenario (scenario key `placeholders`): NAME<TAB>value.
        # Only the AIA-04a CMS-folder placeholders are modelled (Defender / Sentinel bounded KQL prefix, SentinelOne
        # starts_with, FortiEDR prefix wildcard); every other placeholder stays unset (matches nothing).
        fh.write("# synthetic placeholder values for this scenario (NAME<TAB>value)\n")
        for k, v in sorted((sc.get("placeholders") or {}).items()):
            if k not in PLACEHOLDERS_MODELLED:
                raise SystemExit("%s: placeholder %s is not modelled by the lab (allowed: %s)" % (
                    sc["id"], k, ", ".join(PLACEHOLDERS_MODELLED)))
            if "\t" in str(v) or "\n" in str(v) or not str(v).strip():
                raise SystemExit("%s: placeholder %s needs a one-line, non-empty value" % (sc["id"], k))
            fh.write("%s\t%s\n" % (k, v))
    with open(os.path.join(d, "config.csv"), "w", encoding="utf-8", newline="") as fh:
        # v0.1.2-test: the Sentinel AIA_Config watchlist rows (Key,Value; a key may repeat) from the scenario key `config`
        # ({Key: value or [values]}; an empty string is written as an empty Value row). Defaults (CONFIG_DEFAULTS) apply
        # to every key the scenario does not set: InternalNet = the lab's internal range 192.0.2.0/24, which the
        # Defender / firewall emulations model as the filled __AIA_INTERNAL_NET_n__ placeholder.
        w = csv.writer(fh)
        w.writerow(["Key", "Value"])
        cfg = dict(CONFIG_DEFAULTS)
        for k, v in (sc.get("config") or {}).items():
            if k not in CONFIG_KEYS:
                raise SystemExit("%s: config key %s is not an AIA_Config key the lab models (allowed: %s)" % (
                    sc["id"], k, ", ".join(CONFIG_KEYS)))
            cfg[k] = v if isinstance(v, list) else [v]
        for k in CONFIG_KEYS:
            for v in cfg.get(k) or []:
                if "\n" in str(v):
                    raise SystemExit("%s: config %s value needs one line" % (sc["id"], k))
                w.writerow([k, "" if v is None else str(v)])


CONFIG_KEYS = ("WebRoot", "CmsExclude", "DeployTool", "DeployFolder", "InternalNet")
CONFIG_DEFAULTS = {"InternalNet": ["192.0.2.0/24"]}
PLACEHOLDERS_MODELLED = ("__AIA_EXCLUDE_CMS_FOLDER_1__", "__AIA_EXCLUDE_CMS_FOLDER_2__")


DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:")


def check_safe(sc, events):
    """Refuse to render a scenario with an address outside the documentation / test ranges."""
    ipre = re.compile(r"(?<![\w./])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\w.])")
    bad = set()
    blob = json.dumps({"assets": sc["assets"], "events": events, "ioc": sc.get("ioc"), "allow": sc.get("allowlist"),
                       "actors": sc.get("actors")}, ensure_ascii=False)
    for m in ipre.finditer(blob):
        ip = m.group(1)
        if ip.startswith(DOC_NETS) or ip.startswith(("0.", "127.")) or ip == "255.255.255.255":
            continue
        try:    # review 3: non-routable special ranges (reserved 240/4, multicast, link-local, CGNAT) are safe
            import ipaddress
            a = ipaddress.ip_address(ip)
            if a.is_reserved or a.is_multicast or a.is_link_local or a in ipaddress.ip_network("100.64.0.0/10"):
                continue
        except ValueError:
            pass
        bad.add(ip)
    if bad:
        raise ValueError("%s: non-documentation IPv4 addresses present: %s" % (sc["id"], ", ".join(sorted(bad))))


def render(sc, outroot, start):
    events, rng = expand(sc)
    check_safe(sc, events)
    outdir = os.path.join(outroot, sc["id"])
    if os.path.isdir(outdir):
        shutil.rmtree(outdir)
    os.makedirs(outdir)
    st = start + dt.timedelta(seconds=float(sc.get("start_offset_s", 0)))
    r = Renderer(sc, events, rng, st)
    r.run()
    files = []
    p = os.path.join(outdir, "timeline.json")
    with open(p, "w", encoding="utf-8") as fh:
        json.dump({"id": sc["id"], "kind": sc["kind"], "start_utc": iso_z(st, 3), "events": r.timeline}, fh,
                  indent=1, ensure_ascii=False)
    files.append(p)
    for name, rows in (("sysmon.jsonl", r.sysmon), ("powershell.jsonl", r.pwsh), ("windows_defender.jsonl", r.windef),
                       ("windows_system.jsonl", r.winsys), ("windows_security.jsonl", r.winsec), ("falcon.jsonl", r.falcon)):
        p = os.path.join(outdir, name)
        write_jsonl(p, sorted(rows, key=lambda x: x.get("UtcTime") or x.get("timestamp")) if name != "falcon.jsonl"
                    else sorted(rows, key=lambda x: int(x["timestamp"])))
        files.append(p)
    for table, rows in r.mde.items():
        p = os.path.join(outdir, "defender", table + ".jsonl")
        write_jsonl(p, sorted(rows, key=lambda x: x["Timestamp"]))
        files.append(p)
    files += write_iis(outdir, sc, r)
    files.append(os.path.join(outdir, "sentinel", "W3CIISLog.jsonl"))
    files += write_fw(outdir, sc, r, rng)
    files.append(os.path.join(outdir, "sentinel", "CommonSecurityLog.jsonl"))
    p = os.path.join(outdir, "sentinel", "SecurityEvent.jsonl")
    write_jsonl(p, sorted(r.secevent, key=lambda x: x["TimeGenerated"]))
    files.append(p)
    write_fixtures(outdir, sc)
    for f in ("assets.csv", "ioc.txt", "allowlist.txt", "java_appservers.txt", "placeholders.txt", "config.csv"):
        files.append(os.path.join(outdir, "fixtures", f))
    man = {"id": sc["id"], "kind": sc["kind"], "seed": sc.get("seed", 0), "start_utc": iso_z(st, 3),
           "end_utc": iso_z(st + dt.timedelta(seconds=events[-1]["t"]), 3) if events else None,
           "events": len(events), "generator": "generate.py", "synthetic": True,
           "files": {os.path.relpath(f, outdir): hashlib.sha256(open(f, "rb").read()).hexdigest()
                     for f in sorted(set(files))},
           "records": {os.path.relpath(f, outdir): count_records(f) for f in sorted(set(files))}}
    with open(os.path.join(outdir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(man, fh, indent=1)
    return man


def scenario_paths(sdir, only=None):
    out = []
    for fn in sorted(os.listdir(sdir)):
        if fn.endswith((".yaml", ".yml")) and not fn.startswith("_"):
            sid = os.path.splitext(fn)[0]
            if not only or sid in only:
                out.append(os.path.join(sdir, fn))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--start", default=DEFAULT_START, help="UTC start time (default %s)" % DEFAULT_START)
    ap.add_argument("--scenarios", default=os.path.join(HERE, "scenarios"))
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    ap.add_argument("--only", nargs="*", help="scenario ids")
    ap.add_argument("--check", action="store_true", help="parse and expand only; write nothing")
    ap.add_argument("--quiet", action="store_true")
    o = ap.parse_args(argv)
    start = dt.datetime.fromisoformat(o.start.replace("Z", "+00:00")).astimezone(UTC)
    paths = scenario_paths(o.scenarios, o.only)
    if not paths:
        print("no scenarios found in %s" % o.scenarios, file=sys.stderr)
        return 2
    rc = 0
    for p in paths:
        try:
            sc = load_scenario(p)
            if o.check:
                ev, _ = expand(sc)
                check_safe(sc, ev)
                print("OK   %-40s %-6s %4d events" % (sc["id"], sc["kind"], len(ev)))
                continue
            man = render(sc, o.out, start)
            if not o.quiet:
                print("OK   %-40s %-6s %4d events  %s .. %s  %d files" % (
                    sc["id"], sc["kind"], man["events"], man["start_utc"], man["end_utc"], len(man["files"])))
        except Exception as e:  # report every bad scenario, keep going
            rc = 1
            print("FAIL %s: %s: %s" % (os.path.basename(p), type(e).__name__, e), file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
