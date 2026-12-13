"""FortiSIEM rule "AIA-12 Medium: internal server talks to LLM APIs / resellers" (### AIA-12): ((FortiGate
traffic|webfilter|dns AND destName|infoURL LLMDOMAIN) OR (Win-Sysmon-22-DNS-Query AND destName LLMDOMAIN)) AND
srcIpAddr IN Group:AIA-Servers (class A-D IPs); COUNT >= 1 / srcIpAddr; 3600 s. (Sysmon 22 srcIpAddr = the host's IP
from the assets fixture: FortiSIEM fills it from the reporting device.)
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402

PLATFORM = "fortisiem"
AIA = "AIA-12"
CONFIDENCE = "Medium"
VIA = ["fw", "edr"]
TABLES = ["fw_fortigate", "sysmon:22"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-12)"
RULES = ["AIA-12"]
ET = r'^FortiGate-(traffic|webfilter|dns)'
RULE_TEXT = [F.LLMDOMAIN, ET]
# review 6: these literals live in the file's shared definitions section (paste-in regexes), referenced from the
# rule body by name; every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0,)]


def detect(tables, ctx):
    servers = ctx.server_ips()
    hits = [e for e in F.events(tables, ctx) if ((re.search(ET, e["eventType"]) and (F.m(F.LLMDOMAIN, e.get("destName")) or
            F.m(F.LLMDOMAIN, e.get("infoURL")))) or (e["eventType"] == "Win-Sysmon-22-DNS-Query" and F.m(F.LLMDOMAIN, e.get("destName"))))
            and e.get("srcIpAddr") in servers]
    return [F.alert("AIA-12 Medium: internal server talks to LLM APIs", g, ctx, "%s -> %s" % (g[0]["srcIpAddr"], g[0].get("destName")),
                    host=g[0].get("hostName") or F.host_key(next((h for h, ip in ctx.host_ip.items() if ip == g[0]["srcIpAddr"]), "")))
            for g in F.group(hits, lambda e: e["srcIpAddr"]).values()]
