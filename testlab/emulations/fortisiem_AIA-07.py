"""FortiSIEM rules AIA-07a / 07c / 07b (fortinet/fortisiem/aia_rules_fortisiem.md, ### AIA-07), all <NOT_ALLOW>:
07a IIS (uriStem|uriQuery EXPLOIT): COUNT >= 5 / srcIpAddr within 15 s ("mean gap <= 3 s" stand-in for the median)
07c IIS uriStem BUILD (full WinSxS...aspnet_webadmin..._4.0.<build>_ shape): COUNT(DISTINCT aspnetBuild) >= 3 / srcIpAddr, 300 s
07d IIS uriQuery BUILD: COUNT(DISTINCT aspnetBuild) >= 3 / srcIpAddr, 300 s (review 1; round 5: distinct EXTRACTED build
identifiers - the parser attribute aspnetBuild = capture of _4.0.(<build>)_ - not distinct strings)
07b FortiGate IPS NemesIIS / AIA.Exploit signatures: COUNT >= 5 within 15 s (no IPS events in the lab)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortisiem as F  # noqa: E402
import re  # noqa: E402

ASPNETBUILD = r"_4\.0\.(\d{4,5}\.\d{1,4})_"     # the IIS parser's aspnetBuild capture (aia_rules_fortisiem.md, 07c / 07d)


def aspnet_build(v):
    m = re.search(ASPNETBUILD, v or "")
    return m.group(1) if m else None

PLATFORM = "fortisiem"
AIA = "AIA-07"
CONFIDENCE = "Medium"
VIA = ["web"]
TABLES = ["iis"]
RULE_REF = "fortinet/fortisiem/aia_rules_fortisiem.md (AIA-07)"
RULES = ["AIA-07a", "AIA-07c", "AIA-07d"]
RULE_TEXT = [F.EXPLOIT, F.BUILD, "`COUNT(*) >= 5` / `srcIpAddr, hostName` | **15 s**, sliding per source + host",
             'uriStem REGEXP "<BUILD>" AND aspnetBuild IS NOT NULL <NOT_ALLOW>` | `COUNT(DISTINCT aspnetBuild) >= 3` / `srcIpAddr, hostName` | 300 s, sliding per source + host',
             'uriQuery REGEXP "<BUILD>" AND aspnetBuild IS NOT NULL <NOT_ALLOW>` | `COUNT(DISTINCT aspnetBuild) >= 3` / `srcIpAddr, hostName` | 300 s, sliding per source + host',
             "`_4\\.0\\.(\\d{4,5}\\.\\d{1,4})_`"]
# review 6: these literals live in the file's shared definitions section (paste-in regexes), referenced from the
# rule body by name; every other RULE_TEXT literal must be inside this rule's own body (scoped drift check)
SHARED_TEXT = [RULE_TEXT[i] for i in (0, 1)]


def detect(tables, ctx):
    w = [e for e in F.events(tables, ctx) if F.iis(e) and F.not_allow(ctx, e)]
    out = []
    a = [e for e in w if F.m(F.EXPLOIT, e["uriStem"]) or F.m(F.EXPLOIT, e["uriQuery"])]
    # 2026-12-13: per source AND logging server (a source's requests to two servers never add up)
    for (src, _h), g in F.group(a, lambda e: (e["srcIpAddr"], e["hostName"])).items():
        win = F.count_in_window(g, 5, 15)
        if win:
            out.append(F.alert("AIA-07a Medium: exploit shapes at agent tempo (IIS)", win, ctx, "%s %d in 15 s" % (src, len(win))))
    for name, fld in (("AIA-07c Medium: .NET build-number enumeration (IIS, path)", "uriStem"),
                      ("AIA-07d Medium: .NET build-number enumeration (IIS, query)", "uriQuery")):
        c = [e for e in w if F.m(F.BUILD, e[fld]) and aspnet_build(e[fld])]
        for (src, _h), g in F.group(c, lambda e: (e["srcIpAddr"], e["hostName"])).items():
            win = F.count_in_window(g, 3, 300, distinct=lambda e, f=fld: aspnet_build(e[f]))
            if win:
                out.append(F.alert(name, win, ctx, "%s %d distinct builds (%s)" % (
                    src, len({aspnet_build(e[fld]) for e in win}), fld)))
    return out
