"""S13 window entries for FortiSIEM (design decision A, 2026-12-13): every rule with an automated action in
action_model/fortisiem.yaml, plus AIA-SEQ and AIA-14. Each literal proves the per-host key (hostName = the CMDB device /
IIS reporting device, or the destination server) and the sliding window in fortinet/fortisiem/aia_rules_fortisiem.md; S13 fails
when one is removed. FortiSIEM rule windows are declared sliding per host [ASSUMPTION: continuous evaluation]; the only
bucketed construct left - the shifted 60-min AIA-SEQ copies for tumbling deployments - is an ALERT-ONLY APPROXIMATION
(AIA-SEQ-late Medium, no routing to containment)."""
SRC = "fortinet/fortisiem/aia_rules_fortisiem.md"
ROW_1H = "| `COUNT(*) >= 1` / `srcIpAddr, hostName` | 300 s, sliding per source + host |"
ROW_1HU = "| `COUNT(*) >= 1` / `srcIpAddr, hostName, uriStem` | 300 s, sliding per source + host |"
ROW_IPS = "| `COUNT(*) >= 1` / `srcIpAddr, destIpAddr` | 1800 s, sliding per source + destination (the server) |"
BUILD = "`COUNT(DISTINCT aspnetBuild) >= 3` / `srcIpAddr, hostName` | 300 s, sliding per source + host"
ENTRIES = {
    "AIA-03c1": {"window": "sliding", "source": SRC, "literals": [ROW_1H], "alert_only": False,
                 "note": "single secret request, throttle per source + logging server"},
    "AIA-03c": {"window": "sliding", "source": SRC, "alert_only": False, "note": "corroboration per source AND host",
                "literals": ["`Any.srcIpAddr = Secret.srcIpAddr AND Any.hostName = Secret.hostName`",
                             "| — / `srcIpAddr, hostName` | 1800 s (sliding per source + host) | as 03c1 |"]},
    "AIA-05": {"window": "sliding", "source": SRC, "alert_only": False, "note": "corroboration per source AND host",
               "literals": ["`Any.hostName = Cmd.hostName`",
                            "| — / `srcIpAddr, hostName` | **1800 s** (sliding per source + host) |"]},
    "AIA-05a1": {"window": "sliding", "source": SRC, "literals": [ROW_1HU], "alert_only": False, "note": ""},
    "AIA-05e1": {"window": "sliding", "source": SRC, "literals": [ROW_1H], "alert_only": False, "note": ""},
    "AIA-05f1": {"window": "sliding", "source": SRC, "literals": [ROW_1HU], "alert_only": False, "note": ""},
    "AIA-05a-ips": {"window": "sliding", "source": SRC, "literals": [ROW_IPS], "alert_only": False,
                    "note": "IPS events carry no host name: the destination server address is the host key"},
    "AIA-05a-ips2": {"window": "sliding", "source": SRC, "literals": [ROW_IPS, "`COUNT(DISTINCT ipsSessionId) >= 2`"],
                     "alert_only": False, "note": "the High copy of 05a-ips, same grouping"},
    "AIA-07a": {"window": "sliding", "source": SRC, "alert_only": False, "note": "",
                "literals": ["`COUNT(*) >= 5` / `srcIpAddr, hostName` | **15 s**, sliding per source + host"]},
    "AIA-07b": {"window": "sliding", "source": SRC, "alert_only": False, "note": "IPS form: destination = the server",
                "literals": ["| `COUNT(*) >= 5` / `srcIpAddr, destIpAddr` | 15 s, sliding per source + destination |"]},
    "AIA-07c": {"window": "sliding", "source": SRC, "literals": [BUILD], "alert_only": False, "note": ""},
    "AIA-07d": {"window": "sliding", "source": SRC, "literals": [BUILD], "alert_only": False, "note": ""},
    "AIA-08w": {"window": "sliding", "source": SRC, "alert_only": False, "note": "",
                "literals": ["`COUNT(*) >= 1` / `srcIpAddr, hostName, httpStatusCode`",
                             "| Time window | 300 s, sliding per source + host |"]},
    "AIA-11o": {"window": "sliding", "source": SRC, "alert_only": False, "note": "the source is the server itself",
                "literals": ["300 s sliding per server (`srcIpAddr` is the server: the host key)"]},
    "AIA-SEQ": {"window": "sliding", "source": SRC, "alert_only": False,
                "note": "per-host sliding 60 min; FINGERPRINT via the 24-h AIA-Fingerprinted watch list; tumbling copies alert-only",
                "literals": ["| Time window | **3600 s, sliding**",
                             "| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` |",
                             "every sub-pattern groups by `hostName` (the CMDB full name) and the relationship joins on it",
                             "**expires 24 h after the last addition**",
                             "| Time window | 3600 s, sliding per host (the post-exploit steps)",
                             "those shifted copies are fixed buckets, so they are ALERT-ONLY APPROXIMATION copies"]},
    "AIA-14": {"window": "sliding", "source": SRC, "alert_only": False, "note": "NETRECON bursts per host, notify only",
               "literals": ["**`COUNT(DISTINCT destIpAddr) >= 20`** / `hostName` | 300 s, sliding per host",
                            "**`COUNT(DISTINCT destIpPort) >= 15`** / `hostName, destIpAddr` | 300 s, sliding per host",
                            "**`COUNT(*) >= 30`** (Ldap) / `hostName` | 300 s, sliding per host",
                            "**`COUNT(DISTINCT user) >= 10`** / `srcIpAddr` | **600 s**, sliding per host"]},
}
