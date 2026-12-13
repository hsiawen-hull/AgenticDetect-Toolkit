"""2026-12-13 named mutations, FortiSIEM (host kill chain / NETRECON / per-host windows): each edit of the production text
must be reported by the named emulation's scoped drift check (run_tests.named_mutations)."""
D = "fortinet/fortisiem/aia_rules_fortisiem.md"
MUTATIONS = [
    # FINGERPRINT: the 24-h lookback (watch-list expiry) widened
    ("fortisiem_AIA-SEQ", D, "**expires 24 h after the last addition**", "**expires 48 h after the last addition**"),
    # FINGERPRINT counted as more than one step (fingerprint + 1 post-exploit step = High)
    ("fortisiem_AIA-SEQ", D, "**`COUNT(DISTINCT aiaStep) >= 2`** **AND `hostName IN Watchlist:AIA-Fingerprinted`**",
     "**`COUNT(DISTINCT aiaStep) >= 1`** **AND `hostName IN Watchlist:AIA-Fingerprinted`**"),
    # FINGERPRINT as the EDR step
    ("fortisiem_AIA-SEQ", D, "| SubPattern `Edr` | as `AIA-SEQ` (a FINGERPRINT never satisfies it) |",
     "| SubPattern `Edr` | as `AIA-SEQ` OR a FINGERPRINT incident |"),
    # fingerprint feeders broadened to every web rule / back to the untargeted feeders (2026-12-13: targeted probing only)
    ("fortisiem_AIA-SEQ", D, "`<FPRULES>` = `^AIA-(08|SEQ-fx) `", "`<FPRULES>` = `^AIA-(0[0-9][a-z]?|1[0-9]|SEQ-fx) `"),
    ("fortisiem_AIA-SEQ", D, "`<FPRULES>` = `^AIA-(08|SEQ-fx) `", "`<FPRULES>` = `^AIA-(07[a-d]|08|09|10|SEQ-fx) `"),
    # (a) exploit-shaped: the feeder's shape list broadened to build enumeration; the code-ran exclusion dropped
    ("fortisiem_AIA-SEQ", D, "EXPLOITSHAPE (?i)”|%E2%80%9[CD]", "EXPLOITSHAPE (?i)WinSxS|aspnet_webadmin|”|%E2%80%9[CD]"),
    ("fortisiem_AIA-SEQ", D, ' ) AND ( NOT httpStatusCode IN (200, 500) OR ( httpStatusCode = 500 AND NOT uriStem REGEXP "<EXECW>"',
     ' ) AND ( httpStatusCode > 0 OR ( httpStatusCode = 500 AND NOT uriStem REGEXP "<EXECW>"'),
    # (b) narrow source claimed on FortiSIEM (not expressible safely: the watch list cannot take a host back)
    ("fortisiem_AIA-SEQ", D, "FortiSIEM uses\n(a) only (`FP_MAX_SERVERS` not applicable)", "FortiSIEM uses\n(a) and (b) (`FP_MAX_SERVERS` = 2)"),
    # NETRECON firewall / auth forms promoted to the EDR step; NETRECON rule set broadened
    ("fortisiem_AIA-SEQ", D, "`<EDRNETRULES>` = `^AIA-14[cspl] `", "`<EDRNETRULES>` = `^AIA-14[cspfal] `"),
    ("fortisiem_AIA-SEQ", D, "`<NETRULES>` = `^AIA-14[cspfal] `", "`<NETRULES>` = `^AIA-1[0-9][a-z] `"),
    # per-host keying of the sequence removed
    ("fortisiem_AIA-SEQ", D, "every sub-pattern groups by `hostName` (the CMDB full name) and the relationship joins on it",
     "every sub-pattern groups by `srcIpAddr`"),
    # per-host keying of the source-keyed web windows removed (corroboration / probing merging hosts)
    ("fortisiem_AIA-07", D, "`COUNT(*) >= 5` / `srcIpAddr, hostName` | **15 s**, sliding per source + host",
     "`COUNT(*) >= 5` / `srcIpAddr` | **15 s**"),
    ("fortisiem_AIA-05", D, "and same `hostName` (2026-12-13: `Any.hostName = Cmd.hostName`, the logging server; never two servers together) | — / `srcIpAddr, hostName` |",
     "| — / `srcIpAddr` |"),
    ("fortisiem_AIA-03c", D, "`Any.srcIpAddr = Secret.srcIpAddr AND Any.hostName = Secret.hostName`", "`Any.srcIpAddr = Secret.srcIpAddr`"),
    ("fortisiem_AIA-09", D, "Group by `srcIpAddr, hostName`. `COUNT(DISTINCT uriStem) >= 50`", "Group by `srcIpAddr`. `COUNT(DISTINCT uriStem) >= 50`"),
    # NETRECON thresholds lowered / window widened, exemptions dropped
    ("fortisiem_AIA-14", D, "**`COUNT(DISTINCT destIpAddr) >= 20`** / `hostName` | 300 s, sliding per host",
     "**`COUNT(DISTINCT destIpAddr) >= 5`** / `hostName` | 300 s, sliding per host"),
    ("fortisiem_AIA-14", D, "**`COUNT(DISTINCT destIpPort) >= 15`** / `hostName, destIpAddr` | 300 s, sliding per host",
     "**`COUNT(DISTINCT destIpPort) >= 5`** / `hostName, destIpAddr` | 300 s, sliding per host"),
    ("fortisiem_AIA-14", D, "**`COUNT(*) >= 30`** (Ldap) / `hostName` | 300 s, sliding per host",
     "**`COUNT(*) >= 5`** (Ldap) / `hostName` | 300 s, sliding per host"),
    ("fortisiem_AIA-14", D, "**`COUNT(DISTINCT user) >= 10`** / `srcIpAddr` | **600 s**, sliding per host",
     "**`COUNT(DISTINCT user) >= 10`** / `srcIpAddr` | **3600 s**, sliding per host"),
    ("fortisiem_AIA-14", D, "`<NETEXEMPT>` = `NOT hostName IN Group:AIA-NetRecon-Exempt AND NOT srcIpAddr IN\nGroup:AIA-Allowlist`",
     "`<NETEXEMPT>` = `NOT srcIpAddr IN\nGroup:AIA-Allowlist`"),
    # NETRECON precedence: dropped from <ABOVE:RECON> (one activity would be RECON and NETRECON)
    ("fortisiem_AIA-02", D, ' OR command REGEXP "<STP_NETRECON>" OR procName REGEXP "<STP_NETRIMG>" )`', " )`"),
]
