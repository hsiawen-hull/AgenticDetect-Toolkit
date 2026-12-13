"""Named mutations - SentinelOne (2026-12-13: NETRECON thresholds / precedence / per-endpoint keying; S1 sees no
FINGERPRINT, so there is no 24-h lookback here). (emulation, production file, old text, new text): the emulation's scoped
drift check must report each edit."""
F = "sentinelone/aia_star_rules.md"
_NR = "!((tgt.process.name matches '^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\\\\.exe)?$'"
MUTATIONS = [
    # thresholds of the burst forms (20 addresses / 15 ports / 30 LDAP connections in 5 min)
    ("sentinelone_AIA-14", F, "| filter ips >= 20", "| filter ips >= 5"),
    ("sentinelone_AIA-14", F, "| filter ports >= 15", "| filter ports >= 3"),
    ("sentinelone_AIA-14", F, "| filter n >= 30", "| filter n >= 3"),
    # the 5-min lookback widened (no longer the sliding 5 min)
    ("sentinelone_AIA-14", F, '`"runIntervalMinutes": 1`, `"lookbackWindowMinutes": 5`', '`"runIntervalMinutes": 1`, `"lookbackWindowMinutes": 60`'),
    # per-endpoint keying dropped (one count across endpoints)
    ("sentinelone_AIA-14", F, "| group ips = count() by agent.uuid, endpoint.name", "| group ips = count()"),
    # the LDAP burst counts only CHILDREN of the worker (the worker's own LDAP binds are application behaviour)
    ("sentinelone_AIA-14", F, "dst.port.number in ('389', '636', '3268', '3269') AND src.process.parent.name in:anycase",
     "dst.port.number in ('389', '636', '3268', '3269') AND src.process.name in:anycase"),
    # NETRECON precedence: the RECON step rule must exclude NETRECON (one activity = one step)
    ("sentinelone_AIA-02", F, _NR, "((tgt.process.name matches '^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\\\\.exe)?$'"),
    ("sentinelone_AIA-SEQ", F, _NR, "((tgt.process.name matches '^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\\\\.exe)?$'"),
]
