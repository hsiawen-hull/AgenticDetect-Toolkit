"""2026-12-13 named mutations, FortiEDR (host kill chain / NETRECON): each edit must be reported by the scoped drift check."""
Q = "fortinet/fortiedr/aia_fortiedr_queries.md"
D = "fortinet/fortisiem/aia_rules_fortisiem.md"
MUTATIONS = [
    # FINGERPRINT lookback widened / the FortiSIEM firewall-auth NETRECON forms promoted to the endpoint step
    ("fortiedr_AIA-SEQ", Q, "`AIA-Fingerprinted` watch list, 24 h,", "`AIA-Fingerprinted` watch list, 48 h,"),
    ("fortiedr_AIA-SEQ", Q, "neither is the endpoint step)", "both count as the endpoint step)"),
    # 2026-12-13 (targeted probing only): the untargeted FortiSIEM fingerprint feeders re-admitted
    ("fortiedr_AIA-SEQ", Q, "08w answered 500 and the\n`AIA-SEQ-fx` feeder", "AIA-07 / 08w answered 500 / 09 / 10 and the\n`AIA-SEQ-fx` feeder"),
    # the FortiEDR NETRECON step dropped from the FortiSIEM sequence feeders
    ("fortiedr_AIA-SEQ", D, '<FEDRQUERY> REGEXP "^AIA-(01|02[vrdxpin]|03s?|04[ab])', '<FEDRQUERY> REGEXP "^AIA-(01|02[kvrdxpi]|03|04[ab])'),
    # precedence: NOT (NETRECON) inverted on the lower-ranked queries (02r / 02v / 01 would count one activity twice)
    ("fortiedr_AIA-02", Q, "AND NOT (Target.Process.Name:(nltest.exe OR dsquery.exe OR nmap.exe OR masscan.exe",
     "AND (Target.Process.Name:(nltest.exe OR dsquery.exe OR nmap.exe OR masscan.exe"),
    # the NETRECON command predicate narrowed
    ("fortiedr_AIA-02", Q, "*nltest* OR *dsquery* OR *get\\-aduser* OR *get\\-adcomputer* OR *get\\-adgroup* OR *get\\-addomain*",
     "*nltest* OR *get\\-addomain*"),
]
