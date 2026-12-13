"""S13 window entries for FortiEDR (design decision A, 2026-12-13). FortiEDR queries are single-event (no window);
the 15-min schedule only delivers each step event (First Seen = the activity time). The sequence and every window run in
FortiSIEM, per host, sliding (fortinet/fortisiem/aia_rules_fortisiem.md ### AIA-SEQ)."""
ENTRIES = {
    "AIA-03": {"window": "none", "source": "fortinet/fortiedr/aia_fortiedr_queries.md", "literals": [], "alert_only": False,
               "note": "single-event scheduled query (KEY), no window"},
    "AIA-SEQ": {"window": "sliding", "source": "fortinet/fortisiem/aia_rules_fortisiem.md", "alert_only": False,
                "note": "the FortiSIEM sequence over the FortiEDR step events, keyed on the FortiEDR Device Name -> CMDB device",
                "literals": ["the FortiEDR **Device Name** (`shost`), resolved to the CMDB device",
                             "| Time window | **3600 s, sliding**",
                             "| Relationship | `Steps AND Edr`, `Steps.hostName = Edr.hostName` |"]},
}
