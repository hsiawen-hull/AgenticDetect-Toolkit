"""S13 window entries - SentinelOne (design decision A, 2026-12-13): every actionable rule (Network Quarantine copies:
AIA-03, AIA-SEQ-c1/c2/c3) and every AIA-SEQ / AIA-14 rule, with the literals that prove the per-endpoint key and the
sliding (or exact-span) window. Removing any literal from sentinelone/aia_star_rules.md must be reported by S13."""
SRC = "sentinelone/aia_star_rules.md"
_CORR = ['`"entity": "storyline"`, `"matchInOrder": false`, `"timeWindow": {"windowMinutes": 60}`']
ENTRIES = {
    "AIA-03": {"window": "none", "source": SRC, "literals": [], "note": "single-event STAR rule (no window)"},
    "AIA-SEQ-c1": {"window": "sliding", "source": SRC, "literals": _CORR,
                   "note": "correlation: entity storyline (agent.uuid + storyline: never merges endpoints), sliding 60 min ending at each event"},
    "AIA-SEQ-c2": {"window": "sliding", "source": SRC, "literals": _CORR, "note": "as c1"},
    "AIA-SEQ-c3": {"window": "sliding", "source": SRC, "literals": _CORR, "note": "as c1"},
    "AIA-SEQ": {"window": "sliding", "source": SRC,
                "literals": ["| group end = oldest(timestamp) by agent.uuid, endpoint.name, step", "  on agent.uuid, endpoint.name",
                             "| filter timestamp >= end - 60m", "| filter timestamp <= end", "| filter timestamp > now() - 15m",
                             "| filter prior < 3"],
                "note": "scheduled any-3 rules (review 12): per agent.uuid (/ storyline), a window [end - 60 min, end] at each "
                        "candidate window end of the run's 5-min slice (join of ends with the key's step events), each end in "
                        "one run (alert only); the fast path is the correlation rules above"},
    "AIA-06": {"window": "sliding", "source": SRC, "literals": ['`"entity": "custom", "customEntity": [["agent.uuid"]]`'],
               "note": "in-order correlation keyed on the endpoint, 30 min (alert only)"},
    "AIA-14": {"window": "sliding", "source": SRC, "alert_only": True,
               "literals": ["| group ips = count() by agent.uuid, endpoint.name",
                            "| group ports = count() by agent.uuid, endpoint.name, dst.ip.address",
                            '`"runIntervalMinutes": 1`, `"lookbackWindowMinutes": 5`'],
               "note": "ALERT-ONLY APPROXIMATION: scheduled 5-min lookback every minute per endpoint (no bucket; a span not "
                       "ending on a run may be missed); AIA-14c is a single-event rule"},
}
