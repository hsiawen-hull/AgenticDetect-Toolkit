"""S13 window entries - Sigma (design decision A, 2026-12-13). Sigma's action model is generic (the district guidance
applies to every rule), so every windowed rule is listed: each correlation's group-by keys on the SERVER identity (s-ip,
server-logged - never the client cs-host) next to the source, or on the host itself (Computer / IpAddress of the source
host). The timespan is evaluated by the backend: the README requires a sliding evaluation, else the rule is alert-only.
Removing any literal must be reported by S13."""
_W = "    - c-ip\n    - s-ip\n  timespan: "
ENTRIES = {
    "AIA-03w": {"window": "sliding", "source": "sigma/aia03_machinekey_secret_extraction.yml", "literals": [_W + "30m"],
                "note": "secret + command corroboration per (source, server), sliding 30 min"},
    "AIA-05": {"window": "sliding", "source": "sigma/aia05_webserver_command_web_shell.yml",
               "literals": [_W + "30m", _W + "30s"], "note": "command corroboration / tempo per (source, server)"},
    "AIA-07": {"window": "sliding", "source": "sigma/aia07_webserver_exploit_shape_tempo.yml",
               "literals": [_W + "15s", _W + "5m"], "note": "tempo and build enumeration per (source, server)"},
    "AIA-09": {"window": "sliding", "source": "sigma/aia09_webserver_systematic_probing.yml",
               "literals": [_W + "5m", _W + "30m"], "note": "sweep and follow-up per (source, server); notify-only approximation"},
    "AIA-SCORE": {"window": "sliding", "source": "sigma/aia_score_correlations.yml", "literals": [_W + "30m", _W + "60m"],
                  "note": "score correlations per (source, server); never act"},
    "AIA-SEQ": {"window": "sliding", "source": "sigma/aia_seq_host_sequence.yml",
                "literals": ["  group-by:\n    - Computer\n  timespan: 60m"], "note": "per host (Computer), 60 min"},
    "AIA-14": {"window": "sliding", "source": "sigma/aia14_server_internal_recon.yml",
               "literals": ["  group-by:\n    - Computer\n  timespan: 5m", "    - Computer\n    - DestinationIp\n  timespan: 5m",
                            "  group-by:\n    - IpAddress\n  timespan: 10m"],
               "note": "NETRECON bursts per source host (Computer / IpAddress = the host's own timeline); alert only"},
}
