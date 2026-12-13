"""S13 window entries (design decision A, 2026-12-13): Falcon custom IOA rules with an automated action (Kill / Block,
action_model/falcon.yaml). Custom IOAs are single-event matchers (no window, no time bucket): each entry is 'none'.
Falcon IOA has no sequence, no FINGERPRINT (no web logs) and no NETRECON burst (no counting): LogScale does both."""
SRC = "crowdstrike/falcon_custom_ioa.md"
ENTRIES = {r: {"window": "none", "source": SRC, "literals": [], "alert_only": False,
               "note": "custom IOA: one process / file event, evaluated inline on the host"}
           for r in ("AIA-03r1", "AIA-03r2", "AIA-04a", "AIA-04a2", "AIA-04c1", "AIA-04c2", "AIA-04d",
                     "AIA-04d2", "AIA-06a", "AIA-06b", "AIA-06c", "AIA-06d")}
