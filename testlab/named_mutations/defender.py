"""2026-12-13 named mutations - Defender XDR (NETRECON / per-host windows; no FINGERPRINT on Defender by design)."""
F = "microsoft/defender/aia_custom_detections.kql"
MUTATIONS = [
    ("defender_AIA-14", F, "| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30", "| where Ips >= 2 or MaxPorts >= 2 or Ldap >= 2"),
    ("defender_AIA-14", F, "| where Accounts >= 10", "| where Accounts >= 2"),
    ("defender_AIA-SEQ", F, 'Step = "NETRECON", Via = "auth"', 'Step = "NETRECON", Via = "edr"'),
    ("defender_AIA-SEQ", F, "| where EdrSteps >= 1", "| where EdrSteps >= 0"),
    ("defender_AIA-SEQ", F, "I2 = Ingested) on DeviceId\n| where T2 between", "I2 = Ingested) on $left.Step == $right.S2\n| where T2 between"),
    ("defender_AIA-14", F, "L2 = LdapChild) on DeviceId", "L2 = LdapChild) on RemotePort"),
    ("defender_AIA-SEQ", F, '_ldap\\._tcp", "NETRECON",', '_ldap\\._tcp", "RECON",'),
    ("defender_AIA-02", F, '_ldap\\._tcp", "NETRECON",', '_ldap\\._tcp", "RECON",'),
]
