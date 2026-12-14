"""2026-12-13 named mutations - Defender XDR (NETRECON / per-host windows; no FINGERPRINT on Defender by design)."""
F = "microsoft/defender/aia_custom_detections.kql"
MUTATIONS = [
    ("defender_AIA-14", F, "| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30", "| where Ips >= 2 or MaxPorts >= 2 or Ldap >= 2"),
    ("defender_AIA-14", F, "| where Accounts >= 10", "| where Accounts >= 2"),
    ("defender_AIA-SEQ", F, 'Step = "NETRECON", Via = "auth"', 'Step = "NETRECON", Via = "edr"'),
    ("defender_AIA-SEQ", F, "| where EdrSteps >= 1", "| where EdrSteps >= 0"),
    ("defender_AIA-SEQ", F, "I2 = Ingested) on DeviceId\n| where T2 between", "I2 = Ingested) on $left.Step == $right.S2\n| where T2 between"),
    ("defender_AIA-14", F, "K2 = EvKey) on DeviceId", "K2 = EvKey) on RemotePort"),
    ("defender_AIA-SEQ", F, '_ldap\\._tcp", "NETRECON",', '_ldap\\._tcp", "RECON",'),
    ("defender_AIA-02", F, '_ldap\\._tcp", "NETRECON",', '_ldap\\._tcp", "RECON",'),
    # 2026-12-13 (verified HIGH on the Sentinel copy; Defender carried the same self-join): the LDAP burst counts DISTINCT
    # events (DeviceId + ReportId + Timestamp). The pre-fix countif over joined rows, make_list_if (rows, not events) and a
    # per-timestamp key must each fail
    ("defender_AIA-SEQ", F, "LdapKeys = make_set_if(K2, L2) by DeviceId, DeviceName, ReportId, Timestamp, Ingested, IP2\n"
     "    | summarize Ips = dcount(IP2), MaxPorts = max(PortsOnIp), Ldap = sum(array_length(LdapKeys))",
     "LdapN = countif(L2) by DeviceId, DeviceName, ReportId, Timestamp, Ingested, IP2\n"
     "    | summarize Ips = dcount(IP2), MaxPorts = max(PortsOnIp), Ldap = sum(LdapN)"),
    ("defender_AIA-14", F, "LdapKeys = make_set_if(K2, L2)", "LdapKeys = make_list_if(K2, L2)"),
    ("defender_AIA-14", F, 'EvKey = strcat(DeviceId, "|", ReportId, "|", tostring(Timestamp))', "EvKey = tostring(Timestamp)"),
]
