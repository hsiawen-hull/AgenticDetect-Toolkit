"""S13 window entries - Defender XDR custom detections (design decision A 2026-12-13): every window per device (DeviceId)
on its own sliding timeline (self-joins); no bin() buckets. Acting rules: AIA-03 (KEY, single event) and AIA-SEQ; plus
AIA-14 and AIA-06."""
F = "microsoft/defender/aia_custom_detections.kql"
ENTRIES = {
    "AIA-03": {"window": "none", "source": F, "literals": ["// ---- RULE AIA-03 | machineKey / secret extraction"],
               "note": "single process event"},
    "AIA-SEQ": {"window": "sliding", "source": F,
                "literals": ["| join kind=inner (Steps | project DeviceId, T2 = Timestamp, S2 = Step, V2 = Via, P2 = PageSHA1, I2 = Ingested) on DeviceId",
                             "| where T2 between ((Timestamp - 60m) .. Timestamp)",
                             "| where AnchorTime between ((Timestamp - 30m) .. Timestamp)",
                             "| summarize arg_min(Timestamp, *) by DeviceId\n| join kind=leftouter (AlertInfo",
                             "| where isnull(LastSeqAlert) or Timestamp >= LastSeqAlert + 60m"],
                "note": "60-min window per DeviceId ending at each step; IMPAIR anchor 30 min; rolling 60-min de-dup; NETRECON bursts below"},
    "AIA-14": {"window": "sliding", "source": F,
               "literals": ["| join kind=inner (NetConn | project DeviceId, T2 = Timestamp, IP2 = RemoteIP, Port2 = RemotePort, L2 = LdapChild, K2 = EvKey) on DeviceId",
                            "| where T2 between ((Timestamp - 5m) .. Timestamp)",
                            "| join kind=inner (Fails | project SrcName, T2 = Timestamp, A2 = Account) on SrcName",
                            "| where T2 between ((Timestamp - 10m) .. Timestamp)",
                            "| summarize arg_min(Timestamp, *) by DeviceId, Via"],
               "note": "NETRECON bursts per device (spray per source device name) on sliding 5 / 10-min windows"},
    "AIA-06": {"window": "sliding", "source": F,
               "literals": ["| join kind=inner Anchors on DeviceId\n| where Timestamp between (AnchorTime .. AnchorTime + 30m)"],
               "note": "anchor join per DeviceId, 30 min (see the rule body)"},
}
