"""2026-12-13 named mutations - Microsoft Sentinel (host kill chain / NETRECON / per-host windows). Each (emulation, file,
old, new) edit of the production text must be reported by that emulation's scoped drift check."""
SEQ = "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml"
A14 = "microsoft/sentinel/rules/AIA-14_ServerInternalRecon.yaml"
MUTATIONS = [
    # FINGERPRINT: 24-h lookback widened; counted more than once; allowed as a post-exploit / EDR step
    ("sentinel_AIA-SEQ", SEQ, "(FirstStepTime - 24h)", "(FirstStepTime - 48h)"),
    ("sentinel_AIA-SEQ", SEQ, "| extend StepCount = PostCount + iff(FpN > 0, 1, 0),", "| extend StepCount = PostCount + FpN,"),
    ("sentinel_AIA-SEQ", SEQ, "  let Steps = union Core, ImpairSteps;", "  let Steps = union Core, ImpairSteps, FpSteps;"),
    ("sentinel_AIA-SEQ", SEQ, "| join kind=leftanti (WebStepsAll | project HostKey, TimeGenerated, Evidence) on HostKey, TimeGenerated, Evidence", ""),
    ("sentinel_AIA-SEQ", SEQ, "| where not(RanTok)", ""),
    # 2026-12-13 (design decision: targeted probing only): (a) exploit-shaped broadened to enumeration; (b) N raised, gate dropped,
    # breadth keyed per host instead of per source
    ("sentinel_AIA-SEQ", SEQ, "Exploit = Directive07 or CodeMark07 or Code08", "Exploit = Enum07 or Directive07 or CodeMark07 or Code08"),
    ("sentinel_AIA-SEQ", SEQ, 'CodeMark07 = Row has_any ("Shared+Sub",', 'CodeMark07 = Row has_any ("WinSxS", "Shared+Sub",'),
    ("sentinel_AIA-SEQ", SEQ, "let FpMaxServers = 2;", "let FpMaxServers = 3;"),
    ("sentinel_AIA-SEQ", SEQ, "| where Exploit or coalesce(FpServers, 0) between (1 .. FpMaxServers)", ""),
    ("sentinel_AIA-SEQ", SEQ, "Name), 1000)) by cIP;", "Name), 1000)) by cIP, HostKey;"),
    ("sentinel_AIA-SEQ", SEQ, "| where Shape07 or Code08 or Llm10 or scStatus between (400 .. 499)", "| where Shape07 or Code08 or Llm10"),
    # FINGERPRINT attributed by the LOGGING server only (never csHost)
    ("sentinel_AIA-SEQ", SEQ, '| extend HostKey = iff(Name contains ".", Name, Resolved), Evidence = strcat(cIP, " ", Row)',
     '| extend HostKey = tolower(csHost), Evidence = strcat(cIP, " ", Row)'),
    # per-host keying: AIA-09 sweep / AIA-05 corroboration / NETRECON bursts never merge hosts
    ("sentinel_AIA-09", "microsoft/sentinel/rules/AIA-09_SystematicProbingThenHit.yaml",
     "TIP2 = TargetIP) on SrcIP, TargetHost", "TIP2 = TargetIP) on SrcIP"),
    ("sentinel_AIA-09", "microsoft/sentinel/rules/AIA-09_SystematicProbingThenHit.yaml",
     "| where T2 between ((TimeGenerated - 5m) .. TimeGenerated)", "| extend W = bin(TimeGenerated, 5m)"),
    ("sentinel_AIA-05", "microsoft/sentinel/rules/AIA-05_HeaderOrParamWebShell.yaml",
     "| extend PrevGap = iff(cIP == prev(cIP) and Computer == prev(Computer),", "| extend PrevGap = iff(cIP == prev(cIP),"),
    ("sentinel_AIA-SEQ", SEQ, "K2 = EvKey) on HostKey, Via", "K2 = EvKey) on Via"),
    # NETRECON thresholds lowered; spray counted as EDR evidence; precedence (NETRECON must not collapse into RECON)
    ("sentinel_AIA-14", A14, "| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30", "| where Ips >= 2 or MaxPorts >= 2 or Ldap >= 2"),
    ("sentinel_AIA-14", A14, "| where Accounts >= 10", "| where Accounts >= 2"),
    ("sentinel_AIA-SEQ", SEQ, "| where Ips >= 20 or MaxPorts >= 15 or Ldap >= 30", "| where Ips >= 5 or MaxPorts >= 5 or Ldap >= 5"),
    ("sentinel_AIA-SEQ", SEQ, 'Step = "NETRECON", Via = "auth"', 'Step = "NETRECON", Via = "edr"'),
    ("sentinel_AIA-SEQ", SEQ, '(\\.exe)?$" or Cmd matches regex @"\\bnet1?(\\.exe)?\\s+(user|group|accounts|view)\\b.*\\s/do(main)?\\b',
     '(\\.exe)?$" or Cmd matches regex @"\\bnet1?(\\.exe)?\\s+(user|group|accounts|view)\\b'),
    ("sentinel_AIA-02", "microsoft/sentinel/rules/AIA-02_KillChainStagesUnderWebWorker.yaml", '_ldap\\._tcp", "NETRECON",', '_ldap\\._tcp", "RECON",'),
    # 2026-12-13 (verified HIGH, AIA_NetRecon): the LDAP burst counts DISTINCT connection EVENTS per window end. Reverting to
    # the pre-fix countif over joined rows, counting rows with make_list_if, a per-timestamp key, and dropping the key from
    # the join must each fail (bn57 / atk83 fire and atk84 is EARLY under the joined-row count; a per-timestamp key misses
    # atk84 - 6 timestamps)
    ("sentinel_AIA-SEQ", SEQ, "| summarize PortsOnIp = dcount(Port2), LdapKeys = make_set_if(K2, L2) by HostKey, Via, TimeGenerated, Ing, IP2\n"
     "      | summarize Ips = dcount(IP2), MaxPorts = max(PortsOnIp), Ldap = sum(array_length(LdapKeys)) by HostKey, Via, TimeGenerated, Ing",
     "| summarize PortsOnIp = dcount(Port2), LdapN = countif(L2) by HostKey, Via, TimeGenerated, Ing, IP2\n"
     "      | summarize Ips = dcount(IP2), MaxPorts = max(PortsOnIp), Ldap = sum(LdapN) by HostKey, Via, TimeGenerated, Ing"),
    ("sentinel_AIA-14", A14, "LdapKeys = make_set_if(K2, L2)", "LdapKeys = make_list_if(K2, L2)"),
    ("sentinel_AIA-SEQ", SEQ, 'EvKey = strcat(DeviceId, "|", ReportId, "|", tostring(Timestamp))', "EvKey = tostring(TimeGenerated)"),
    ("sentinel_AIA-14", A14, "L2 = LdapChild, K2 = EvKey) on HostKey, Via", "L2 = LdapChild, K2 = Ing) on HostKey, Via"),
    # same class, AIA-09: the left-hand side must stay the DISTINCT window ends (1-second W3C rows multiplied N / Times)
    ("sentinel_AIA-09", "microsoft/sentinel/rules/AIA-09_SystematicProbingThenHit.yaml", "      | distinct SrcIP, TargetHost, TimeGenerated\n", ""),
]
