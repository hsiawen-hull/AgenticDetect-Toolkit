"""v0.1.2-test "easy import" named mutations - Microsoft Sentinel pilot scope (AIA_AssetClass Pilot), site values from
AIA_Config (WebRoot / CmsExclude / DeployTool / DeployFolder / InternalNet) and the exact rule ID in alert titles. Each
(emulation, file, old, new) edit of the production text must be reported by that emulation's scoped drift check.
The behaviour behind each is exercised by atk85-88 / bn58 (pilot scope, correlation inputs, configured roots, neighbour
folders, empty / root-only values) and atk82 / bn56 (CMS folders)."""
R = "microsoft/sentinel/rules/"
F = "microsoft/sentinel/functions/"
A04A = R + "AIA-04a_WebWorkerWritesScriptPage.yaml"
A04B = R + "AIA-04b_DecodeIntoScriptPage.yaml"
SEQ = R + "AIA-SEQ_HostSequence.yaml"
MUTATIONS = [
    # pilot scope: the filter dropped (non-pilot hosts alert), "no pilot rows = everything" dropped (nothing alerts),
    # the Pilot read forced on, the pilot set widened to every inventory row
    ("sentinel_AIA-05", R + "AIA-05_HeaderOrParamWebShell.yaml",
     "  | where array_length(PilotSet) == 0 or HostKey in (PilotSet) or array_length(set_intersect(TargetIPs, PilotSet)) > 0\n", ""),
    ("sentinel_AIA-04a", A04A, "| where array_length(PilotSet) == 0 or HostKey in (PilotSet)", "| where HostKey in (PilotSet)"),
    ("sentinel_AIA-07", R + "AIA-07_ExploitShapesAtAgentTempo.yaml",
     'IsPilot = tostring(column_ifexists("Pilot", "")) has "yes";', 'IsPilot = true;'),
    ("sentinel_AIA-SEQ", SEQ, "toscalar(AIA_Class | where IsPilot and isnotempty(HostKey) | mv-expand", "toscalar(AIA_Class | mv-expand"),
    # review fix 3: an IP-only pilot row counted (host-keyed rules would go silent)
    ("sentinel_AIA-04a", A04A, "where IsPilot and isnotempty(HostKey) | mv-expand", "where IsPilot | mv-expand"),
    # review fix 4: AIA-SCORE scored keys kept without a pilot target / targets dropped
    ("sentinel_AIA-SCORE", R + "AIA-SCORE_AgentScore.yaml", "| where array_length(PilotSet) == 0 or array_length(set_intersect(coalesce(Targets, dynamic([])), PilotSet)) > 0",
     '| where array_length(PilotSet) == 0 or KeyType == "SourceIP" or array_length(set_intersect(coalesce(Targets, dynamic([])), PilotSet)) > 0'),
    ("sentinel_AIA-SCORE", R + "AIA-SCORE_AgentScore.yaml", "summarize AHosts = make_set_if(", "summarize AHosts = make_set_if(\"\", false) , X = make_set_if("),
    ("sentinel_AIA-14", R + "AIA-14_ServerInternalRecon.yaml", "| where array_length(PilotSet) == 0 or ShortKey in (PilotSet)",
     "| where array_length(PilotSet) == 0 or HostKey in (PilotSet)"),
    # configured web roots: ignored, prefix turned into a term match, root-only values ('C:\', '\') accepted
    ("sentinel_AIA-04a", A04A, "| extend InRoot = CfgRoot or ", "| extend InRoot = "),
    ("sentinel_AIA-SEQ", SEQ, "summarize CfgRoot = countif(CmsKey startswith R) > 0", "summarize CfgRoot = countif(CmsKey has R) > 0"),
    # review fix 1: a share root / drive root / wildcard / '..' accepted as a folder (an ignored value must never widen)
    ("sentinel_AIA-04a", A04A, '(\\\\[^\\\\/:*?""<>|]+)+\\\\$" and N !contains', '(\\\\[^\\\\/:*?""<>|]+)*\\\\$" and N !contains'),
    ("sentinel_AIA-04a", A04A, 'and N !contains @"\\..\\" and N !contains @"\\.\\";', ";"),
    # CMS folders: the bounded prefix turned back into a term match (a neighbouring folder excluded)
    ("sentinel_AIA-04a", A04A, "summarize InCms = countif(CmsKey startswith C) > 0", "summarize InCms = countif(CmsKey has trim_end(@\"\\\\\", C)) > 0"),
    # command-line destinations: the configured root no longer counted / its '/' spelling dropped; deployment exclusions
    ("sentinel_AIA-04b", A04B, 'summarize DestOK = countif(replace_string(replace_string(Cmd, R, @"\\wwwroot\\"), replace_string(R, @"\\", "/"), @"\\wwwroot\\")',
     'summarize DestOK = countif(Cmd'),
    ("sentinel_AIA-SEQ", SEQ, 'countif(PageCand and replace_string(replace_string(Cmd, R, @"\\wwwroot\\"), replace_string(R, @"\\", "/"), @"\\wwwroot\\")',
     'countif(PageCand and replace_string(Cmd, R, @"\\wwwroot\\")'),
    # review fix 2: DeployFolder back to a term match / to the unvalidated value
    ("sentinel_AIA-04b", A04B, "summarize InDeploy = countif(DCmd contains_cs F) > 0", "summarize InDeploy = countif(DCmd has F) > 0"),
    ("sentinel_AIA-04b", A04B, 'toscalar(SiteDirs | where K =~ "DeployFolder" | summarize make_set(N))', 'toscalar(CfgVals | where K =~ "DeployFolder" | summarize make_set(V))'),
    ("sentinel_AIA-04b", A04B, '| where K =~ "DeployTool" and isnotempty(D)', '| where K =~ "DeployTool"'),
    # internal ranges: any AIA_Config InternalNet text accepted (no address / CIDR shape)
    ("sentinel_AIA-14", R + "AIA-14_ServerInternalRecon.yaml", '| where V matches regex @"^\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?$" | summarize make_set(V)',
     "| summarize make_set(V)"),
    # titles: the exact rule ID (AIA-04a / AIA-04b / AIA-03a / AIA-03e) back to the family ID
    ("sentinel_AIA-04b", A04B, "| extend AIA_Title = strcat(AIA_Rule, ", "| extend AIA_Title = strcat(AIA_ID, "),
    ("sentinel_AIA-04a", A04A, 'AIA_Rule = "AIA-04a"', 'AIA_Rule = "AIA-04"'),
    ("sentinel_AIA-03a", R + "AIA-03a_MachineKeyExtraction_Process.yaml", "| extend AIA_Title = strcat(AIA_Rule, ",
     "| extend AIA_Title = strcat(AIA_ID, "),
    # review: the DeployFolder exclusion without the DeployTool condition (a junk folder argument hides a drop)
    ("sentinel_AIA-04b", A04B, "not((FileName in~ (DeployTools) or InitiatingProcessFileName in~ (DeployTools)) and InDeploy)", "not(InDeploy)"),
    ("sentinel_AIA-SEQ", SEQ, "IsPage and not((FileName in~ (DeployTools) or InitiatingProcessFileName in~ (DeployTools)) and InDeploy)", "IsPage and not(InDeploy)"),
]
