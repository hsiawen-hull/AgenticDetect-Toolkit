"""review 11 (design decision 2026-12-13) named mutations: KEY PROVEN vs KEY EXPRESSION. Each edit must be
reported by that emulation's scoped drift check:
  (a) a KEY EXPRESSION rule driving an automated action (page-only response text changed to an action);
  (b) KEY PROVEN matched by a command-line string instead of the aspnet_regiis.exe process image;
  (c) FortiEDR AIA-03s classified Malicious (also in key_r10.py) - here: AIA-03s Terminate Process;
  (d) Fusion containment on the expression IOAs is a configuration edit outside any emulated rule body: it is mutation-
      tested by run_tests.KEY_TIER_MUTATIONS (S14), together with a text mutation of every (a) / (b) class."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "emulations"))
import _kql as K  # noqa: E402
import _s1 as S1  # noqa: E402

D = "microsoft/defender/aia_custom_detections.kql"
SA = "microsoft/sentinel/rules/AIA-03a_MachineKeyExtraction_Process.yaml"
SE = "microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml"
LS = "crowdstrike/aia_logscale.md"
IOA = "crowdstrike/falcon_custom_ioa.md"
FSM = "fortinet/fortisiem/aia_rules_fortisiem.md"
S1F = "sentinelone/aia_star_rules.md"
FED = "fortinet/fortiedr/aia_fortiedr_queries.md"
MUTATIONS = [
    # (a) KEY EXPRESSION driving an action
    ("defender_AIA-03e", D, "// Response:      HIGH severity, PAGE ONLY: no device action in any variant (KEY EXPRESSION never acts alone, "
     "review 11).", "// Response:      HIGH profile: isolate device (C/D/E) on -ACT-<class> (KEY EXPRESSION)."),
    ("defender_AIA-03e", D, "// Variant:       both variants: alert only (KEY EXPRESSION; device actions only on AIA-SEQ / AIA-03 KEY PROVEN).",
     "// Variant:       STRICT (default): actions only on -ACT-<class> (hourly, ACTION GATE)."),
    ("sentinel_AIA-03e", SE, 'Response = "page only (no automated action)"', 'Response = "isolate (C/D/E)"'),
    ("logscale_AIA-03e", LS, "Label `AIA-High`, `AIA-PageOnly` (no containment).", "Label `AIA-High`, `AIA-Contain`."),
    ("falcon_AIA-03", IOA, "| CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION: High, pages; never Kill, never "
     "containment - review 11) | A–D |", "| CREDKEY_EXPR, **exclude** KEY_LITERAL | Kill Process | A–D |"),
    ("fortisiem_AIA-03e", FSM, "**never** in `AIA-High-Endpoint`, never a containment key", "in `AIA-High-Endpoint` (containment key)"),
    ("sentinelone_AIA-03e", S1F, "| Response | page only: `networkQuarantine` false on every copy in every mode (KEY EXPRESSION never "
     "acts alone; review 11) |", "| Response | Full: `networkQuarantine: true` on the C, D and E copies only; A, B (+ Default "
     "Group) copies alert only; Audit / Contain-light: alert only |"),
    # (b) KEY PROVEN by a command-line string instead of the process image
    ("defender_AIA-03", D, '| where FileName =~ "aspnet_regiis.exe"\n', '| where ProcessCommandLine has "aspnet_regiis"\n'),
    ("sentinel_AIA-03a", SA, '  | where FileName =~ "aspnet_regiis.exe"\n', '  | where ProcessCommandLine has "aspnet_regiis"\n'),
    ("logscale_AIA-03", LS, "| FileName=/^aspnet_regiis\\.exe$/i\n", "| CommandLine=/aspnet_regiis/i\n"),
    ("falcon_AIA-03", IOA, "| `.*\\\\aspnet_regiis\\.exe` | KEY_PROVEN_SW | Kill Process |",
     "| `.*\\\\(cmd|powershell|pwsh)\\.exe` | KEY_PROVEN_SW | Kill Process |"),
    ("fortisiem_AIA-03", FSM, '`<STEP:KEYPROVEN>` = `procName REGEXP "<STP_REGIIS>" AND command REGEXP "<STP_KEYSW>"`',
     '`<STEP:KEYPROVEN>` = `command REGEXP "aspnet_regiis" AND command REGEXP "<STP_KEYSW>"`'),
    ("sentinelone_AIA-03", S1F, S1.KEYPROVEN, "(tgt.process.cmdline contains 'aspnet_regiis' AND %s)" % S1.m(
        "tgt.process.cmdline", K.KEY_PROVEN_SW)),
    ("fortiedr_AIA-03", FED, "(Target.Process.Name:aspnet_regiis.exe AND ", "(Target.Process.CommandLine:*aspnet_regiis* AND "),
    # (b') the decrypt / export switch dropped from KEY PROVEN (any aspnet_regiis run would act)
    ("defender_AIA-03", D, '\n| where tolower(ProcessCommandLine) matches regex @"%s"\n| project' % K.KEY_PROVEN_SW, "\n| project"),
    # (c) FortiEDR AIA-03s Terminate Process
    ("fortiedr_AIA-03", FED, "Fortinet's examples show 15 min]** |\n| Classification | **Suspicious** |\n| Trigger Playbook Actions | "
     "ticked (the playbook of the device's Collector Group runs: `README.md` § 4) |\n| Terminate Process | never |",
     "Fortinet's examples show 15 min]** |\n| Classification | **Suspicious** |\n| Trigger Playbook Actions | ticked (the playbook "
     "of the device's Collector Group runs: `README.md` § 4) |\n| Terminate Process | optional: **Target Process** only |"),
]
