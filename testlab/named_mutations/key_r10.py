"""review 10 (2026-12-13) named mutations: KEY = an EXECUTABLE read, never a literal; ambiguous = alert only.
Each edit re-opens the round-10 class on one platform and must be reported by that emulation's scoped drift check:
the output-only literal exclusion dropped, the PowerShell-invocation context dropped, the targeted .config search
re-admitted into the High key rule, the FortiEDR property wildcard widened back to *.validationkey*, and Malicious
(isolation / Terminate) on the FortiEDR wildcard approximations.
review 11 (2026-12-13): the PowerShell key expression now lives in the KEY EXPRESSION rules (Defender / Sentinel /
LogScale / FortiSIEM / S1 AIA-03e, Falcon 03a / 03a2 / 03b / 03b2 Detect), so the round-10 mutations target those rules;
the KEY PROVEN mutations are in key_r11.py."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "emulations"))
import _kql as K  # noqa: E402
import _logscale as L  # noqa: E402
import _falcon_ioa as FI  # noqa: E402
import _fortisiem as FS  # noqa: E402
import _s1 as S1  # noqa: E402
import _fortiedr as FE  # noqa: E402

D = "microsoft/defender/aia_custom_detections.kql"
SE = "microsoft/sentinel/rules/AIA-03e_MachineKeyExpression_Process.yaml"
SQ = "microsoft/sentinel/rules/AIA-SEQ_HostSequence.yaml"
LS = "crowdstrike/aia_logscale.md"
IOA = "crowdstrike/falcon_custom_ioa.md"
FSM = "fortinet/fortisiem/aia_rules_fortisiem.md"
S1F = "sentinelone/aia_star_rules.md"
FED = "fortinet/fortiedr/aia_fortiedr_queries.md"
PSCTX = r"\b(powershell|pwsh)(_ise)?(\.exe)?\b.*("
LITQ = K.KEY_LITERAL
DET = "| CREDKEY_EXPR, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION"
MUTATIONS = [
    # 1. the output-only literal exclusion dropped (echo / Write-Output of the words would be KEY again)
    ("defender_AIA-03e", D, '\n| where not(tolower(ProcessCommandLine) matches regex @"%s")' % LITQ, ""),
    ("sentinel_AIA-03e", SE, '\n  | where not(Cmd matches regex @"%s")' % LITQ, ""),
    ("defender_AIA-SEQ", D, ' and not(Cmd matches regex @"%s"), "KEY",' % LITQ, ', "KEY",'),
    ("sentinel_AIA-SEQ", SQ, ' and not(CmdText matches regex @"%s"), "KEY",' % LITQ, ', "KEY",'),
    ("logscale_AIA-03e", LS, "| CommandLine!=/%s/i\n| join(" % L.KEYLIT, "| join("),
    ("logscale_AIA-03e", LS, "| ScriptContent!=/%s/i\n" % L.KEYLIT, ""),
    ("logscale_AIA-SEQ", LS, " CommandLine!=/%s/i | step := \"KEY\" ;" % L.KEYLIT, " | step := \"KEY\" ;"),
    ("falcon_AIA-03", IOA, DET, "| CREDKEY_EXPR | Detect (KEY EXPRESSION"),
    ("fortisiem_AIA-03e", FSM, '`<STEP:KEYEXPR>` = `command REGEXP "<STP_KEYEXPR>" AND NOT command REGEXP "<STP_KEYLIT>"`',
     '`<STEP:KEYEXPR>` = `command REGEXP "<STP_KEYEXPR>"`'),
    ("sentinelone_AIA-03e", S1F, S1.KEYEXPR, S1.m("tgt.process.cmdline", K.KEY_EXPRESSION)),
    # 2. the PowerShell-invocation context dropped (a bare `.ValidationKey` / reflection words anywhere would be KEY again)
    ("defender_AIA-03e", D, PSCTX, "("),
    ("sentinel_AIA-03e", SE, PSCTX, "("),
    ("logscale_AIA-03e", LS, PSCTX.replace("/", "\\/"), "("),
    ("falcon_AIA-03", IOA, PSCTX, "("),
    ("fortisiem_AIA-03e", FSM, PSCTX, "("),
    ("sentinelone_AIA-03e", S1F, PSCTX.replace("\\", "\\\\"), "("),
    # 3. the targeted .config SEARCH re-admitted into the High key rule (search alone is alert only)
    ("defender_AIA-03e", D, '| where tolower(ProcessCommandLine) matches regex @"%s"\n' % K.KEY_EXPRESSION,
     '| where tolower(ProcessCommandLine) matches regex @"%s"\n' % K.STEP_KEY),
    ("sentinel_AIA-03e", SE, '  | where Cmd matches regex @"%s"\n' % K.KEY_EXPRESSION, '  | where Cmd matches regex @"%s"\n' % K.STEP_KEY),
    ("logscale_AIA-03e", LS, "| CommandLine=/%s/i\n| CommandLine!=" % L.KEY_EXPRESSION, "| CommandLine=/%s/i\n| CommandLine!=" % L.CREDKEY),
    ("falcon_AIA-03", IOA, DET, "| CREDKEY, **exclude** KEY_LITERAL | Detect (KEY EXPRESSION"),
    ("defender_AIA-02", D, '(Step == "KEY" and not(Cmd matches regex @"%s"))' % K.STEP_KEY_READ, '(Step == "KEY")'),
    # 4. FortiEDR: the property wildcard widened back (report.validationkeymonitor would match) / the Malicious query
    #    widened from the aspnet_regiis image to a command-line wildcard / Malicious on the approximations
    ("fortiedr_AIA-03", FED, r"(*$*.validationkey OR *$*.validationkey\ * OR", r"(*.validationkey* OR *$*.validationkey\ * OR"),
    ("fortiedr_AIA-03", FED, "(Target.Process.Name:aspnet_regiis.exe AND ", "(Target.Process.CommandLine:*aspnet_regiis* AND "),
    ("fortiedr_AIA-03", FED, "read candidate under a web worker [step=KEY]` |\n| Category / Device / Time | All / All devices / (set by "
     "the schedule) |\n| Scheduled Query | on |\n| Repeat | every **15 minutes** **[ASSUMPTION: the shortest interval your version "
     "offers; Fortinet's examples show 15 min]** |\n| Classification | **Suspicious** |",
     "read candidate under a web worker [step=KEY]` |\n| Category / Device / Time | All / All devices / (set by "
     "the schedule) |\n| Scheduled Query | on |\n| Repeat | every **15 minutes** **[ASSUMPTION: the shortest interval your version "
     "offers; Fortinet's examples show 15 min]** |\n| Classification | **Malicious** |"),
]
assert FE.KEY_READ and FS.STP_KEYREAD and FI.CREDKEY_READ
