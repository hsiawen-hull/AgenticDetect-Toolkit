"""FortiEDR scheduled Threat Hunting query AIA-03 (fortinet/fortiedr/aia_fortiedr_queries.md, ### AIA-03): an actual machineKey /
config-secret read under a web worker (KEY, High alone), classification **Malicious** - the only Malicious AIA query, so
the only one the C / D / E Collector-Group playbooks isolate on (Full). Optional per-query Terminate Process = Target
Process (the reading process, never the worker), contain-light / Full only, never Delete File."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _framework import iso  # noqa: E402
import _fortiedr as F  # noqa: E402
import _fedr_emu  # noqa: E402

PLATFORM = "fortiedr"
AIA = "AIA-03"
CONFIDENCE = "High"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "fortinet/fortiedr/aia_fortiedr_queries.md (AIA-03)"
RULES = ["AIA-03", "AIA-03s"]
QUERY = F.QUERIES["AIA-03"]
QUERY_S = F.QUERIES["AIA-03s"]      # review 10: KEY candidates (wildcard approximations), Suspicious, notify only
RULE_TEXT = [QUERY, "| Classification | **Malicious** |", QUERY_S,
             "| Name | `AIA-03s Medium: machineKey / config-secret read candidate under a web worker [step=KEY]` |\n"
             "| Category / Device / Time | All / All devices / (set by the schedule) |\n| Scheduled Query | on |\n"
             "| Repeat | every **15 minutes** **[ASSUMPTION: the shortest interval your version offers; Fortinet's examples show "
             "15 min]** |\n| Classification | **Suspicious** |\n| Trigger Playbook Actions | ticked (the playbook of the device's "
             "Collector Group runs: `README.md` § 4) |\n| Terminate Process | never |"]


def detect(tables, ctx):
    out = _fedr_emu.run_queries(tables, ctx, [("AIA-03", QUERY)], CONFIDENCE)
    for a in out:
        a["steps"] = [{"step": "KEY", "t": a["first_ts"], "via": "edr", "ev": a["summary"][:120]}]
    return out + _fedr_emu.run_queries(tables, ctx, [("AIA-03s", QUERY_S)], "Medium")
