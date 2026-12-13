"""FortiEDR scheduled Threat Hunting query AIA-01 (fortinet/fortiedr/aia_fortiedr_queries.md, ### AIA-01): marker-family echo under
a web worker (VERIFY step signal), classification Suspicious, Medium. FortiEDR documents no regex: the random-hex
sentinel form of the SPEC marker is NOT expressible (documented gap; the VERIFY step still comes from AIA-02v when the
line runs whoami / hostname). Lucene evaluated by _fortiedr.evaluate (whole-value, case-insensitive wildcard matching
[ASSUMPTION])."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortiedr as F  # noqa: E402
import _fedr_emu  # noqa: E402

PLATFORM = "fortiedr"
AIA = "AIA-01"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "fortinet/fortiedr/aia_fortiedr_queries.md (AIA-01)"
RULES = ["AIA-01"]
QUERY = F.QUERIES["AIA-01"]
RULE_TEXT = [QUERY, "| Classification | **Suspicious** |", "| Repeat | every **15 minutes**"]


def detect(tables, ctx):
    return _fedr_emu.run_queries(tables, ctx, [("AIA-01", QUERY)], CONFIDENCE)
