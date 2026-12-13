"""FortiEDR scheduled Threat Hunting queries AIA-04a (WRITE: a script page created in a web root by worker lineage whose
command line neither decodes nor downloads) and AIA-04b (DECODE: the page created by a decoding writer, or certutil
-decode under the worker tree whose command line ENDS in a script page in a web root) - fortinet/fortiedr/aia_fortiedr_queries.md,
### AIA-04. Classification Suspicious, Medium. The quote-aware destination parser of the regex platforms is not
expressible without regex: the File Create event (the page really written) is the destination evidence here; a line that
only prints a page path writes no file and never matches (bn29 shape)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortiedr as F  # noqa: E402
import _fedr_emu  # noqa: E402

PLATFORM = "fortiedr"
AIA = "AIA-04"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents", "DeviceFileEvents"]
RULE_REF = "fortinet/fortiedr/aia_fortiedr_queries.md (AIA-04)"
RULES = ["AIA-04a", "AIA-04b"]
Q_04A, Q_04B = F.QUERIES["AIA-04a"], F.QUERIES["AIA-04b"]
RULE_TEXT = [Q_04A, Q_04B]


def detect(tables, ctx):
    return _fedr_emu.run_queries(tables, ctx, [("AIA-04a", Q_04A), ("AIA-04b", Q_04B)], CONFIDENCE)
