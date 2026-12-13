"""FortiEDR scheduled Threat Hunting queries AIA-02v / 02r / 02d / 02x / 02p / 02i (fortinet/fortiedr/aia_fortiedr_queries.md,
### AIA-02): one query per step signal under a web worker, classification Suspicious, Medium; each query carries the SPEC
precedence as NOT clauses of the steps ranked above it. Wildcards only (no regex): whole-token boundaries are approximated
by a preceding space / path separator / shell character (documented)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _fortiedr as F  # noqa: E402
import _fedr_emu  # noqa: E402

PLATFORM = "fortiedr"
AIA = "AIA-02"
CONFIDENCE = "Medium"
VIA = ["edr"]
TABLES = ["DeviceProcessEvents"]
RULE_REF = "fortinet/fortiedr/aia_fortiedr_queries.md (AIA-02)"
RULES = ["AIA-02v", "AIA-02n", "AIA-02r", "AIA-02d", "AIA-02x", "AIA-02p", "AIA-02i"]
Q_02V, Q_02R, Q_02D, Q_02N = F.QUERIES["AIA-02v"], F.QUERIES["AIA-02r"], F.QUERIES["AIA-02d"], F.QUERIES["AIA-02n"]
Q_02X, Q_02P, Q_02I = F.QUERIES["AIA-02x"], F.QUERIES["AIA-02p"], F.QUERIES["AIA-02i"]
RULE_TEXT = [Q_02V, Q_02N, Q_02R, Q_02D, Q_02X, Q_02P, Q_02I]


def detect(tables, ctx):
    qs = [("AIA-02v", Q_02V), ("AIA-02n", Q_02N), ("AIA-02r", Q_02R), ("AIA-02d", Q_02D), ("AIA-02x", Q_02X), ("AIA-02p", Q_02P),
          ("AIA-02i", Q_02I)]
    return _fedr_emu.run_queries(tables, ctx, qs, CONFIDENCE)
