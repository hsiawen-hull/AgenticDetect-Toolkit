"""S13 window entries - analyzer (design decision A, 2026-12-13). The analyzer's action model is generic (its EDL
decision covers every behaviour), so every windowed behaviour is listed with the code that keys it per (source, TARGET
HOST) - or, for AIA-14, per internal SOURCE server - on that host's own sliding timeline. The analyzer has no fixed time
buckets (bisect over sorted event times). Removing any literal from analyzer/aia_analyze.py must be reported by S13."""
SRC = "analyzer/aia_analyze.py"
ENTRIES = {
    "AIA-07": {"window": "sliding", "source": SRC,
               "literals": ["self._aia07_host(a, W, [i for i in idx_all if a.hosts[i] == host], host)",
                            "bts = sorted((t, b) for t, b, bh in a.builds if bh == host)"],
               "note": "tempo count and build enumeration per (source, target host)"},
    "AIA-09": {"window": "sliding", "source": SRC,
               "literals": ["self._aia09_host(a, [k for k in range(len(a.ts)) if a.hosts[k] == host])"],
               "note": "sweep, completion and follow-up 200 per (source, target host)"},
    "AIA-05": {"window": "sliding", "source": SRC,
               "literals": ["own = [x for x in (a.cmdreq if b == \"AIA-05\" else a.secreq) if a.reqhost.get(x[1]) == hh]",
                            "cs_t = cs_h.get(a.reqhost.get(r0), [])"],
               "note": "corroboration: requests to the same target host only, each request's own 30 min"},
    "AIA-03w": {"window": "sliding", "source": SRC,
                "literals": ["cs_h[a.reqhost.get(x[1])].append(x)"], "note": "as AIA-05 (counted together, per host)"},
    "AIA-SCORE": {"window": "sliding", "source": SRC,
                  "literals": ["htimes = {b: sorted(t for t, h in v if h == hh) for b, v in hits.items()}",
                               "sig, P = sig_h.get(hh, []), P_h.get(hh, [0])"],
                  "note": "score window and tempo booster per (source, target host); the source takes its best host window"},
    "AIA-14": {"window": "sliding", "source": SRC, "alert_only": True,
               "literals": ["self.internal_flows[src].append((ts, dst, str(dport), label))", "while t - flows[i][0] > W5:"],
               "note": "NETRECON burst per internal source server, sliding 5 min; report only, never blocked"},
}
