"""Shared detect() for the FortiEDR scheduled-query emulations (not an emulation: leading _). One alert per (run, device)
of a query, Timestamp = the run time (the security event is raised when the scheduled query runs), first_seen = the
earliest matching activity of that device in the run's look-back; activity_ts = every matching activity (review 12:
one FortiEDR raw data item each, the FortiSIEM sequence's step times)."""
from _framework import iso
import _fortiedr as F


def run_queries(tables, ctx, queries, confidence):
    evs = F.events(tables)
    out = []
    for rid, q in queries:
        for r, dev, first, last, es in F.scheduled(evs, F.fill(q, ctx)):   # 2026-12-13: + CMS placeholder values
            if ctx.allowlisted(dev):      # NOT Device.Name:(__aia_allow_host_n__) = the allowlisted hosts
                continue
            e = es[0]
            # review 12: activity_ts = every matched activity of the device in the run (one FortiEDR raw data item
            # each), so the FortiSIEM sequence sees a repeated step at each occurrence, never only at First Seen
            out.append({"Timestamp": iso(r), "first_ts": iso(first), "host": dev, "asset_class": ctx.asset_class(dev),
                        "activity_ts": [iso(x["t"]) for x in es],
                        "hostFull": ((e.get("_row") or {}).get("DeviceName") or dev).lower(),
                        "rule": rid, "confidence": confidence, "via": "edr", "step": F.STEP_OF[rid],
                        "classification": F.CLASSIFICATION[rid],
                        "title": "%s %s: FortiEDR scheduled query [step=%s] on %s" % (rid, confidence, F.STEP_OF[rid], dev),
                        "summary": "%s: %d activity event(s), first %s: %s" % (
                            rid, len(es), iso(first), (e.get("Target.Process.CommandLine") or e.get("Target.File.Path") or "")[:110])})
    return out
