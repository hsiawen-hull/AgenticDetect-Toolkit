"""Shared sequence logic for the AIA-SEQ emulations (SPEC "High = sequence (2026-12-13)").

Every platform's AIA-SEQ emulation extracts its own STEP EVENTS (mirroring that platform's step predicates, drift-checked
in the platform emulation) and hands them to sequence_alerts(), which applies the SPEC window semantics:

  * one event = one step (the platform's extractor applies the SPEC precedence before it reports the event);
  * sliding 60-min window ending at each step event (design decision 2026-12-13: was 30 min); distinct steps >= 3 (repeats
    of one step count once);
  * at least one EDR-evidenced step in the window (an all-web window never makes AIA-SEQ);
  * the alert fires at the event that brings the distinct count to 3; once per host per 60 min (suppressed for
    `dedupe` seconds after an alert on that host).

Step event (dict): host (short, lower-case; reporting only), t (epoch seconds), step (one of STEPS), via ("edr" |
"web"), ev (evidence id / short text), optional src_ip (web steps), optional ident (review 9: the VERIFIED host
identity the window groups on - see identity_resolver(); an event that carries ident None is dropped: a web step whose
server name does not resolve to exactly one full name never counts).

AIA-SEQ alert contract (run_tests.py S11 checks it): rule "AIA-SEQ", confidence High, via "edr" (an EDR step is
required), host, Timestamp (ISO, the completing event), steps = one representative event per distinct step in the
qualifying window ({step, t (ISO), via, ev}), distinct (count), first_ts (first step in the window), block_ok False
(AIA-SEQ carries host actions only; IP blocks come from the web rules' validated single-attacker-IP path).

2026-12-13 (design decision, SPEC "Host kill chain + per-host windows"):
  * FINGERPRINT (web-log probing of THIS host - AIA-07 / build enumeration, AIA-08w without VERIFY, AIA-09, AIA-10, and the
    EDR AIA-08 form on the SIEM sequences - attributed by the server-logged identity, ANY source IP) is the LOWEST step and
    counts as ONE step however many fingerprint events exist. It may precede the window's FIRST post-exploit step by up to
    FP_LOOKBACK (24 h); the post-exploit steps still lie inside the sliding 60-min window. A window ends only at a
    post-exploit step (a fingerprint event never completes a sequence), and the EDR-evidence requirement is met only by a
    POST-EXPLOIT step (a fingerprint never satisfies it, whatever its source).
  * NETRECON (the host itself conducting network / identity reconnaissance: internal scan / sweep, LDAP burst, AD
    enumeration commands, authentication spray with the host as the SOURCE) is its own step between WRITE and RECON.
    scan_bursts() / spray_bursts() are the shared per-host sliding burst detectors.
  * Every window is per host on its own sliding event-time timeline: grouping is by the verified identity only; no
    function here buckets time.

2026-12-13 (design decision: FINGERPRINT counts only for TARGETED probing, SPEC "FINGERPRINT = targeted probing"): a fingerprint event counts only when it is (a) EXPLOIT-SHAPED (event key `exploit` True: the payload-free
shapes of the exploited flaw / web-shell code, or the exploit reaching this host's code) or (b) from a NARROW SOURCE (its
source probed at most FP_MAX_SERVERS distinct servers of the site in the lookback window). fp_targeted() builds the
fp_ok(event, first, end) filter that sequence_alerts() applies; each platform passes its own breadth range (`span`, a
superset of the exact window is allowed: it can only miss, never promote). Platforms without a cross-host view pass
exploit-shaped fingerprint events only.
"""
import re

from _framework import iso

_IPLIKE = re.compile(r"^[\d.:a-f]+$")

STEPS = ("FINGERPRINT", "VERIFY", "RECON", "NETRECON", "WRITE", "DECODE", "DOWNLOAD", "PRIVESC", "KEY", "PERSIST", "IMPAIR")
POST_STEPS = tuple(s for s in STEPS if s != "FINGERPRINT")    # the post-exploit steps (inside the 60-min window)
# SPEC precedence: one event = one step, the highest that matches (2026-12-13: NETRECON between WRITE and RECON,
# FINGERPRINT the lowest - below VERIFY)
PRECEDENCE = ("KEY", "PRIVESC", "PERSIST", "IMPAIR", "DOWNLOAD", "DECODE", "WRITE", "NETRECON", "RECON", "VERIFY",
              "FINGERPRINT")
WINDOW = 3600          # the AIA-SEQ sliding window (design decision 2026-12-13: 60 min, was 30)
NEED = 3
ANCHOR = 1800          # the host-scoped IMPAIR anchor = AIA-06's own 30-min anchor window (separate, unchanged)
FP_LOOKBACK = 86400    # design decision 2026-12-13: FINGERPRINT may precede the first post-exploit step by up to 24 h
FP_MAX_SERVERS = 2     # design decision 2026-12-13 (targeted probing only): the "narrow source" tunable N - a source whose probes
                       # reached at most N distinct servers of the site in the lookback window is targeted; 0 = (a) only
# NETRECON burst thresholds (design decision 2026-12-13), each on the host's own sliding timeline
NET_WINDOW = 300       # 5 min: >= NET_IPS distinct internal destination IPs, or >= NET_PORTS distinct ports on one
NET_IPS = 20           #        internal destination, or >= LDAP_BURST LDAP connections from web-worker lineage
NET_PORTS = 15
LDAP_BURST = 30
LDAP_PORTS = (389, 636, 3268, 3269)
SPRAY_WINDOW = 600     # 10 min: >= SPRAY_ACCOUNTS distinct accounts failing authentication with the host as the source
SPRAY_ACCOUNTS = 10
NETRECON_EXCLUDED_ROLES = ("scanner", "management", "dc")   # inventory roles never counted (plus the allowlist)
# SPEC reference predicates (case-insensitive RE2) for the NETRECON command form under the worker lineage; each platform
# carries its own copy, drift-checked in its emulation
NETRECON_CMD = r"\bnet1?(\.exe)?\s+(user|group|accounts|view)\b.*\s/do(main)?\b|\bnltest(\.exe)?\b|\bdsquery(\.exe)?\b|\bget-ad(user|computer|group|groupmember|domain|domaincontroller|trust)\b|\bget-(net|domain)(user|group|groupmember|computer|controller|trust|share|session|loggedon)\b|\binvoke-(sharefinder|userhunter)\b|\bfind-localadminaccess\b|\b(nmap|masscan|portqry|adfind|sharphound)(\.exe)?\b|\bfor\s+/l\b.*\bping\b|\b1\.\.\d+\s*\|\s*(%|foreach-object)\s*.*\b(test-connection|test-netconnection|ping)\b|_ldap\._tcp"
NETRECON_FN = r"^(nltest|dsquery|nmap|masscan|portqry|adfind|sharphound)(\.exe)?$"


def identity_resolver(inventory_names=(), edr_names=()):
    """review 9 (host identity, every platform): never truncate a host to its short name. The identity of a step is
    the FULL host name (lower case). A name without a dot (a short / NetBIOS name, e.g. a raw IIS log source) resolves to
    a full name only through the identity map = the asset inventory's full names + the full names the EDR itself reports,
    and only when exactly ONE full name carries that short name; an ambiguous or unknown short name resolves to None
    (fail closed: a web step without a verified identity never counts). Returns resolve(name) -> full name | None."""
    full = set()
    for n in list(inventory_names) + list(edr_names):
        n = (n or "").strip().lower().rstrip(".")
        if n and "." in n and not _IPLIKE.match(n):
            full.add(n)
    by_short = {}
    for f in full:
        by_short.setdefault(f.split(".")[0], set()).add(f)

    def resolve(name):
        n = (name or "").strip().lower().rstrip(".")
        if not n or _IPLIKE.match(n):
            return None
        if "." in n:
            return n
        c = by_short.get(n, set())
        return next(iter(c)) if len(c) == 1 else None
    return resolve


def identity_resolver_timed(inventory_names=(), edr_rows=(), window=None, slack=900):
    """2026-12-13 (Sentinel AIA_IdentityMap(idwindow)): the identity map as a scheduled rule can really see it - the
    inventory's full names (a watchlist: always visible) plus only the EDR names reported inside the rule's window. A
    scheduled rule sees only rows inside its queryPeriod, so the function reads DeviceInfo over idwindow = the calling
    rule's queryPeriod. edr_rows = [(name, epoch t)]; window = seconds. Returns resolve(name, t): the map of the run that
    evaluates an event at time t (EDR names with t - window <= row time <= t + slack; slack = one schedule interval, the run
    can be up to one interval after the event). Approximation: the run time is taken as the event time (+ slack)."""
    rows = [(n, rt) for n, rt in edr_rows if rt is not None]
    cache = {}

    def resolve(name, t):
        if t is None:
            raise ValueError("identity_resolver_timed: the event time is required (the map depends on the run's window)")
        names = tuple(sorted({n for n, rt in rows if t - window <= rt <= t + slack}))
        r = cache.get(names)
        if r is None:
            r = cache[names] = identity_resolver(inventory_names, names)
        return r(name)
    return resolve


def edr_ident(resolve, name):
    """An EDR step's identity: the resolved full name, else the EDR's own (unresolved) name, kept apart from every full
    name (EDR-only sequences of that device still count; web steps can never join it)."""
    return resolve(name) or ("edr:" + (name or "").strip().lower())


def pick(matches):
    """The single step of one event under the SPEC precedence (matches = iterable of step names)."""
    m = set(matches)
    for s in PRECEDENCE:
        if s in m:
            return s
    return None


def impair_anchored(events, impair_host_scoped, window=ANCHOR):
    """Host-scoped IMPAIR events (the AIA-06 predicate without lineage) count only when another step of the same host
    lies in the `window` seconds before them (AIA-06's 30-min anchor, not the 60-min sequence window). Returns the anchored subset (each with anchor info)."""
    out = []
    for e in impair_host_scoped:
        prior = [x for x in events if _key(x) == _key(e) and x["step"] not in ("IMPAIR", "FINGERPRINT") and
                 e["t"] - window <= x["t"] <= e["t"]]
        if prior:
            a = dict(e)
            last = max(prior, key=lambda x: x["t"])
            a["anchor"] = "%s %s" % (last["step"], iso(last["t"]))
            out.append(a)
    return out


def _key(e):
    return e["ident"] if "ident" in e else e["host"]


def fp_targeted(probes, max_servers=FP_MAX_SERVERS, span=None):
    """2026-12-13 (targeted probing only). probes = every probe-class request of the SITE the platform sees (any server, any
    source): {src, srv (the server key: resolved identity, else the raw logged name), t}. Returns fp_ok(x, first, end):
    True when the fingerprint event x is exploit-shaped (x["exploit"]) or its source's breadth - the distinct servers it
    probed in span(first, end) (default: the exact lookback window [first - FP_LOOKBACK, end]) - is <= max_servers.
    max_servers 0 disables (b) (a source that probed this server has breadth >= 1)."""
    by_src = {}
    for p in probes:
        if p.get("src"):
            by_src.setdefault(p["src"], []).append((p["t"], p["srv"]))
    span = span or (lambda first, end: (first - FP_LOOKBACK, end))

    def breadth(src, lo, hi):
        return len({srv for t, srv in by_src.get(src, ()) if lo <= t <= hi})

    def fp_ok(x, first, end):
        if x.get("exploit"):
            return True
        if not x.get("src_ip") or max_servers <= 0:
            return False
        lo, hi = span(first, end)
        return breadth(x["src_ip"], lo, hi) <= max_servers
    fp_ok.breadth = breadth
    return fp_ok


def sequence_alerts(events, ctx=None, window=WINDOW, need=NEED, require_edr=True, dedupe=WINDOW, title_prefix="AIA-SEQ",
                    fp_lookback=FP_LOOKBACK, fp_ok=None):
    """Per host (verified identity), per POST-EXPLOIT step event e: the window = the post-exploit events in
    [e.t - window, e.t]; FINGERPRINT counts once when any fingerprint event of that host lies in
    [first post-exploit step of the window - fp_lookback, e.t] (and, 2026-12-13, passes fp_ok: targeted probing only).
    Alert when the distinct count (FINGERPRINT included)
    reaches `need` and a post-exploit step of the window is EDR-evidenced; once per host per rolling `dedupe`."""
    # review 9: group on the verified identity (full name) when the platform supplies one; ident None = dropped
    events = sorted((e for e in events if e.get("step") in STEPS and _key(e) is not None), key=lambda e: (_key(e), e["t"]))
    by_host = {}
    for e in events:
        by_host.setdefault(_key(e), []).append(e)
    out = []
    for _ident, evs in sorted(by_host.items()):
        host = evs[-1]["host"]
        for x in evs:
            if x["via"] == "edr":
                host = x["host"]
        post = [x for x in evs if x["step"] != "FINGERPRINT"]
        fps = [x for x in evs if x["step"] == "FINGERPRINT"]
        last_alert = None
        for i, e in enumerate(post):
            win = [x for x in post[:i + 1] if e["t"] - window <= x["t"] <= e["t"]]
            first = min(x["t"] for x in win)
            distinct = {}
            for x in win:
                distinct.setdefault(x["step"], x)       # first event of each step in the window represents it
            fp = [x for x in fps if first - fp_lookback <= x["t"] <= e["t"] and (fp_ok is None or fp_ok(x, first, e["t"]))]
            if fp and fp_lookback is not None and fp_lookback >= 0:
                distinct["FINGERPRINT"] = fp[-1]        # ONE step however many fingerprint events (latest represents it)
            if len(distinct) < need:
                continue
            if require_edr and not any(x["via"] == "edr" for x in win):
                continue
            if require_edr and not any(x["via"] == "edr" for s, x in distinct.items() if s != "FINGERPRINT"):
                # keep an EDR event as the representative of its step when the window holds one
                for x in win:
                    if x["via"] == "edr":
                        distinct[x["step"]] = x
                        break
            if last_alert is not None and e["t"] - last_alert < dedupe:
                continue
            # events are walked in time order, so the first qualifying event is the one that completes the sequence
            last_alert = e["t"]
            steps = [{"step": s, "t": iso(x["t"]), "via": x["via"], "ev": str(x.get("ev", ""))[:120]}
                     for s, x in sorted(distinct.items(), key=lambda kv: kv[1]["t"])]
            a = {"Timestamp": iso(e["t"]), "host": host, "rule": "AIA-SEQ", "confidence": "High", "via": "edr",
                 "steps": steps, "distinct": len(distinct), "first_ts": iso(first),
                 "fingerprint_ts": iso(distinct["FINGERPRINT"]["t"]) if "FINGERPRINT" in distinct else None,
                 "block_ok": False,
                 "title": "%s High: %d distinct steps in %d min on %s" % (title_prefix, len(distinct), window // 60, host),
                 "summary": "%d distinct steps on %s (%s) from %s to %s" % (
                     len(distinct), host, ",".join(s["step"] for s in steps), iso(first), iso(e["t"]))}
            if ctx is not None:
                a["asset_class"] = ctx.asset_class(host)
            out.append(a)
    return out


def _internal(ip, internal_nets):
    from _framework import ip_in
    return bool(ip) and ip_in(ip, internal_nets)


def scan_bursts(conns, window=NET_WINDOW, n_ips=NET_IPS, n_ports=NET_PORTS, ldap_burst=LDAP_BURST, excluded=None,
                ldap_count="distinct"):
    """NETRECON (network form), per host on its own sliding timeline. conns = [{ident, host, t, dst, port, via,
    lineage (bool: web-worker lineage, EDR only), ev, optional ek}] - OUTBOUND connections / attempts from the host to
    INTERNAL destinations (the caller filters internal + direction). A burst = a window ending at a connection that holds
    >= n_ips distinct destination IPs, or >= n_ports distinct ports on one destination, or >= ldap_burst LDAP
    connections with web-worker lineage. One NETRECON event per burst (at the connection that crosses a threshold;
    the next only after a full window without a qualifying end). excluded(host) -> True for allowlisted /
    scanner / management / DC sources. Returns step events (step NETRECON).

    2026-12-13 (verified HIGH, Sentinel AIA_NetRecon): the LDAP count is a count of DISTINCT connection EVENTS.
    `ek` = the event's unique key as the rule builds it (Defender / Sentinel: DeviceId + ReportId + Timestamp; Sentinel
    firewall rows: a hash of the session fields); a row without `ek` is its own event (the native counters of LogScale /
    FortiSIEM / S1 count events, not joined rows). ldap_count:
      "distinct" - the fixed KQL (make_set_if(K2, L2) per window end, summed over the disjoint per-IP sets): duplicate
                   rows of one event count once;
      "pairs"    - models the PRE-FIX KQL self-join exactly: the left-hand rows were grouped by (key, TimeGenerated,
                   Ing) and countif(L2) counted JOINED rows, so m rows sharing one timestamp (lab: ingestion = the event
                   time) each joined every LDAP row of the window (T2 <= T, later same-timestamp rows included): count =
                   m x L. Six same-second LDAP rows = 36 >= 30 (bn57 / atk83 fire, atk84 fires EARLY). Kept for
                   counterfactual runs only; no shipped rule uses it."""
    if ldap_count not in ("distinct", "pairs"):
        raise ValueError("scan_bursts: ldap_count must be 'distinct' or 'pairs', not %r" % (ldap_count,))
    out = []
    by = {}
    for c in sorted(conns, key=lambda c: c["t"]):
        k = _key(c)
        if k is None or (excluded and excluded(c.get("host"))):
            continue
        by.setdefault(k, []).append(c)
    for _k, cs in by.items():
        last = None
        for i, c in enumerate(cs):
            win = [x for x in cs[:i + 1] if c["t"] - window <= x["t"] <= c["t"]]
            ips = {x["dst"] for x in win}
            ports = {}
            for x in win:
                ports.setdefault(x["dst"], set()).add(x["port"])
            if ldap_count == "pairs":
                m = sum(1 for x in cs if x["t"] == c["t"])
                ldap = m * sum(1 for x in cs if c["t"] - window <= x["t"] <= c["t"] and x.get("lineage")
                               and int(x["port"]) in LDAP_PORTS)
            else:
                ldap = len({x.get("ek", ("row", id(x))) for x in win if x.get("lineage") and int(x["port"]) in LDAP_PORTS})
            why = ("%d distinct internal IPs" % len(ips)) if len(ips) >= n_ips else \
                  ("%d distinct ports on one host" % max(len(v) for v in ports.values())) if max(len(v) for v in ports.values()) >= n_ports else \
                  ("%d LDAP connections from web-worker lineage" % ldap) if ldap_burst and ldap >= ldap_burst else ""
            if not why:
                continue
            if last is not None and c["t"] - last < window:
                continue
            last = c["t"]
            e = {k2: c[k2] for k2 in ("host", "ident") if k2 in c}
            e.update({"t": c["t"], "step": "NETRECON", "via": c.get("via", "edr"), "ev": "scan: %s in %d s" % (why, window)})
            out.append(e)
    return out


def spray_bursts(fails, window=SPRAY_WINDOW, n_accounts=SPRAY_ACCOUNTS, excluded=None):
    """NETRECON (identity form): fails = [{ident, host (the SOURCE host of the attempt), t, account, via, ev}]. A burst =
    a window ending at a failure that holds >= n_accounts distinct accounts from that source host. Returns step events."""
    out = []
    by = {}
    for f in sorted(fails, key=lambda f: f["t"]):
        k = _key(f)
        if k is None or (excluded and excluded(f.get("host"))):
            continue
        by.setdefault(k, []).append(f)
    for _k, fs in by.items():
        last = None
        for i, f in enumerate(fs):
            accts = {(x.get("account") or "").lower() for x in fs[:i + 1] if f["t"] - window <= x["t"] <= f["t"]}
            if len(accts) < n_accounts:
                continue
            if last is not None and f["t"] - last < window:
                continue
            last = f["t"]
            e = {k2: f[k2] for k2 in ("host", "ident") if k2 in f}
            e.update({"t": f["t"], "step": "NETRECON", "via": f.get("via", "auth"),
                      "ev": "auth spray: %d distinct accounts failed in %d s" % (len(accts), window)})
            out.append(e)
    return out
