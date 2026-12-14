#!/usr/bin/env python3
"""build_feed_lists.py - build the AIA agentic-infrastructure lists from published threat feeds.

Standard library only. Run with:  python3 -I build_feed_lists.py --out DIR

It reads two public feeds (or local copies of them) and writes, into DIR:

  aia_agentic_infra.csv   CrowdStrike LogScale / Next-Gen SIEM lookup   columns: ip,source,added
                          (single addresses AND networks: LogScale matches it with mode=cidr)
  ARTEX_AI.csv            Microsoft Sentinel watchlist (SearchKey ip)    columns: ip,cluster,source,added
  NemesIIS_IOC.csv        Microsoft Sentinel watchlist (SearchKey ip)    columns: ip,category,source,added
                          (both: SINGLE addresses only - see "Sentinel watchlists" below)

Feeds (defaults; override with --artex / --nemesiis, which also accept a local file path):
  ARTEX block list   https://cccsecuritycenter.org/artex_blocklist.csv
                     (CSV with at least `ip`, `cluster` and `review_by` columns)
  NemesIIS IOCs      https://raw.githubusercontent.com/hsiawen-hull/NemesIIS-Project/main/iocs/blocklist_ip.txt
                     (one IP or CIDR per line; `#` comments allowed)

Rules:
  - Every entry is parsed as an IP address or network. Anything that isn't is dropped and counted.
  - Only public addresses are kept. Private, loopback, link-local, multicast, reserved and documentation
    ranges are dropped, so a bad feed line can never put one of your own networks on the list.
  - ARTEX rows whose `review_by` date has passed are dropped (they are due for re-verification).
  - Duplicates are merged (an address in both feeds appears once per output file).
  - Sentinel watchlists (2026-12-13): the Sentinel rule AIA-11 compares event addresses with the watchlist value by
    exact equality, so a network (CIDR) row there would never match anything. ARTEX_AI.csv and NemesIIS_IOC.csv
    therefore get single addresses only; every network entry is left out of them, counted
    (artex_cidr_omitted_from_sentinel_watchlist / nemesiis_cidr_omitted_from_sentinel_watchlist) and reported in a
    NOTE line. aia_agentic_infra.csv keeps the networks. A /32 (or IPv6 /128) is written as its single address.
  - You must pass --exclude FILE listing YOUR OWN public networks; any feed entry overlapping them is dropped, so
    a compromised feed can never put your own addresses on a block list (or --no-own-networks to confirm none).
  - A malformed feed (bad CSV, wrong column count, missing columns) stops the build; nothing is written.
  - Each run writes a complete, new dated folder under --out; earlier folders are never overwritten.
  - The script refuses to write an EMPTY list (exit 2): an empty lookup or watchlist can break the rules
    that read it. Fix the feed source and run again. This includes a Sentinel watchlist left empty because
    every entry of its feed was a network (the message says so).
  - Nothing is uploaded anywhere. You upload the files yourself (see the platform READMEs).

Known limit: there is no signed manifest for either feed, so a compromised feed server could serve a SHORTER (but
well-formed) list. That can only remove entries, never add your own networks (see --exclude); compare row counts
between runs and investigate a sudden large drop.

The lists identify infrastructure seen running or reported for agentic attack tooling. They are not an
attribution of who operates an address, and cloud addresses get reassigned: rebuild the files regularly
(for example weekly) and treat a match as a lead to investigate, not proof.
"""
import argparse
import csv
import datetime as _dt
import io
import ipaddress
import os
import shutil
import sys
import tempfile
import urllib.request

ARTEX_URL = "https://cccsecuritycenter.org/artex_blocklist.csv"
NEMESIIS_URL = "https://raw.githubusercontent.com/hsiawen-hull/NemesIIS-Project/main/iocs/blocklist_ip.txt"
ARTEX_SOURCE = "ARTEX block list (cccsecuritycenter.org)"
NEMESIIS_SOURCE = "NemesIIS-Project blocklist_ip.txt"
MAX_BYTES = 20 * 1024 * 1024
MIN_PREFIX_V4 = 24      # never accept a network broader than a /24 (IPv4) ...
MIN_PREFIX_V6 = 48      # ... or a /48 (IPv6)
NONPUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/23",
    "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8")]
GLOBAL_UNICAST_V6 = ipaddress.ip_network("2000::/3")   # IPv6 entries must sit inside global unicast space


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise ValueError("refusing redirect to a non-https URL: %s" % newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_source(src):
    """Return text from an https URL or a local file path."""
    if src.lower().startswith("https://"):
        req = urllib.request.Request(src, headers={"User-Agent": "aia-build-feed-lists/1.0"})
        opener = urllib.request.build_opener(_HttpsOnlyRedirect)
        with opener.open(req, timeout=60) as resp:
            declared = resp.headers.get("Content-Length")
            chunks, total = [], 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BYTES:
                    raise ValueError("feed larger than %d bytes: %s" % (MAX_BYTES, src))
                chunks.append(chunk)
            data = b"".join(chunks)
        if declared is None or not declared.isdigit():
            raise ValueError("feed did not declare its length, so a cut-off download can't be detected: %s" % src)
        if len(data) != int(declared):
            raise ValueError("feed download incomplete (%d of %s bytes): %s" % (len(data), declared, src))
        return data.decode("utf-8", "replace")
    if "://" in src:
        raise ValueError("only https:// URLs or local files are accepted: %s" % src)
    with open(src, "rb") as fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file larger than %d bytes: %s" % (MAX_BYTES, src))
    return data.decode("utf-8", "replace")


def load_exclusions(path):
    """Your own networks, one IP/CIDR per line (# comments allowed). Any feed entry overlapping them is dropped."""
    nets = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, start=1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                net = ipaddress.ip_network(line, strict=False)
            except ValueError:
                raise ValueError("exclusions file line %d is not an IP or CIDR: %r" % (n, line))
            if net.version == 6 and net.subnet_of(ipaddress.ip_network("::ffff:0:0/96")):
                raise ValueError("exclusions file line %d is an IPv4-mapped IPv6 address; write it as plain IPv4: %r"
                                 % (n, line))
            nets.append(net)
    return nets


EXCLUDE = []


def public_net(value):
    """Return the normalised network string for a public IP/CIDR, or None."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if not net.is_global or net.is_multicast:
        return None
    if net.prefixlen < (MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6):
        return None
    if net.version == 6 and not net.subnet_of(GLOBAL_UNICAST_V6):
        return None
    if any(net.version == n.version and net.overlaps(n) for n in NONPUBLIC + EXCLUDE):
        return None
    if net.num_addresses == 1:
        return str(net.network_address)
    return str(net)


def parse_artex(text, today, stats):
    rows = {}
    reader = csv.reader(io.StringIO(text), strict=True)
    try:
        cols = [f.strip().lower() for f in next(reader)]
    except StopIteration:
        raise ValueError("ARTEX feed is empty")
    if len(set(cols)) != len(cols):
        raise ValueError("ARTEX feed has duplicate column names: feed is malformed")
    missing = [c for c in ("ip", "cluster", "review_by") if c not in cols]
    if missing:
        raise ValueError("ARTEX feed is missing column(s): %s" % ", ".join(missing))
    for n, raw in enumerate(reader, start=2):
        if not raw:
            continue
        if len(raw) != len(cols):
            raise ValueError("ARTEX feed line %d has %d columns, expected %d: feed is malformed" % (n, len(raw), len(cols)))
        row = {k: (v or "").strip() for k, v in zip(cols, raw)}
        net = public_net(row.get("ip"))
        if not net:
            stats["artex_dropped_invalid_or_nonpublic"] += 1
            continue
        try:
            review = _dt.date.fromisoformat(row.get("review_by", "")[:10])
        except ValueError:
            stats["artex_dropped_no_valid_review_date"] += 1
            continue
        if review < today:
            stats["artex_dropped_review_expired"] += 1
            continue
        cluster = safe_label(row.get("cluster", "")) or "unspecified"
        rows.setdefault(net, cluster)
    return rows


def parse_nemesiis(text, stats):
    nets, seen = [], 0
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        seen += 1
        net = public_net(line)
        if not net:
            stats["nemesiis_dropped_invalid_or_nonpublic"] += 1
            continue
        nets.append(net)
    if seen and stats["nemesiis_dropped_invalid_or_nonpublic"] * 10 > seen:
        raise ValueError("more than 10%% of NemesIIS feed lines are invalid or non-public (%d of %d): feed looks "
                         "malformed" % (stats["nemesiis_dropped_invalid_or_nonpublic"], seen))
    return sorted(set(nets))


def safe_label(text):
    """Feed labels (e.g. ARTEX cluster names) are untrusted: keep only plain characters."""
    text = "".join(ch for ch in str(text) if ch.isalnum() or ch in " ._-()/:")
    return text.strip()[:64]


def clean(text):
    """Keep CSV cells inert in spreadsheets: no control characters, no formula prefix (after whitespace)."""
    text = "".join(ch for ch in str(text) if ch >= " " and ch != "\x7f")
    return "'" + text if text.lstrip()[:1] in ("=", "+", "-", "@") else text


def write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        for r in rows:
            w.writerow([clean(c) for c in r])


def build(artex_text, nemesiis_text, today):
    stats = {k: 0 for k in ("artex_dropped_invalid_or_nonpublic", "artex_dropped_review_expired",
                            "artex_dropped_no_valid_review_date", "nemesiis_dropped_invalid_or_nonpublic")}
    artex = parse_artex(artex_text, today, stats) if artex_text is not None else {}
    nem = parse_nemesiis(nemesiis_text, stats) if nemesiis_text is not None else []
    added = today.isoformat()
    infra = {}
    for net in sorted(artex):
        infra.setdefault(net, ARTEX_SOURCE)
    for net in nem:
        infra.setdefault(net, NEMESIIS_SOURCE)
    # 2026-12-13: the two Sentinel watchlists hold SINGLE addresses only (AIA-11 matches by equality; a CIDR row would
    # silently never match). Networks stay in aia_agentic_infra.csv (LogScale mode=cidr); the omitted count is reported.
    stats["artex_cidr_omitted_from_sentinel_watchlist"] = sum(1 for n in artex if not single_address(n))
    stats["nemesiis_cidr_omitted_from_sentinel_watchlist"] = sum(1 for n in nem if not single_address(n))
    out = {
        "aia_agentic_infra.csv": (["ip", "source", "added"], [[n, s, added] for n, s in sorted(infra.items())]),
        "ARTEX_AI.csv": (["ip", "cluster", "source", "added"],
                         [[n, c, ARTEX_SOURCE, added] for n, c in sorted(artex.items()) if single_address(n)]),
        "NemesIIS_IOC.csv": (["ip", "category", "source", "added"],
                             [[n, "nemesiis-post-exploitation", NEMESIIS_SOURCE, added] for n in nem if single_address(n)]),
    }
    return out, stats


SENTINEL_WATCHLISTS = {"ARTEX_AI.csv": "artex_cidr_omitted_from_sentinel_watchlist",
                       "NemesIIS_IOC.csv": "nemesiis_cidr_omitted_from_sentinel_watchlist"}


def single_address(value):
    """True when value (as normalised by public_net) is ONE address, not a network."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def cidr_note(stats):
    """The NOTE line for network entries left out of the Sentinel watchlists, or "" when none were."""
    parts = ["%s: %d" % (name, stats[key]) for name, key in SENTINEL_WATCHLISTS.items() if stats.get(key)]
    if not parts:
        return ""
    return ("NOTE: %d network (CIDR) entr%s left out of the Sentinel watchlists (%s): Sentinel AIA-11 matches single "
            "addresses only. They are in aia_agentic_infra.csv (LogScale matches it with mode=cidr)."
            % (sum(stats[k] for k in SENTINEL_WATCHLISTS.values()),
               "y" if sum(stats[k] for k in SENTINEL_WATCHLISTS.values()) == 1 else "ies", ", ".join(parts)))


def selftest():
    global EXCLUDE
    today = _dt.date(2026, 12, 13)
    artex = ("ip,cluster,review_by\n"
             "8.8.8.8,farm-a,2026-12-20\n"          # public, valid
             "10.1.2.3,farm-a,2026-12-20\n"         # private: dropped
             "1.1.1.1,farm-b,2026-12-01\n"          # review date passed: dropped
             "not-an-ip,farm-c,2026-12-20\n"        # invalid: dropped
             "192.0.2.5,doc,2026-12-20\n"           # documentation range: dropped
             "8.8.8.9,farm-d,\n"                    # no review date: dropped
             "8.26.56.26,=HYPERLINK(x),2026-12-20\n"   # formula label: neutralised
             "8.27.0.0/24,farm-e,2026-12-20\n"      # network: LogScale list only, not the Sentinel watchlist
             "8.27.1.1/32,farm-f,2026-12-20\n")     # a /32 is a single address: kept everywhere
    bad = ["127.0.0.1", "=1+1", "0.0.0.0/0", "1.0.0.0/8", "5f00::1", "2001:db8::1", "8.8.4.4"]  # 8.8.4.4 = own net
    good = ["8.8.8.8", "9.9.9.0/24"] + ["8.34.%d.%d" % (i, j) for i in range(1, 7) for j in range(1, 13)]
    nem = "# comment\n" + "\n".join(bad + good) + "\n"
    ok = True
    EXCLUDE = [ipaddress.ip_network("8.8.4.0/24")]
    try:
        out, stats = build(artex, nem, today)
    finally:
        EXCLUDE = []
    infra = [r[0] for r in out["aia_agentic_infra.csv"][1]]
    ok &= "8.8.4.4" not in infra and "8.26.56.26" in infra and "9.9.9.0/24" in infra
    ok &= not any(x in infra for x in ("127.0.0.1", "0.0.0.0/0", "1.0.0.0/8", "5f00::1", "2001:db8::1"))
    ok &= dict((r[0], r[1]) for r in out["aia_agentic_infra.csv"][1])["8.8.8.8"] == ARTEX_SOURCE
    ok &= "8.27.0.0/24" in infra and "8.27.1.1" in infra
    ok &= [r[0] for r in out["ARTEX_AI.csv"][1]] == ["8.26.56.26", "8.27.1.1", "8.8.8.8"]
    # 2026-12-13: the Sentinel watchlists hold single addresses only; the networks are counted and reported
    nem_watch = [r[0] for r in out["NemesIIS_IOC.csv"][1]]
    ok &= "9.9.9.0/24" not in nem_watch and "8.8.8.8" in nem_watch and len(nem_watch) == len(good) - 1
    ok &= all(single_address(r[0]) for f in SENTINEL_WATCHLISTS for r in out[f][1])
    note = cidr_note(stats)
    ok &= "2 network (CIDR) entries" in note and "ARTEX_AI.csv: 1" in note and "NemesIIS_IOC.csv: 1" in note
    ok &= cidr_note(dict(stats, artex_cidr_omitted_from_sentinel_watchlist=0,
                         nemesiis_cidr_omitted_from_sentinel_watchlist=0)) == ""
    ok &= not single_address("9.9.9.0/24") and single_address("2001:4860::8888")
    only_nets, _st = build(None, "9.9.9.0/24\n8.34.1.0/24\n", today)      # a networks-only feed: watchlist EMPTY
    ok &= only_nets["NemesIIS_IOC.csv"][1] == [] and len(only_nets["aia_agentic_infra.csv"][1]) == 2
    ok &= "=" not in dict((r[0], r[1]) for r in out["ARTEX_AI.csv"][1])["8.26.56.26"]
    ok &= stats == {"artex_dropped_invalid_or_nonpublic": 3, "artex_dropped_review_expired": 1,
                    "artex_dropped_no_valid_review_date": 1, "nemesiis_dropped_invalid_or_nonpublic": 7,
                    "artex_cidr_omitted_from_sentinel_watchlist": 1, "nemesiis_cidr_omitted_from_sentinel_watchlist": 1}
    ok &= clean("=cmd") == "'=cmd" and clean(" \t=cmd") == "' =cmd" and clean("8.8.8.8") == "8.8.8.8"
    for feed, kind in (("ip,cluster,review_by\n8.8.8.8,a\n", "artex"),                  # wrong column count
                       ("ip,cluster,review_by,review_by\n8.8.8.8,a,2020-01-01,2099-01-01\n", "artex"),  # dup header
                       ("127.0.0.1\n10.0.0.1\n8.8.8.8\n", "nemesiis")):            # mostly invalid
        try:
            if kind == "artex":
                parse_artex(feed, today, dict(stats))
            else:
                parse_nemesiis(feed, {"nemesiis_dropped_invalid_or_nonpublic": 0})
            ok = False
        except ValueError:
            pass
    print("SELFTEST OK" if ok else "SELFTEST FAIL")
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--out", help="output directory (created if missing)")
    ap.add_argument("--artex", default=ARTEX_URL, help="ARTEX feed: https URL or local file")
    ap.add_argument("--nemesiis", default=NEMESIIS_URL, help="NemesIIS feed: https URL or local file")
    ap.add_argument("--exclude", help="file of YOUR OWN networks (one IP/CIDR per line); any feed entry overlapping "
                    "them is dropped. Required unless --no-own-networks is given")
    ap.add_argument("--no-own-networks", action="store_true",
                    help="acknowledge that you have no own public networks to protect (not recommended)")
    ap.add_argument("--selftest", action="store_true", help="run the built-in tests and exit")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if not a.out:
        ap.error("--out is required")
    if not a.exclude and not a.no_own_networks:
        ap.error("give --exclude FILE with your own public networks (so a bad feed can never list them), "
                 "or --no-own-networks to confirm you have none")
    global EXCLUDE
    if a.exclude:
        try:
            EXCLUDE = load_exclusions(a.exclude)
        except Exception as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1
    try:
        artex_text = read_source(a.artex)
        nem_text = read_source(a.nemesiis)
    except Exception as exc:  # network or file problem: never write partial lists
        print("error: could not read a feed: %s" % exc, file=sys.stderr)
        return 1
    out, stats = build(artex_text, nem_text, _dt.date.today())
    empty = [name for name, (_, rows) in out.items() if not rows]
    if empty:
        why = ["%s (all %d of its feed's entries are networks; Sentinel watchlists take single addresses only)"
               % (n, stats[SENTINEL_WATCHLISTS[n]]) if n in SENTINEL_WATCHLISTS and stats[SENTINEL_WATCHLISTS[n]] else n
               for n in empty]
        print("error: refusing to write empty list(s): %s" % ", ".join(why), file=sys.stderr)
        return 2
    # Each run writes a complete, NEW dated folder (never overwriting an earlier one): files are staged, checked,
    # and the folder is renamed into place in one step, so you only ever see a complete set. Upload from the newest.
    os.makedirs(a.out, exist_ok=True)
    final = os.path.join(a.out, _dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
    if os.path.exists(final):
        print("error: %s already exists; run again in a second" % final, file=sys.stderr)
        return 1
    stage = tempfile.mkdtemp(prefix=".aia-feed-", dir=a.out)
    try:
        for name, (header, rows) in out.items():
            write_csv(os.path.join(stage, name), header, rows)
            with open(os.path.join(stage, name), encoding="utf-8") as fh:
                if sum(1 for _ in fh) != len(rows) + 1:
                    raise IOError("staged file %s is incomplete" % name)
        os.rename(stage, final)
    except Exception as exc:
        shutil.rmtree(stage, ignore_errors=True)
        print("error: could not write the lists; no new folder was created: %s" % exc, file=sys.stderr)
        return 1
    print("wrote %s" % final)
    for name, (_, rows) in out.items():
        print("%-24s %6d rows" % (name, len(rows)))
    for k, v in stats.items():
        print("%-46s %6d" % (k, v))
    note = cidr_note(stats)
    if note:
        print(note)
        print(note, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
