#!/usr/bin/env python3
"""gen_hosting_keys.py - build the LogScale lookup aia_hosting_keys.csv from aia_asset_class.csv (Role hosting = alert only).

Design decision 2026-12-13 + review: a shared / student web hosting server (inventory `role`: a whole
`;`-separated role equal to `hosting`, any case) gets no automated action of any kind. LogScale cannot follow an alias chain inside one query, so this
script resolves it once, offline, from the inventory:
  * every row links its `host` (full name and short name) and its `ip`;
  * the alias closure runs over ALL rows - a row without a class (an old name, a second address) still links;
  * every key (name, short name, address) of a closure that holds at least one hosting row is written;
  * the marker row `__aia_hosting_keys__` is always written: the queries fail closed (no block) when it is missing.
Re-run it and upload the result together with every upload of aia_asset_class.csv.

review 4: an optional third argument also writes the ADDRESS keys only, one per line, plus the marker address
192.0.0.170/32 - the FortiSIEM / FortiGate list `AIA-Hosting-Addresses` (no marker = no block).

Usage:  python3 -I gen_hosting_keys.py aia_asset_class.csv aia_hosting_keys.csv [aia_hosting_addresses.txt]
"""
import collections
import csv
import ipaddress
import sys


def role_is_hosting(v):
    """review 2026-12-13: the Role cell is split on ';', each role trimmed and compared WHOLE, case-insensitive,
    to `hosting` (` Hosting ;iis` = hosting; `non-hosting`, `webhosting` = not)."""
    return any(x.strip().lower() == "hosting" for x in str(v or "").split(";"))


MARKER = "__aia_hosting_keys__"


def is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def canon_ip(v):
    """review 10 2026-12-13: one spelling per address - ipaddress's canonical text (lower case, IPv6 compressed), an
    IPv4-mapped IPv6 address as its IPv4 form (2001:0DB8:0:0:0:0:0:1 -> 2001:db8::1, ::ffff:192.0.2.1 -> 192.0.2.1)."""
    a = ipaddress.ip_address(v)
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a)


def keys_of(row):
    out = []
    h = (row.get("host") or "").strip().lower().rstrip(".")
    if h and is_ip(h):
        h = canon_ip(h)                          # review 10: one spelling per address
    if h:
        out.append(h)
        if not is_ip(h) and "." in h:            # review 3: a real address parse, never a hex-and-dots guess
            out.append(h.split(".")[0])
    ip = (row.get("ip") or "").strip().lower()
    if ip and is_ip(ip):
        ip = canon_ip(ip)                        # review 10: one spelling per address
    if ip:
        out.append(ip)
    return out


def hosting_keys(rows):
    links, seeds = collections.defaultdict(set), set()
    for r in rows:
        ks = keys_of(r)
        for k in ks:
            links[k].update(ks)
        if role_is_hosting(r.get("role")):
            seeds.update(ks)
    seen, todo = set(), list(seeds)
    while todo:
        x = todo.pop()
        if x not in seen:
            seen.add(x)
            todo.extend(links.get(x, ()))
    return sorted(seen)


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8-sig", newline="") as fh:
        rows = [{(k or "").strip().lower(): v for k, v in r.items()} for r in csv.DictReader(fh)]
    keys = hosting_keys(rows)
    with open(argv[2], "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["key", "reason"])
        w.writerow([MARKER, "marker row: keep it (a missing marker = every AIA block fails closed)"])
        for k in keys:
            w.writerow([k, "role hosting (alias closure): alert only"])
    print("%d hosting key(s) written to %s" % (len(keys), argv[2]))
    if len(argv) == 4:
        addrs = [k for k in keys if is_ip(k)]
        with open(argv[3], "w", encoding="utf-8") as fh:
            fh.write("192.0.0.170/32\n")              # marker: a list without it = no block (FortiSIEM / FortiGate)
            fh.writelines("%s\n" % a for a in addrs)
        print("%d hosting address(es) + marker written to %s" % (len(addrs), argv[3]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
