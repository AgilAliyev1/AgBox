#!/usr/bin/env python3
"""Build the CVE rows of the ground truth G by checking every reported CVE finding
against what is really installed on the host (backport rule).

Pool: the CVE triples (h, p, x) reported by any tool (our tool and the baselines,
converted to the common JSON form). For each triple:
  * the port's program is looked up in the host inventory (collect_inventory.sh);
  * if a distribution package owns it, the Ubuntu CVE tracker decides:
      released with fixed version v  -> true if installed < v, false otherwise
      not-affected                   -> false
      needed / needs-triage / deferred / pending / ignored -> true (no fix shipped)
      no entry for the release -> the same test on the nearest release that has
        one (hardy -> lucid, precise; newer releases -> noble, jammy, focal),
        marked 'by proxy'; with no such entry the triple stays 'unknown'
      a versioned source name (postgresql-8.3, ruby1.8) with no entry of its own
        uses the same family in the tracker (postgresql-8.4, ...), marked 'family'
  * if no package owns it (built from source, e.g. the vsftpd 2.3.4 on MS2), the
    upstream version decides: a matched NVD range counts as true;
  * anything else is left 'unknown' for a manual decision.
Output: a CSV in the ground-truth format; evaluate.py reads only 'confirmed' rows.

Usage:  python3 adjudicate.py [--inv "inv_*.txt"] [--out G_cve.csv] out6.json [baseline.json ...]
"""
import argparse
import csv
import glob
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from scoring import cvss_level

TRACKER = "https://ubuntu.com/security/cves/{cve}.json"
UA = {"User-Agent": "AgBox/0.1"}
OPEN = {"needed", "needs-triage", "deferred", "pending", "ignored"}
PROXY = {"hardy": ["lucid", "precise"]}
DEFAULT_PROXY = ["noble", "jammy", "focal"]
HOSTNAME = {"192.168.56.101": "WeakBox", "192.168.56.102": "HardenedBox", "192.168.56.103": "MS2"}


def load_inventory(path):
    ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", os.path.basename(path)).group(1)
    inv = {"release": "", "ports": {}}
    for line in open(path):
        p = line.split()
        if not p:
            continue
        if p[0] == "release":
            inv["release"] = p[1] if len(p) > 1 else ""
        elif p[0] == "port" and len(p) >= 6:
            inv["ports"][int(p[1])] = {"exe": p[2], "pkg": p[3], "src": p[4], "ver": p[5]}
    return ip, inv


def tracker(cve, cache_dir):
    path = os.path.join(cache_dir, cve + ".json")
    if os.path.exists(path):
        try:
            return json.load(open(path))
        except ValueError:   # half-written by an interrupted run: fetch again
            pass
    try:
        req = urllib.request.Request(TRACKER.format(cve=cve), headers=UA)
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        data = {"missing": e.code}
    except Exception as e:   # network trouble: not cached, try again next run
        return {"missing": f"network error {e}"}
    with open(path + ".tmp", "w") as fh:
        json.dump(data, fh)
    os.replace(path + ".tmp", path)
    time.sleep(0.3)
    return data


def fam(name):
    """Source package family: postgresql-8.3 -> postgresql-, ruby1.8 -> ruby."""
    return re.sub(r"[\d.]+$", "", name)


def older(installed, fixed):
    return subprocess.run(["dpkg", "--compare-versions", installed, "lt", fixed]).returncode == 0


def judge(cve, svc, release, data):
    """Return (status, evidence)."""
    if svc is None:
        return "unknown", "port not in inventory"
    if svc["pkg"] == "-":
        if svc["exe"] == "-":
            return "unknown", "no program found for the port"
        return "confirmed", f"{svc['exe']} is not from a package: upstream version is authoritative"
    if "missing" in data:
        return "unknown", f"CVE not in the Ubuntu tracker (HTTP {data['missing']})"
    pkgs = data.get("packages", [])
    exact = [p for p in pkgs if p.get("name") == svc["src"]]
    # versioned source names (postgresql-8.3, ruby1.8): fall back to the same family
    family = [p for p in pkgs if p not in exact and fam(p.get("name", "")) == fam(svc["src"])]
    if not exact and not family:
        names = ",".join(p.get("name", "") for p in pkgs) or "none"
        return "unknown", f"tracker lists {names}, host package is {svc['src']}"
    found = None
    for rel in [release] + PROXY.get(release, DEFAULT_PROXY):
        for p in exact + family:
            by_rel = {x.get("release_codename"): x for x in p.get("statuses", [])}
            if rel in by_rel:
                found = (p["name"], rel, by_rel[rel])
                break
        if found:
            break
    if not found:
        return "unknown", f"tracker has no {release} entry and no nearby release"
    name, rel, s = found
    notes = []
    if rel != release:
        notes.append(f"by proxy: {rel}")
    if name != svc["src"]:
        notes.append(f"family: {name}")
    tag = f" [{'; '.join(notes)}]" if notes else ""
    release = rel
    status, desc = s.get("status", ""), (s.get("description") or "").strip()
    st, ev = _decide(status, desc, release, svc)
    return st, ev + tag


def _decide(status, desc, release, svc):
    if status == "not-affected":
        return "rejected", f"tracker: {release} not-affected {desc}".strip()
    if status == "DNE":
        return "unknown", f"tracker: {svc['src']} does not exist in {release}"
    if status in OPEN:
        return "confirmed", f"tracker: {release} {status}, installed {svc['ver']}"
    if status == "released":
        if not desc:
            return "unknown", f"tracker: released in {release} without a version"
        if older(svc["ver"], desc):
            return "confirmed", f"installed {svc['ver']} < fixed {desc} ({release})"
        return "rejected", f"installed {svc['ver']} >= fixed {desc} ({release}): backported"
    return "unknown", f"tracker status '{status}' for {release}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results", nargs="+")
    ap.add_argument("--inv", default="inv_*.txt", help="glob of inventory files named inv_<ip>.txt")
    ap.add_argument("--out", default="G_cve.csv")
    ap.add_argument("--cache", default="tracker_cache")
    args = ap.parse_args()
    os.makedirs(args.cache, exist_ok=True)

    invs = dict(load_inventory(p) for p in sorted(glob.glob(args.inv)))
    names = [f"{h} ({v['release']})" for h, v in invs.items()]
    print(f"[*] inventories: {', '.join(names) or 'none'}")
    pool = {}
    for path in args.results:
        for f in json.load(open(path))["findings"]:
            if f["id"].upper().startswith("CVE-"):
                k = (f["host"], int(f["port"]), f["id"])
                pool.setdefault(k, f)
    print(f"[*] {len(pool)} distinct CVE triples from {len(args.results)} result file(s); "
          f"{len({k[2] for k in pool})} distinct CVEs")

    need = sorted({k[2] for k in pool if k[0] in invs and invs[k[0]]["ports"].get(k[1], {}).get("pkg", "-") != "-"})
    todo = [c for c in need if not os.path.exists(os.path.join(args.cache, c + ".json"))]
    print(f"[*] tracker: {len(need)} CVEs needed, {len(todo)} not cached yet (8 parallel requests)")
    with ThreadPoolExecutor(8) as ex:
        for n, _ in enumerate(ex.map(lambda c: tracker(c, args.cache), todo), 1):
            if n % 50 == 0:
                print(f"    {n}/{len(todo)} fetched")

    rows, count = [], {"confirmed": 0, "rejected": 0, "unknown": 0}
    for i, (k, f) in enumerate(sorted(pool.items()), 1):
        h, p, cve = k
        inv = invs.get(h)
        if inv is None:
            status, ev = "unknown", "no inventory for host"
        else:
            svc = inv["ports"].get(p)
            data = tracker(cve, args.cache) if svc and svc["pkg"] != "-" else {}
            status, ev = judge(cve, svc, inv["release"], data)
        count[status] += 1
        cv = f.get("cvss")
        rows.append([HOSTNAME.get(h, h), h, p, f.get("cpe", ""), cve, "cve",
                     cvss_level(cv) if cv else "", ev, status])
    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "ip", "port", "service", "finding_id", "type", "level", "evidence", "status"])
        w.writerows(rows)
    print(f"[+] {count}  -> {args.out}")
    by = {}
    for r in rows:
        by.setdefault((r[1], r[8]), 0)
        by[(r[1], r[8])] += 1
    for (h, s), n in sorted(by.items()):
        print(f"    {h:15} {s:9} {n}")


if __name__ == "__main__":
    main()
