#!/usr/bin/env python3
"""Build the validation set V for choosing lambda* (eq. 22). Run once, online.

V = every CVE published in the chosen years (default 2023 and 2024) that has a CVSS
score above 0, with its EPSS score and KEV flag, minus every CVE that appears in the
lab snapshot. So V never contains a CVE of the test lab, and lambda* is fixed before
the test lab is scored.

Usage:  python3 build_validation.py [--years 2023 2024] [--snapshot snapshot] [--dir validation]
"""
import argparse
import csv
import glob
import gzip
import io
import json
import os
import time
import urllib.request

from snapshot import slim, UA

NVD_FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
GVM_COPY = "/var/lib/gvm/scap-data/nvdcve-2.0-{year}.json.gz"   # same NVD file, kept by OpenVAS
EPSS_CSV = ["https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            "https://epss.cyentia.com/epss_scores-current.csv.gz"]


def download(url, path):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=300) as r, open(path + ".part", "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
    os.replace(path + ".part", path)   # a broken download never looks finished


def nvd_year(year, d):
    path = os.path.join(d, f"nvdcve-2.0-{year}.json.gz")
    if not os.path.exists(path):
        try:
            print(f"[*] downloading NVD feed {year} ...")
            download(NVD_FEED.format(year=year), path)
            src = "nvd.nist.gov"
        except Exception as e:
            alt = GVM_COPY.format(year=year)
            if not os.path.exists(alt):
                raise SystemExit(f"[!] NVD feed {year} not available ({e}) and no local copy at {alt}")
            print(f"    ! download failed ({e}); using the local copy {alt}")
            path, src = alt, "gvm scap-data copy of the NVD feed"
    else:
        src = "cached file"
    with gzip.open(path, "rt", encoding="utf-8") as f:
        data = json.load(f)
    return [slim(v["cve"]) for v in data.get("vulnerabilities", [])], src


def epss_all(d):
    path = os.path.join(d, "epss_scores-current.csv.gz")
    if not os.path.exists(path):
        for url in EPSS_CSV:
            try:
                print(f"[*] downloading EPSS scores from {url} ...")
                download(url, path)
                break
            except Exception as e:
                print(f"    ! {e}")
        else:
            raise SystemExit("[!] could not download the EPSS score file")
    scores, score_date = {}, ""
    with gzip.open(path, "rt") as f:
        first = f.readline()
        if first.startswith("#"):   # '#model_version:...,score_date:2026-12-01T...'
            score_date = first.strip().split("score_date:")[-1]
        else:
            f = io.StringIO(first + f.read())
        for row in csv.DictReader(f):
            scores[row["cve"]] = float(row["epss"])
    return scores, score_date


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--years", nargs="+", type=int, default=[2023, 2024])
    ap.add_argument("--snapshot", default="snapshot")
    ap.add_argument("--dir", default="validation")
    args = ap.parse_args()
    os.makedirs(args.dir, exist_ok=True)

    lab_ids = set()
    for p in glob.glob(os.path.join(args.snapshot, "nvd_*.json")):
        lab_ids |= {c["id"] for c in json.load(open(p))}
    kev = json.load(open(os.path.join(args.snapshot, "kev.json")))
    kev_ids = set(kev["ids"])
    print(f"[+] {len(lab_ids)} lab CVEs to exclude; KEV catalog {kev['catalogVersion']} ({len(kev_ids)} entries)")

    epss, epss_date = epss_all(args.dir)
    print(f"[+] EPSS scores for {len(epss)} CVEs (score date {epss_date or 'unknown'})")

    V, sources, dropped = [], {}, {"lab": 0, "rejected": 0, "no_cvss": 0, "no_epss": 0}
    for y in args.years:
        cves, sources[y] = nvd_year(y, args.dir)
        for c in cves:
            if c["id"] in lab_ids:
                dropped["lab"] += 1
            elif c["status"] == "Rejected":
                dropped["rejected"] += 1
            elif c["cvss"] is None or c["cvss"]["score"] <= 0:
                dropped["no_cvss"] += 1
            elif c["id"] not in epss:
                dropped["no_epss"] += 1
            else:
                V.append({"id": c["id"], "cvss": c["cvss"]["score"], "cvss_version": c["cvss"]["version"],
                          "epss": epss[c["id"]], "kev": c["id"] in kev_ids})
        print(f"[+] {y}: {len(cves)} CVEs read ({sources[y]})")

    meta = {"built": time.strftime("%Y-%m-%dT%H:%M:%S"), "years": args.years, "size": len(V),
            "kev_in_V": sum(v["kev"] for v in V), "dropped": dropped, "nvd_source": sources,
            "epss_score_date": epss_date, "kev_catalog": kev["catalogVersion"]}
    with open(os.path.join(args.dir, "V.json"), "w") as f:
        json.dump({"meta": meta, "cves": V}, f)
    print("[+] validation set ready:", json.dumps(meta))


if __name__ == "__main__":
    main()
