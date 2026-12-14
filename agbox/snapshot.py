#!/usr/bin/env python3
"""Build the local data snapshot once at t0 (needs Internet through the NAT adapter).

Usage:  python3 snapshot.py --from out.json [--dir snapshot]

For every application CPE (vendor:product) seen in a discovery run, it downloads
all CVEs of that product from the NVD API 2.0, then the EPSS score of each CVE
from the FIRST EPSS API and the CISA KEV catalogue. The scan itself reads only
these files, so no lookups go over the network during a scan.
"""
import argparse
import json
import os
import time
import urllib.parse
import urllib.request

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPE = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
EPSS = "https://api.first.org/data/v1/epss"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = {"User-Agent": "AgBox/0.1"}


def get_json(url, headers=None, tries=4):
    h = dict(UA)
    h.update(headers or {})
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                return json.load(r)
        except Exception as e:  # NVD often answers 403/503 when busy: wait and retry
            wait = 10 * (i + 1)
            print(f"    ! {e} - retry in {wait} s")
            time.sleep(wait)
    raise RuntimeError(f"giving up on {url}")


def products_from_scan(path):
    """vendor:product pairs of application CPEs that carry a version."""
    with open(path) as f:
        services = json.load(f)["services"]
    prods = set()
    for s in services:
        for c in s["cpe"]:
            parts = c.replace("cpe:/", "").split(":")
            if len(parts) >= 4 and parts[0] == "a" and parts[3]:
                prods.add((parts[1], parts[2]))
    return sorted(prods)


def slim(cve):
    """Keep only what the matcher and the risk engine need."""
    m = cve.get("metrics", {})
    cvss = None
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        if m.get(key):
            prim = [x for x in m[key] if x.get("type") == "Primary"] or m[key]
            cvss = {"version": ver, "score": prim[0]["cvssData"]["baseScore"],
                    "vector": prim[0]["cvssData"].get("vectorString", "")}
            break
    matches = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            if node.get("negate"):
                continue
            for cm in node.get("cpeMatch", []):
                if cm.get("vulnerable"):
                    matches.append({k: cm[k] for k in (
                        "criteria", "versionStartIncluding", "versionStartExcluding",
                        "versionEndIncluding", "versionEndExcluding") if k in cm})
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"id": cve["id"], "published": cve.get("published", ""), "cvss": cvss,
            "match": matches, "status": cve.get("vulnStatus", ""), "desc": desc[:300]}


def vendors_for(product, headers, pause, max_pages=5):
    """All NVD vendors that publish a CPE with this product name: the set kappa of eq. (14).
    Nmap's CPE vendor is often not NVD's (vsftpd:vsftpd vs beasts:vsftpd, mysql vs oracle)."""
    vendors, queries = set(), 0
    for params in ({"cpeMatchString": f"cpe:2.3:a:*:{product}"}, {"keywordSearch": product}):
        start, total = 0, None
        try:
            while (total is None or start < total) and queries < max_pages * 2:
                q = urllib.parse.urlencode(dict(params, resultsPerPage=10000, startIndex=start))
                data = get_json(f"{NVD_CPE}?{q}", headers, tries=2)
                queries += 1
                total = data.get("totalResults", 0)
                for item in data.get("products", []):
                    parts = item["cpe"]["cpeName"].split(":")
                    if parts[2] == "a" and parts[4] == product:
                        vendors.add(parts[3])
                start += data.get("resultsPerPage", 10000) or 10000
                time.sleep(pause)
        except RuntimeError:
            pass
        if vendors:
            break
    return vendors, queries


def fetch_product(vendor, product, headers, pause):
    out, start, total, queries = [], 0, None, 0
    while total is None or start < total:
        q = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}",
                                    "resultsPerPage": 2000, "startIndex": start})
        data = get_json(f"{NVD}?{q}", headers)
        queries += 1
        total = data.get("totalResults", 0)
        out += [slim(v["cve"]) for v in data.get("vulnerabilities", [])]
        start += data.get("resultsPerPage", 2000) or 2000
        time.sleep(pause)  # 5 requests per rolling 30 s without a key
    return out, queries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="src", required=True, help="out.json of a discovery run")
    ap.add_argument("--dir", default="snapshot")
    args = ap.parse_args()
    os.makedirs(args.dir, exist_ok=True)

    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    pause = 0.6 if key else 6.0

    t0 = time.time()
    n_q = 0
    all_ids = set()
    seen = products_from_scan(args.src)
    aliases = {}
    print(f"[*] {len(seen)} products: " + ", ".join(f"{v}:{p}" for v, p in seen))

    def save(vendor, product, cves):
        all_ids.update(c["id"] for c in cves)
        with open(os.path.join(args.dir, f"nvd_{vendor}_{product}.json"), "w") as f:
            json.dump(cves, f)

    for vendor, product in seen:
        cves, q = fetch_product(vendor, product, headers, pause)
        n_q += q
        save(vendor, product, cves)
        print(f"    {vendor}:{product}: {len(cves)} CVEs ({q} queries)")
        aliases[product] = [vendor]
        if cves:
            continue
        # Nmap's vendor name has no CVEs in NVD: look for the vendor names NVD uses
        found, q = vendors_for(product, headers, pause)
        n_q += q
        found.discard(vendor)
        for alt in sorted(found):
            cves, q = fetch_product(alt, product, headers, pause)
            n_q += q
            save(alt, product, cves)
            print(f"      alias {alt}:{product}: {len(cves)} CVEs ({q} queries)")
        if found:
            aliases[product] = sorted(found)
    with open(os.path.join(args.dir, "aliases.json"), "w") as f:
        json.dump(aliases, f, indent=1)
    prods = sorted({(v, p) for p, vs in aliases.items() for v in vs})
    t_nvd = time.time() - t0

    print(f"[*] EPSS for {len(all_ids)} CVEs ...")
    epss, ids = {}, sorted(all_ids)
    for i in range(0, len(ids), 80):
        batch = ids[i:i + 80]
        data = get_json(f"{EPSS}?" + urllib.parse.urlencode({"cve": ",".join(batch), "limit": 100}))
        for row in data.get("data", []):
            epss[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                                "date": row.get("date", "")}
        time.sleep(1)
    with open(os.path.join(args.dir, "epss.json"), "w") as f:
        json.dump(epss, f)

    print("[*] CISA KEV catalogue ...")
    kev = get_json(KEV)
    kev_ids = sorted(v["cveID"] for v in kev.get("vulnerabilities", []))
    with open(os.path.join(args.dir, "kev.json"), "w") as f:
        json.dump({"catalogVersion": kev.get("catalogVersion"), "ids": kev_ids}, f)

    meta = {"t0": time.strftime("%Y-%m-%dT%H:%M:%S"), "products": [f"{v}:{p}" for v, p in prods],
            "nvd_queries": n_q, "nvd_seconds": round(t_nvd, 1), "cves": len(all_ids),
            "epss_scored": len(epss), "kev_catalog": kev.get("catalogVersion"), "kev_size": len(kev_ids)}
    with open(os.path.join(args.dir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print("[+] snapshot ready:", json.dumps(meta))


if __name__ == "__main__":
    main()
