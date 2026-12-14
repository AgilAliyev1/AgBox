#!/usr/bin/env python3
"""Choose lambda* on the validation set V (eq. 22): the grid value with the highest AP_KEV^V.
Ties go to the larger lambda, which stays closer to plain CVSS.

Usage:  python3 tune_lambda.py [--v validation/V.json] [--write]   (--write stores lambda* in profile.json)
"""
import argparse
import json

from scoring import ap_kev

GRID = [round(0.05 * i, 2) for i in range(21)]


def ap_at(V, lam):
    for v in V:
        v["r"] = lam * v["cvss"] / 10.0 + (1.0 - lam) * v["epss"]
    # same tie-break as the report: r_f, then CVSS, then id
    return ap_kev(sorted(V, key=lambda v: (-v["r"], -v["cvss"], v["id"])))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v", default="validation/V.json")
    ap.add_argument("--profile", default="profile.json")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    data = json.load(open(args.v))
    V = data["cves"]
    print(f"[*] |V| = {len(V)}, KEV in V = {sum(v['kev'] for v in V)}")
    curve = {lam: ap_at(V, lam) for lam in GRID}
    best = max(GRID, key=lambda l: (curve[l], l))        # tie -> larger lambda
    for lam in GRID:
        print(f"    lambda={lam:4.2f}  AP_KEV^V={curve[lam]:.4f}{'   <- lambda*' if lam == best else ''}")
    print(f"[+] lambda* = {best}: AP_KEV^V = {curve[best]:.4f} vs CVSS only (lambda=1) {curve[1.0]:.4f}"
          f" and EPSS only (lambda=0) {curve[0.0]:.4f}")
    out = {"lambda_star": best, "curve": curve, "V_meta": data["meta"]}
    with open("lambda_star.json", "w") as f:
        json.dump(out, f, indent=2)
    if args.write:
        p = json.load(open(args.profile))
        p["lambda"] = best
        json.dump(p, open(args.profile, "w"), indent=2)
        print(f"[+] profile.json lambda set to {best}")


if __name__ == "__main__":
    main()
