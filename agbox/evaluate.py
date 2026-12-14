#!/usr/bin/env python3
"""Step 7: score one tool's scan results against the ground truth G (eqs. 4, 5, 7, 8, 10-12).

Each finding is the triple (h, p, x): host IP, port, finding id (CVE id, rule R1-R11 or
check Q1-Q3). Baseline outputs are first converted to the same JSON form
({"findings": [{host, port, id, type, ...}], "total_s": ..., "n_dis": ...}).

DR  = |F ∩ G| / |G|       FDR = |F \\ G| / |F|
AP_KEV over the tool's CVE list, at lambda* and at lambda = 1 (CVSS only)
T   = median scan time over the runs given;  T~ = T / T_OV
J   = 0.5 DR + 0.3 AP_KEV - 0.2 T~

Rows of status 'unknown' in G_cve.csv are excluded from both F and G.
While G has no CVE rows yet (CVE adjudication still to do), DR and FDR are reported for
rule and check findings only, and the CVE part is marked as not adjudicated.

Usage:  python3 evaluate.py --name tool out_run1.json [out_run2.json ...] --gt ground_truth_G.csv G_cve.csv
        [--lam 0.35] [--t-ov 1800] [--dr-ov 0.80]
"""
import argparse
import csv
import json
import statistics

from scoring import ap_kev

ALPHA, BETA, GAMMA = 0.5, 0.3, 0.2


def load_gt(paths):
    """confirmed rows form G; 'unknown' rows (truth not established) are left out of
    both F and G for every tool, so they count neither as hits nor as false findings."""
    G, U = set(), set()
    for path in paths:
        with open(path) as f:
            for row in csv.DictReader(f):
                k = (row["ip"].strip(), int(row["port"]), row["finding_id"].strip())
                st = row.get("status", "confirmed").strip()
                if st == "confirmed":
                    G.add(k)
                elif st == "unknown":
                    U.add(k)
    return G, U


def is_cve(x):
    return x[2].upper().startswith("CVE-")


def ap_for(cves, lam):
    ordered = sorted(cves, key=lambda f: (-(lam * f["cvss"] / 10 + (1 - lam) * f["epss"]), -f["cvss"], f["id"]))
    return ap_kev(ordered)


def detection(F, G):
    tp, fp, fn = F & G, F - G, G - F
    dr = len(tp) / len(G) if G else None
    fdr = len(fp) / len(F) if F else 0.0
    return {"G": len(G), "F": len(F), "TP": len(tp), "FP": len(fp), "FN": len(fn),
            "DR": round(dr, 4) if dr is not None else None, "FDR": round(fdr, 4)}, tp, fp, fn


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+", help="result JSON files of repeated runs of one tool (first one is scored)")
    ap.add_argument("--gt", nargs="+", default=["ground_truth_G.csv"], help="G files (rules/checks and G_cve.csv)")
    ap.add_argument("--name", default="tool")
    ap.add_argument("--lam", type=float, help="lambda* (default: the lambda stored in the run)")
    ap.add_argument("--t-ov", type=float, help="median OpenVAS scan time in seconds, for T~")
    ap.add_argument("--dr-ov", type=float, help="OpenVAS detection rate, for success criterion (i)")
    args = ap.parse_args()

    G, U = load_gt(args.gt)
    runs = [json.load(open(p)) for p in args.runs]
    run = runs[0]
    findings = run["findings"]
    F = {(f["host"], int(f["port"]), f["id"]) for f in findings} - U
    findings = [f for f in findings if (f["host"], int(f["port"]), f["id"]) not in U]

    G_cve = {g for g in G if is_cve(g)}
    G_rule = G - G_cve
    F_cve = {x for x in F if is_cve(x)}
    F_rule = F - F_cve

    res = {"name": args.name, "runs": len(runs), "excluded_unknown": len(U)}
    res["rules_checks"], tp, fp, fn = detection(F_rule, G_rule)
    cve_ready = bool(G_cve)
    if cve_ready:
        res["cve"], tp2, fp2, fn2 = detection(F_cve, G_cve)
        res["all"], tp, fp, fn = detection(F, G)
    else:
        res["cve"] = {"note": f"G has no CVE rows yet: {len(F_cve)} CVE findings not adjudicated"}
        res["all"] = res["rules_checks"]

    lam = args.lam if args.lam is not None else run.get("lambda", 0.5)
    cves = [f for f in findings if f["type"] == "cve"]
    if cve_ready:   # rank quality on the CVE findings that are real
        cves = [f for f in cves if (f["host"], int(f["port"]), f["id"]) in G_cve]
    res["lambda"] = lam
    res["AP_KEV_lambda"] = ap_for(cves, lam) if cves else None
    res["AP_KEV_cvss_only"] = ap_for(cves, 1.0) if cves else None
    res["AP_KEV_basis"] = "true CVE findings" if cve_ready else "all reported CVE findings (not adjudicated)"

    times = [r["total_s"] for r in runs if "total_s" in r]
    res["T_runs"] = times
    res["T_median"] = statistics.median(times) if times else None
    res["N_dis"] = max(r.get("n_dis", 0) for r in runs)
    if args.t_ov and res["T_median"] is not None:
        res["T_tilde"] = round(res["T_median"] / args.t_ov, 4)
        if res["all"]["DR"] is not None and res["AP_KEV_lambda"] is not None:
            res["J"] = round(ALPHA * res["all"]["DR"] + BETA * res["AP_KEV_lambda"] - GAMMA * res["T_tilde"], 4)

    crit = {}
    a = res["all"]
    crit["i_DR"] = (a["DR"] >= args.dr_ov - 0.10) if (args.dr_ov is not None and a["DR"] is not None) else "n/a"
    crit["i_FDR"] = a["FDR"] <= 0.10
    crit["ii_AP"] = (res["AP_KEV_lambda"] > res["AP_KEV_cvss_only"]) if res["AP_KEV_lambda"] is not None else "n/a"
    crit["iii_time"] = (res["T_median"] <= args.t_ov) if args.t_ov else "n/a"
    crit["iii_Ndis"] = res["N_dis"] == 0
    res["criteria"] = crit

    print(json.dumps(res, indent=2))
    with open(f"eval_{args.name}.json", "w") as f:
        json.dump(res, f, indent=2)
    with open(f"eval_{args.name}_matches.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["outcome", "host", "port", "finding_id"])
        for label, s in (("TP", tp), ("FP", fp), ("FN", fn)):
            for h, p, x in sorted(s):
                w.writerow([label, h, p, x])
    print(f"[+] written eval_{args.name}.json and eval_{args.name}_matches.csv")


if __name__ == "__main__":
    main()
