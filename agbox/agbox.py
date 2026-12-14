#!/usr/bin/env python3
"""AgBox: entry point (Algorithm 1). Steps 1-6 = scope, discovery, CVE matching, crypto rules, config checks, liveness, scoring and report."""
import argparse
import json
import os
import sys
import time

from scope import load_profile, load_targets, check_scope, ScopeError
from discover import discover
from cve_match import Snapshot, match_all
import tls_checks
import ssh_checks
import config_checks
import liveness
import scoring
import report


def main():
    ap = argparse.ArgumentParser(description="Lightweight network vulnerability and crypto-configuration scanner")
    ap.add_argument("-t", "--targets", required=True, help="file with one IP or CIDR per line")
    ap.add_argument("-p", "--profile", default="profile.json")
    ap.add_argument("-s", "--snapshot", default="snapshot", help="folder built by snapshot.py")
    ap.add_argument("-o", "--out", default="out.json")
    ap.add_argument("-r", "--report", default="report.html")
    ap.add_argument("--lam", type=float, help="risk weight lambda in r_f (default: profile value)")
    ap.add_argument("--reuse", help="skip discovery and reuse the services of an earlier out.json (testing only)")
    args = ap.parse_args()

    profile = load_profile(args.profile)
    targets = load_targets(args.targets)
    try:
        check_scope(targets, profile["allowed_range"])
    except ScopeError as e:
        print(f"[!] scan refused: {e}", file=sys.stderr)
        sys.exit(2)

    timing = {}
    t0 = time.time()
    print(f"[*] discovering services on {len(targets)} target(s) ...")
    if args.reuse:
        prev = json.load(open(args.reuse))
        hosts_up, services = prev["hosts_up"], prev["services"]
    else:
        hosts_up, services = discover(targets, profile)
    timing["discovery_s"] = round(time.time() - t0, 2)
    print(f"[+] {len(hosts_up)} host(s) up, {len(services)} open service(s) in {timing['discovery_s']} s")

    findings, notes, snap_meta = [], [], None
    if os.path.isdir(args.snapshot):
        t1 = time.time()
        snap = Snapshot(args.snapshot)
        snap_meta = snap.meta
        cve_findings, notes = match_all(services, snap)
        findings += cve_findings
        timing["cve_match_s"] = round(time.time() - t1, 3)
        print(f"[+] {len(cve_findings)} CVE finding(s) ({sum(f['uncertain'] for f in cve_findings)} uncertain)")
    else:
        print(f"[!] no snapshot folder '{args.snapshot}': CVE matching skipped (run snapshot.py first)")

    t2 = time.time()
    print("[*] TLS checks (SSLyze) ...")
    tls_f, tls_sum, tls_eps = tls_checks.check_all(services, profile["timeout"])
    print(f"[+] {len(tls_f)} TLS rule finding(s) on {len(tls_sum)} of {len(tls_eps)} TLS endpoint(s)")
    print("[*] SSH checks ...")
    ssh_f, ssh_sum = ssh_checks.check_all(services, profile["timeout"])
    print(f"[+] {len(ssh_f)} SSH rule finding(s)")
    findings += tls_f + ssh_f
    timing["crypto_s"] = round(time.time() - t2, 2)

    t3 = time.time()
    print("[*] configuration checks (Q1-Q3) ...")
    cfg_f, cfg_skipped = config_checks.check_all(services, profile["a_max"], profile["timeout"])
    findings += cfg_f
    timing["config_s"] = round(time.time() - t3, 2)
    print(f"[+] {len(cfg_f)} configuration finding(s)")
    for sk in cfg_skipped:
        print(f"    ! {sk['host']}:{sk['port']} Q2 skipped ({sk['skipped']})")

    # Algorithm 1 line 18: liveness probe after the active checks on each host
    ports_by_host = liveness.open_ports_by_host(services)
    disrupted = [h for h in hosts_up if not liveness.alive(h, ports_by_host.get(h, []), profile["timeout"])]
    n_dis = len(disrupted)
    if n_dis:
        print(f"[!] {n_dis} host(s) stopped answering after checks: {', '.join(disrupted)}")
    else:
        print("[+] liveness OK: no host disrupted (N_dis = 0)")

    # Block 6: scoring and the two ordered lists
    lam = args.lam if args.lam is not None else profile.get("lambda", 0.5)
    cves, rules, apk = scoring.score(findings, lam)
    print(f"[+] lambda = {lam}: {len(rules)} rule/check finding(s), {len(cves)} CVE finding(s), AP_KEV = {apk}")
    for i, f in enumerate(cves[:10], 1):
        print(f"    {i:2}. r={f['r']:.3f} {f['level']:8} {f['host']}:{f['port']} {f['id']} "
              f"cvss={f['cvss']} epss={f['epss']:.3f}{' KEV' if f['kev'] else ''}")

    result = {
        "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t0)),
        "targets": targets, "hosts_up": hosts_up, "services": services,
        "findings": rules + cves, "lambda": lam, "ap_kev": apk, "notes": notes, "snapshot": snap_meta,
        "tls": tls_sum, "ssh": ssh_sum, "n_dis": n_dis, "disrupted": disrupted,
        "timing": timing, "total_s": round(time.time() - t0, 2),
    }
    with open(args.out, "w") as f:
        json.dump(result, f, indent=2)
    report.write_html(args.report, result, cves, rules, lam)
    print(f"[+] written {args.out} and {args.report}")


if __name__ == "__main__":
    main()
