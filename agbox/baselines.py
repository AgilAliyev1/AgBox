#!/usr/bin/env python3
"""Run the two lightweight baselines and convert their output to the common JSON form
read by evaluate.py ({"findings": [{host, port, id, type, ...}], "total_s", "n_dis"}).

B1  Nmap + vulners:  nmap -sS -sV -p<ports> -T4 --script vulners  (CVE findings only)
B2  SSLyze + ssh-audit on the TLS and SSH endpoints that B1's discovery found
    (rule findings R1-R7, R9-R11; mapped from the tools' own output, not from our code)

Usage:  python3 baselines.py b1 -t targets.txt -o b1_run1.json
        python3 baselines.py b2 --from b1_run1.json -o b2_run1.json
EPSS and KEV for B1's CVEs come from our snapshot, so AP_KEV is computed the same way.
"""
import argparse
import json
import os
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

STARTTLS = {"smtp": "smtp", "submission": "smtp", "ftp": "ftp", "postgresql": "postgres",
            "imap": "imap", "pop3": "pop3", "ldap": "ldap", "xmpp-client": "xmpp", "ms-wbt-server": "rdp"}
CBC = re.compile(r"-cbc$|^cbc|rijndael-cbc", re.I)


def b1(args):
    snap = args.snapshot
    epss = json.load(open(os.path.join(snap, "epss.json"))) if os.path.isdir(snap) else {}
    kev = set(json.load(open(os.path.join(snap, "kev.json")))["ids"]) if os.path.isdir(snap) else set()
    targets = [l.split("#")[0].strip() for l in open(args.targets) if l.split("#")[0].strip()]
    xml = args.out.replace(".json", ".xml")
    cmd = ["nmap", "-sS", "-sV", "-p", args.ports, "-T4", "--script", "vulners", "-oX", xml] + targets
    print("[*]", " ".join(cmd))
    t0 = time.time()
    subprocess.run(cmd, stdout=subprocess.DEVNULL, check=True)
    total = round(time.time() - t0, 2)
    root = ET.parse(xml).getroot()
    findings, services, hosts = [], [], []
    for h in root.iter("host"):
        if h.find("status").get("state") != "up":
            continue
        ip = h.find("address[@addrtype='ipv4']").get("addr")
        hosts.append(ip)
        for p in h.iter("port"):
            if p.find("state").get("state") != "open":
                continue
            port = int(p.get("portid"))
            sv = p.find("service")
            services.append({"host": ip, "port": port, "proto": p.get("protocol"),
                             "name": sv.get("name", "") if sv is not None else "",
                             "tunnel": sv.get("tunnel", "") if sv is not None else ""})
            seen = set()
            for s in p.findall("script[@id='vulners']"):
                for t in s.iter("table"):
                    d = {e.get("key"): (e.text or "") for e in t.findall("elem")}
                    cve = d.get("id", "")
                    if d.get("type", "").lower() == "cve" and cve.startswith("CVE-") and cve not in seen:
                        seen.add(cve)
                        cv = float(d.get("cvss") or 0)
                        if cv > 0:
                            findings.append({"host": ip, "port": port, "id": cve, "type": "cve", "cvss": cv,
                                             "epss": epss.get(cve, {}).get("epss", 0.0), "kev": cve in kev})
    json.dump({"tool": "nmap+vulners", "hosts_up": hosts, "services": services, "findings": findings,
               "total_s": total, "n_dis": 0}, open(args.out, "w"), indent=2)
    print(f"[+] B1: {len(hosts)} host(s), {len(services)} service(s), {len(findings)} CVE finding(s) in {total} s -> {args.out}")


def sslyze_rules(r):
    """Map one SSLyze server result to rule ids."""
    out = set()
    sr = r.get("scan_result") or {}

    def accepted(key):
        x = (sr.get(key) or {}).get("result") or {}
        return [c["cipher_suite"]["name"] for c in x.get("accepted_cipher_suites", [])]
    if accepted("ssl_2_0_cipher_suites"):
        out.add("R1")
    if accepted("ssl_3_0_cipher_suites"):
        out.add("R2")
    if accepted("tls_1_0_cipher_suites") or accepted("tls_1_1_cipher_suites"):
        out.add("R3")
    names, dh = [], []
    for key in ("ssl_2_0_cipher_suites", "ssl_3_0_cipher_suites", "tls_1_0_cipher_suites",
                "tls_1_1_cipher_suites", "tls_1_2_cipher_suites", "tls_1_3_cipher_suites"):
        x = (sr.get(key) or {}).get("result") or {}
        for c in x.get("accepted_cipher_suites", []):
            names.append(c["cipher_suite"]["name"])
            ek = c.get("ephemeral_key") or {}
            if ek.get("type_name") == "DH" or "DH" == str(ek.get("type")):
                dh.append(ek.get("size") or 0)
    if any("RC4" in n for n in names):
        out.add("R4")
    if any(re.search(r"NULL|EXPORT|_anon_|ADH|AECDH", n) for n in names):
        out.add("R5")
    if any("3DES" in n or "DES_EDE" in n or "DES_192" in n for n in names):
        out.add("R6")
    if any(0 < s <= 1024 for s in dh):
        out.add("R7")
    ci = (sr.get("certificate_info") or {}).get("result") or {}
    for dep in ci.get("certificate_deployments", [])[:1]:
        chain = dep.get("received_certificate_chain") or []
        if chain:
            leaf = chain[0]
            if leaf.get("subject", {}).get("rfc4514_string") == leaf.get("issuer", {}).get("rfc4514_string"):
                out.add("R10")
            if leaf.get("not_valid_after") and leaf["not_valid_after"][:10] < time.strftime("%Y-%m-%d"):
                out.add("R10")
            pk = leaf.get("public_key") or {}
            if pk.get("algorithm") == "_RSAPublicKey" or "RSA" in str(pk.get("algorithm")):
                if (pk.get("key_size") or 4096) < 2048:
                    out.add("R11")
            sig = str((leaf.get("signature_hash_algorithm") or {}).get("name", "")).lower()
            if sig in ("sha1", "md5"):
                out.add("R11")
    return out


def ssh_rules(j):
    out = set()
    kex = [k.get("algorithm", "") for k in j.get("kex", [])]
    enc = [k.get("algorithm", "") for k in j.get("enc", [])]
    mac = [k.get("algorithm", "") for k in j.get("mac", [])]
    key = [k.get("algorithm", "") for k in j.get("key", [])]
    if any(k in ("diffie-hellman-group1-sha1",) for k in kex):
        out.add("R7")
    for k in j.get("kex", []):     # group exchange with a 1024-bit modulus
        if "group-exchange" in k.get("algorithm", "") and 0 < (k.get("keysize") or 9999) <= 1024:
            out.add("R7")
    if any(CBC.search(e) for e in enc) or any("md5" in m for m in mac) or "ssh-rsa" in key:
        out.add("R9")
    if str(j.get("banner", {}).get("protocol", "")).startswith("1"):
        out.add("R8")
    return out


def b2(args):
    prev = json.load(open(args.src))
    services = prev["services"]
    findings, t0 = [], time.time()
    tmp = tempfile.mkdtemp()
    for s in services:
        name, h, p = s["name"], s["host"], s["port"]
        rules = set()
        if s.get("tunnel") == "ssl" or name in ("https", "ssl") or name in STARTTLS:
            cmd = ["sslyze", f"{h}:{p}", "--json_out", os.path.join(tmp, "s.json")]
            if s.get("tunnel") != "ssl" and name in STARTTLS:
                cmd += ["--starttls", STARTTLS[name]]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)
            try:
                for r in json.load(open(os.path.join(tmp, "s.json"))).get("server_scan_results", []):
                    if r.get("scan_status") == "COMPLETED":
                        rules |= sslyze_rules(r)
            except (OSError, ValueError):
                pass
        if name == "ssh":
            r = subprocess.run(["ssh-audit", "-j", "-p", str(p), h], capture_output=True, text=True, timeout=300)
            try:
                rules |= ssh_rules(json.loads(r.stdout))
            except ValueError:
                pass
        for rid in sorted(rules):
            findings.append({"host": h, "port": p, "id": rid, "type": "rule"})
        if rules:
            print(f"    {h}:{p} {name}: {' '.join(sorted(rules))}")
    total = round(time.time() - t0, 2)
    json.dump({"tool": "sslyze+ssh-audit", "findings": findings, "total_s": total, "n_dis": 0,
               "discovery_from": args.src}, open(args.out, "w"), indent=2)
    print(f"[+] B2: {len(findings)} rule finding(s) in {total} s (plus discovery time of {args.src}) -> {args.out}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("b1")
    a.add_argument("-t", "--targets", required=True)
    a.add_argument("-o", "--out", default="b1_run1.json")
    a.add_argument("--ports", default="1-65535")
    a.add_argument("--snapshot", default="snapshot")
    b = sub.add_parser("b2")
    b.add_argument("--from", dest="src", required=True)
    b.add_argument("-o", "--out", default="b2_run1.json")
    args = ap.parse_args()
    b1(args) if args.cmd == "b1" else b2(args)


if __name__ == "__main__":
    main()
