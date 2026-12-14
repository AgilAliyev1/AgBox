#!/usr/bin/env python3
"""Convert an OpenVAS (GVM) XML report into the common result form used by evaluate.py:
{"findings": [{host, port, id, type, cvss, epss, kev, name}], "total_s", "n_dis"}.

* Every CVE reference of a result becomes one CVE finding (host, port, CVE id), with
  the NVT severity as its score; EPSS and KEV come from our snapshot so AP_KEV is
  computed the same way for both tools.
* Results about weak TLS/SSH settings or default logins are mapped to our rule and
  check ids (R1-R11, Q1-Q3) by the keywords below. Names that match nothing are
  listed in <out>_unmapped.txt for a manual look.
* total_s = scan_end - scan_start from the report.

Usage:  python3 openvas_convert.py report.xml -o openvas_run1.json [--snapshot snapshot]
"""
import argparse
import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime

# (rule id, regex on the NVT name, optional regex the result text must contain)
RULES = [
    ("R1", r"SSLv2|SSL/TLS: Deprecated", r"SSLv2"),
    ("R2", r"SSLv3|SSL/TLS: Deprecated|POODLE", r"SSLv3"),
    ("R3", r"TLSv1\.0|TLSv1\.1|Deprecated TLS", r"TLSv1\.0|TLSv1\.1"),
    ("R4", r"RC4|Weak Cipher Suites|Weak Encryption Cipher", r"RC4"),
    ("R5", r"SSL/TLS.*(NULL|EXPORT|Anonymous|FREAK|Weak Cipher Suites|Weak Encryption Cipher)", r"NULL|EXP|anon|ADH|AECDH"),
    ("R6", r"SWEET32|3DES|Weak Cipher Suites|Weak Encryption Cipher", r"3DES|DES-CBC3|DES_EDE"),
    ("R7", r"Diffie-Hellman|LOGJAM|DHE|Key Exchange \(KEX\)", r"1024|512|group1|group-exchange-sha1|LOGJAM"),
    ("R8", r"SSH Protocol Version 1|SSH-1|SSHv1", None),
    ("R9", r"Weak (Encryption|MAC|Host Key) Algorithm.*\(SSH\)", None),
    ("R10", r"Certificate Expired|Self[- ]Signed|Untrusted|Certificate.*(Wrong|Mismatch)", None),
    ("R11", r"Weak Signature Algorithm|less than 2048|Weak.*Key|Weak Hash Algorithm", None),
    ("Q1", r"Anonymous FTP", None),
    ("Q2", r"Default Credential|Default Password|Brute Force Logins|Default Login|weak password", None),
    ("Q3", r"Telnet", r"Telnet|unencrypted|cleartext"),
]
SSH_TLS_CERT = re.compile(r"SSL|TLS|SSH|Certificate|Cipher|Diffie|Telnet|FTP|Credential|Login|Password", re.I)


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("-o", "--out", default="openvas_run.json")
    ap.add_argument("--snapshot", default="snapshot")
    args = ap.parse_args()

    epss = json.load(open(os.path.join(args.snapshot, "epss.json")))
    kev = set(json.load(open(os.path.join(args.snapshot, "kev.json")))["ids"])
    root = ET.parse(args.report).getroot()
    rep = root if root.tag == "report" and root.find("results") is not None else root.find(".//report")
    if rep.find("report") is not None:      # GSA download wraps report in report
        rep = rep.find("report")

    findings, seen, unmapped = [], set(), {}
    for r in rep.iter("result"):
        host = (r.findtext("host") or "").strip()
        m = re.match(r"(\d+)/", r.findtext("port") or "")
        if not host or not m:
            continue                         # general/tcp etc.: no port, cannot be a (h, p, x) triple
        port = int(m.group(1))
        nvt = r.find("nvt")
        name = (nvt.findtext("name") if nvt is not None else "") or ""
        sev = float(r.findtext("severity") or 0)
        text = (r.findtext("description") or "") + " " + name
        refs = [x.get("id") for x in r.iter("ref") if (x.get("type") or "").lower() == "cve"]
        if nvt is not None and not refs:
            refs = [c.strip() for c in (nvt.findtext("cve") or "").split(",") if c.strip().startswith("CVE-")]
        for cve in refs:
            k = (host, port, cve)
            if k not in seen and sev > 0:
                seen.add(k)
                e = epss.get(cve, {}).get("epss", 0.0)
                findings.append({"host": host, "port": port, "id": cve, "type": "cve", "cvss": sev,
                                 "epss": e, "kev": cve in kev, "name": name})
        hit = False
        for rid, name_re, text_re in RULES:
            if re.search(name_re, name, re.I) and (text_re is None or re.search(text_re, text, re.I)):
                k = (host, port, rid)
                hit = True
                if k not in seen:
                    seen.add(k)
                    findings.append({"host": host, "port": port, "id": rid,
                                     "type": "rule" if rid[0] == "R" else "check", "name": name})
        if not hit and not refs and SSH_TLS_CERT.search(name):
            unmapped[name] = unmapped.get(name, 0) + 1

    start, end = ts(rep.findtext("scan_start")), ts(rep.findtext("scan_end"))
    total = (end - start).total_seconds() if start and end else None
    out = {"tool": "openvas", "report": os.path.basename(args.report), "findings": findings,
           "total_s": total, "n_dis": 0, "scan_start": rep.findtext("scan_start"), "scan_end": rep.findtext("scan_end")}
    json.dump(out, open(args.out, "w"), indent=2)
    with open(os.path.splitext(args.out)[0] + "_unmapped.txt", "w") as f:
        for n, c in sorted(unmapped.items(), key=lambda x: -x[1]):
            f.write(f"{c}\t{n}\n")
    nc = sum(f["type"] == "cve" for f in findings)
    print(f"[+] {nc} CVE finding(s), {len(findings) - nc} rule/check finding(s), scan time {total} s -> {args.out}")
    print(f"[+] {len(unmapped)} crypto/config result name(s) not mapped (see the _unmapped.txt file)")


if __name__ == "__main__":
    main()
