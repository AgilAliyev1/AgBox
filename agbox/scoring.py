"""Block 6: risk scoring and ordering (eqs. 6, 20, 21, 22).

CVE findings get r_f(lambda) = lambda * c_f/10 + (1 - lambda) * e_f and a level from
the CVSS band alone. Rule and check findings keep their Table II level. The report has
two ordered lists: CVEs by r_f(lambda*), and rules/checks by level. The KEV flag is
shown but never used in r_f; it is only the label for AP_KEV.
"""

RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

# Fixed remediation table for rules and checks (one configuration change each).
RULE_FIX = {
    "R1": "Disable SSLv2 in the server's TLS settings.",
    "R2": "Disable SSLv3 in the server's TLS settings.",
    "R3": "Disable TLS 1.0 and TLS 1.1; allow TLS 1.2 and TLS 1.3 only.",
    "R4": "Remove all RC4 cipher suites from the cipher list.",
    "R5": "Remove NULL, EXPORT and anonymous (aNULL) cipher suites from the cipher list.",
    "R6": "Remove 3DES cipher suites from the cipher list.",
    "R7": "Use DH groups of at least 2048 bits (or ECDHE only); for SSH, drop diffie-hellman-group1-sha1 and raise the group-exchange minimum to 2048.",
    "R8": "Disable SSH protocol 1 (Protocol 2 only).",
    "R9": "Remove CBC ciphers, MD5 MACs and ssh-rsa (SHA-1) signatures from the SSH server configuration.",
    "R10": "Replace the certificate with a valid one issued by a trusted CA for the correct host name.",
    "R11": "Reissue the certificate with an RSA key of at least 2048 bits (or ECDSA) and a SHA-256 signature.",
    "Q1": "Disable anonymous FTP login, or replace FTP with SFTP.",
    "Q2": "Change the default password, or disable the account or service.",
    "Q3": "Disable Telnet and use SSH instead.",
}


def cvss_level(score):
    """Eq. (20): CVSS bands. 0.0 is not reported (filtered in cve_match)."""
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def risk(f, lam):
    """Eq. (6): blended CVE risk score."""
    return lam * f["cvss"] / 10.0 + (1.0 - lam) * f["epss"]


def cve_fix(f):
    product = f["cpe"].split(":")[1]
    if f.get("fixed_in"):
        return (f"Upgrade {product} to {f['fixed_in']} or later, or install the vendor's "
                f"security update if the distribution backports the fix.")
    return f"Install the vendor's security update for {product} (NVD lists no fixed version)."


def order_cves(cves, lam):
    for f in cves:
        f["r"] = round(risk(f, lam), 4)
        f["level"] = cvss_level(f["cvss"])
        f["remediation"] = cve_fix(f)
    # ties on r_f broken by CVSS, then by id, so the order is deterministic
    return sorted(cves, key=lambda f: (-f["r"], -f["cvss"], f["id"]))


def order_rules(rules):
    for f in rules:
        f["remediation"] = RULE_FIX[f["id"]]
    return sorted(rules, key=lambda f: (-RANK[f["level"]], f["host"], f["port"], f["id"]))


def ap_kev(ordered_cves):
    """Average precision of the CVE list with KEV membership as the relevance label."""
    hits, total = 0, 0.0
    for k, f in enumerate(ordered_cves, 1):
        if f["kev"]:
            hits += 1
            total += hits / k
    return round(total / hits, 4) if hits else None


def score(findings, lam):
    cves = order_cves([f for f in findings if f["type"] == "cve"], lam)
    rules = order_rules([f for f in findings if f["type"] != "cve"])
    return cves, rules, ap_kev(cves)
