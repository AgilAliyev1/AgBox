"""Block 3: CVE matcher M(S), eqs. (14)-(15). Reads only the local snapshot."""
import json
import os
import re


def vtokens(v):
    """'7.6p1' -> [7, 6, 'p', 1]; distro suffix after '-' is dropped ('5.0.51a-3ubuntu5' -> 5.0.51a)."""
    v = v.strip().lower().split("-")[0]
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", v)]


def vcmp(a, b):
    """Compare two token lists. A letter part sorts below a number at the same place."""
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return -1 if isinstance(x, str) else 1
    return (len(a) > len(b)) - (len(a) < len(b))


def split_cpe23(c):
    p = c.split(":")
    p += ["*"] * (13 - len(p))
    return {"part": p[2], "vendor": p[3], "product": p[4], "version": p[5], "update": p[6]}


def in_range(v, m):
    """Does version tokens v satisfy one NVD cpeMatch entry? Bounds applied as NVD gives them."""
    c = split_cpe23(m["criteria"])
    if c["version"] not in ("*", "-", ""):
        exact = c["version"] + (c["update"] if c["update"] not in ("*", "-", "") else "")
        return vcmp(v, vtokens(exact)) == 0
    if c["version"] == "-":
        return False
    checks = [("versionStartIncluding", lambda r: r >= 0), ("versionStartExcluding", lambda r: r > 0),
              ("versionEndIncluding", lambda r: r <= 0), ("versionEndExcluding", lambda r: r < 0)]
    for key, ok in checks:
        if key in m and not ok(vcmp(v, vtokens(m[key]))):
            return False
    return True  # '*' with no bounds = every version


class Snapshot:
    def __init__(self, d):
        self.dir = d
        self.cache = {}
        with open(os.path.join(d, "epss.json")) as f:
            self.epss = json.load(f)
        with open(os.path.join(d, "kev.json")) as f:
            self.kev = set(json.load(f)["ids"])
        with open(os.path.join(d, "meta.json")) as f:
            self.meta = json.load(f)
        ap = os.path.join(d, "aliases.json")
        self.aliases = json.load(open(ap)) if os.path.exists(ap) else {}

    def kappa(self, vendor, product):
        """CPE names in the snapshot for this product: kappa(sigma, v) of eq. (14)."""
        return [(v, product) for v in self.aliases.get(product, [vendor])]

    def product(self, vendor, product):
        k = (vendor, product)
        if k not in self.cache:
            p = os.path.join(self.dir, f"nvd_{vendor}_{product}.json")
            self.cache[k] = json.load(open(p)) if os.path.exists(p) else None
        return self.cache[k]


def app_cpes(service):
    """Application CPEs with a version, from nmap's CPE 2.2 strings."""
    out = []
    for c in service["cpe"]:
        p = c.replace("cpe:/", "").split(":")
        if len(p) >= 4 and p[0] == "a" and p[3]:
            out.append({"vendor": p[1], "product": p[2], "version": p[3]})
    return out


def incomplete(service, cpe):
    """Banner gives only part of the version: a range, an X, or fewer parts than the banner."""
    v = service.get("version", "")
    if " - " in v or re.search(r"\b\d+\.x\b", v.lower()):
        return True
    return len(vtokens(cpe["version"])) < 2


def match_service(service, snap):
    cpes = app_cpes(service)
    if not cpes:
        return [], "no versioned CPE"
    findings, missing = {}, []
    for cpe in cpes:
        kappa = snap.kappa(cpe["vendor"], cpe["product"])
        u = 1 if (len(kappa) > 1 or incomplete(service, cpe)) else 0   # eq. (15)
        v = vtokens(cpe["version"])
        loaded = 0
        for vendor, product in kappa:
            cves = snap.product(vendor, product)
            if cves is None:
                continue
            loaded += 1
            for cve in cves:
                if cve["id"] in findings:
                    continue
                for m in cve["match"]:
                    c = split_cpe23(m["criteria"])
                    if c["vendor"] == vendor and c["product"] == product and in_range(v, m):
                        if cve["cvss"] is None or cve["cvss"]["score"] <= 0:
                            break  # no score or 'None' band: not reported
                        e = snap.epss.get(cve["id"], {})
                        findings[cve["id"]] = {
                            "host": service["host"], "port": service["port"], "id": cve["id"], "type": "cve",
                            "cpe": f"{vendor}:{product}:{cpe['version']}",
                            "cvss": cve["cvss"]["score"], "cvss_version": cve["cvss"]["version"],
                            "epss": e.get("epss", 0.0), "kev": cve["id"] in snap.kev,
                            "uncertain": u, "fixed_in": m.get("versionEndExcluding"), "desc": cve["desc"]}
                        break
        if not loaded:
            missing.append(f"{cpe['vendor']}:{cpe['product']}")
    note = ("not in snapshot: " + ", ".join(missing)) if missing else ""
    return list(findings.values()), note


def match_all(services, snap):
    findings, notes = [], []
    for s in services:
        f, note = match_service(s, snap)
        findings += f
        if note:
            notes.append({"host": s["host"], "port": s["port"], "note": note})
    return findings, notes
