"""Block 6: HTML report. One self-contained file, no extra packages, prints cleanly to PDF."""
import html
from collections import Counter

CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1d1d1f;background:#fff}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}
.meta{color:#555;font-size:13px}table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f3f3f5}
.Critical{background:#7a0019;color:#fff}.High{background:#d1495b;color:#fff}.Medium{background:#f2b134}.Low{background:#c9d6df}
.lv{font-weight:600;white-space:nowrap}.kev{background:#111;color:#fff;padding:0 4px;border-radius:3px;font-size:11px}
.u{color:#a05a00;font-weight:600}.num{text-align:right;white-space:nowrap}.small{font-size:11.5px;color:#444}
.cards{display:flex;gap:10px;flex-wrap:wrap}.card{border:1px solid #ddd;border-radius:6px;padding:8px 12px;min-width:110px}
.card b{display:block;font-size:20px}
@media print{body{margin:10mm}h2{page-break-after:avoid}tr{page-break-inside:avoid}}
"""


def e(x):
    return html.escape(str(x if x is not None else ""))


def _cards(cves, rules, result):
    lv = Counter(f["level"] for f in cves + rules)
    items = [("Hosts up", len(result["hosts_up"])), ("Open services", len(result["services"])),
             ("Rule/check findings", len(rules)), ("CVE findings", len(cves)),
             ("Critical", lv["Critical"]), ("High", lv["High"]), ("Medium", lv["Medium"]), ("Low", lv["Low"]),
             ("KEV CVEs", sum(f["kev"] for f in cves)), ("Hosts disrupted", result["n_dis"])]
    return '<div class="cards">' + "".join(f'<div class="card">{e(k)}<b>{e(v)}</b></div>' for k, v in items) + "</div>"


def _host_table(cves, rules, result):
    rows = []
    for h in result["hosts_up"]:
        hc = [f for f in cves if f["host"] == h]
        hr = [f for f in rules if f["host"] == h]
        lv = Counter(f["level"] for f in hc + hr)
        top = max((f["r"] for f in hc), default=0)
        rows.append(f"<tr><td>{e(h)}</td><td class=num>{sum(s['host'] == h for s in result['services'])}</td>"
                    f"<td class=num>{len(hr)}</td><td class=num>{len(hc)}</td>"
                    f"<td class=num>{lv['Critical']}</td><td class=num>{lv['High']}</td>"
                    f"<td class=num>{lv['Medium']}</td><td class=num>{lv['Low']}</td><td class=num>{top:.3f}</td></tr>")
    return ("<table><tr><th>Host</th><th>Services</th><th>Rule/check</th><th>CVE</th><th>Critical</th>"
            "<th>High</th><th>Medium</th><th>Low</th><th>Max r<sub>f</sub></th></tr>" + "".join(rows) + "</table>")


def _rule_table(rules):
    rows = [f"<tr><td class=num>{i}</td><td class='lv {e(f['level'])}'>{e(f['level'])}</td><td>{e(f['host'])}:{e(f['port'])}</td>"
            f"<td>{e(f['id'])}</td><td>{e(f['title'])}<div class=small>{e(f['evidence'])}</div></td>"
            f"<td>{e(f['remediation'])}</td></tr>" for i, f in enumerate(rules, 1)]
    return ("<table><tr><th>#</th><th>Level</th><th>Host:port</th><th>ID</th><th>Finding and evidence</th>"
            "<th>Remediation</th></tr>" + "".join(rows) + "</table>")


def _cve_table(cves):
    rows = []
    for i, f in enumerate(cves, 1):
        kev = ' <span class=kev>KEV</span>' if f["kev"] else ""
        u = ' <span class=u title="uncertain match">?</span>' if f["uncertain"] else ""
        rows.append(f"<tr><td class=num>{i}</td><td class=num>{f['r']:.3f}</td><td class='lv {e(f['level'])}'>{e(f['level'])}</td>"
                    f"<td>{e(f['host'])}:{e(f['port'])}</td><td>{e(f['id'])}{kev}{u}<div class=small>{e(f['cpe'])}</div></td>"
                    f"<td class=num>{f['cvss']:.1f} <span class=small>v{e(f['cvss_version'])}</span></td>"
                    f"<td class=num>{f['epss']:.3f}</td><td class=small>{e(f['desc'])}</td><td>{e(f['remediation'])}</td></tr>")
    return ("<table><tr><th>#</th><th>r<sub>f</sub></th><th>Level</th><th>Host:port</th><th>CVE</th><th>CVSS</th>"
            "<th>EPSS</th><th>Description</th><th>Remediation</th></tr>" + "".join(rows) + "</table>")


def write_html(path, result, cves, rules, lam):
    snap = result.get("snapshot") or {}
    notes = "".join(f"<li>{e(n['host'])}:{e(n['port'])} {e(n['note'])}</li>" for n in result.get("notes", []))
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AgBox scan report {e(result['started'])}</title>
<style>{CSS}</style></head><body>
<h1>AgBox: network vulnerability and cryptographic configuration report</h1>
<div class=meta>Scan started {e(result['started'])}, total time {e(result['total_s'])} s.
Targets: {e(', '.join(result['targets']))}. Snapshot taken {e(snap.get('t0', 'n/a'))}.
Risk weight &lambda; = {lam}. Liveness after checks: {'no host disrupted' if result['n_dis'] == 0 else e(', '.join(result['disrupted'])) + ' stopped answering'}.</div>
<h2>Summary</h2>{_cards(cves, rules, result)}
<h2>Hosts</h2>{_host_table(cves, rules, result)}
<h2>List 1: configuration and cryptographic findings, by level</h2>{_rule_table(rules)}
<h2>List 2: known vulnerabilities (CVE), by risk score r<sub>f</sub></h2>
<p class=meta>r<sub>f</sub> = &lambda;&middot;CVSS/10 + (1&minus;&lambda;)&middot;EPSS. The level comes from the CVSS score alone.
KEV marks CVEs in the CISA Known Exploited Vulnerabilities catalog; it is not part of the score.
A ? marks an uncertain match (more than one candidate product, or an incomplete version string).
Matches are made on the advertised version; a distribution may have backported the fix.</p>
{_cve_table(cves)}
{"<h2>Services without a CVE lookup</h2><ul class=small>" + notes + "</ul>" if notes else ""}
</body></html>"""
    with open(path, "w") as f:
        f.write(doc)
