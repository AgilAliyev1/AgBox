"""Block 2: host discovery and service/version detection with Nmap.

Runs nmap as a subprocess and parses its XML output, so we keep the
'tunnel' attribute (ssl/http) and every CPE that nmap reports.
"""
import subprocess
import xml.etree.ElementTree as ET


def build_command(targets, profile, xml_path):
    return [
        "nmap", "-sS", "-sV",
        "-p", str(profile["ports"]),
        f"-T{profile['timing']}",
        "--version-intensity", str(profile["version_intensity"]),
        "--host-timeout", "30m",
        "--stats-every", "30s",
        "-oX", xml_path,
    ] + list(targets)


def parse_xml(xml_text):
    root = ET.fromstring(xml_text)
    services = []
    hosts_up = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address")
        ip = addr.get("addr")
        hosts_up.append(ip)
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            s = {
                "host": ip,
                "port": int(p.get("portid")),
                "proto": p.get("protocol"),
                "name": "", "product": "", "version": "", "extrainfo": "",
                "tunnel": "", "cpe": [],
            }
            if svc is not None:
                s["name"] = svc.get("name", "")
                s["product"] = svc.get("product", "")
                s["version"] = svc.get("version", "")
                s["extrainfo"] = svc.get("extrainfo", "")
                s["tunnel"] = svc.get("tunnel", "")
                s["cpe"] = [c.text for c in svc.findall("cpe") if c.text]
            services.append(s)
    return hosts_up, services


def discover(targets, profile, xml_path="scan.xml"):
    """Run nmap, show its progress lines, then parse the XML file it wrote."""
    cmd = build_command(targets, profile, xml_path)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in proc.stdout:
        if "% done" in line:
            print("    " + line.strip())
    if proc.wait() != 0:
        raise RuntimeError("nmap failed (are you root?)")
    with open(xml_path) as f:
        return parse_xml(f.read())
