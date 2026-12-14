"""Block 4b: SSH part of C_cry (rules R7, R8, R9).

Reads the protocol version from the banner and the algorithm lists from the
server's SSH_MSG_KEXINIT, the same way ssh-audit does. For group-exchange it
asks for a 1024-bit group to see whether the server still hands one out.
No login is attempted.
"""
import os
import socket
import struct

from rules import finding

MSG_KEXINIT, MSG_KEX_DH_GEX_REQUEST, MSG_KEX_DH_GEX_GROUP = 20, 34, 31
NAMES = ["kex", "hostkey", "enc_cs", "enc_sc", "mac_cs", "mac_sc", "comp_cs", "comp_sc", "lang_cs", "lang_sc"]
FIXED_DH_BITS = {"diffie-hellman-group1-sha1": 1024, "diffie-hellman-group14-sha1": 2048,
                 "diffie-hellman-group14-sha256": 2048, "diffie-hellman-group16-sha512": 4096,
                 "diffie-hellman-group18-sha512": 8192}


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _read_banner(sock):
    line = b""
    while True:  # servers may send other lines before the SSH- line
        c = _recv_exact(sock, 1)
        line += c
        if line.endswith(b"\n"):
            text = line.decode("latin-1").strip()
            if text.startswith("SSH-"):
                return text
            line = b""
        if len(line) > 255:
            raise ValueError("no SSH banner")


def _read_packet(sock):
    length = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if length > 256 * 1024:
        raise ValueError("bad packet length")
    data = _recv_exact(sock, length)
    pad = data[0]
    return data[1:length - pad]


def _send_packet(sock, payload):
    pad = 8 - ((len(payload) + 5) % 8)
    if pad < 4:
        pad += 8
    pkt = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)
    sock.sendall(pkt)


def _namelist(b, i):
    n = struct.unpack(">I", b[i:i + 4])[0]
    return b[i + 4:i + 4 + n].decode("latin-1").split(",") if n else [], i + 4 + n


def _string(s):
    s = s.encode() if isinstance(s, str) else s
    return struct.pack(">I", len(s)) + s


def parse_kexinit(payload):
    if payload[0] != MSG_KEXINIT:
        raise ValueError("expected KEXINIT")
    i, out = 17, {}
    for name in NAMES:
        out[name], i = _namelist(payload, i)
    return out


def _gex_min_bits(host, port, timeout, algs, gex):
    """Ask for a 1024-bit group; return the size the server sends, or None if it refuses."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        _read_banner(s)
        s.sendall(b"SSH-2.0-AgBox_probe\r\n")
        parse_kexinit(_read_packet(s))
        mine = [gex, algs["hostkey"][0], algs["enc_cs"][0], algs["enc_sc"][0], algs["mac_cs"][0],
                algs["mac_sc"][0], "none", "none", "", ""]
        payload = bytes([MSG_KEXINIT]) + os.urandom(16) + b"".join(_string(x) for x in mine) + b"\x00" + b"\x00" * 4
        _send_packet(s, payload)
        _send_packet(s, bytes([MSG_KEX_DH_GEX_REQUEST]) + struct.pack(">III", 1024, 1024, 1024))
        try:
            reply = _read_packet(s)
        except (ConnectionError, socket.timeout, ValueError):
            return None
        if reply[0] != MSG_KEX_DH_GEX_GROUP:
            return None
        n = struct.unpack(">I", reply[1:5])[0]
        return int.from_bytes(reply[5:5 + n], "big").bit_length()


def probe(host, port, timeout=5):
    """Omega_e for SSH: banner, algorithm lists and the smallest DH group seen."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        banner = _read_banner(s)
        om = {"banner": banner, "algs": None, "dh_bits": []}
        if banner.startswith("SSH-1.") and not banner.startswith("SSH-1.99"):
            return om  # protocol 1 only: no KEXINIT to read
        s.sendall(b"SSH-2.0-AgBox_probe\r\n")
        om["algs"] = parse_kexinit(_read_packet(s))
    for k in om["algs"]["kex"]:
        if k in FIXED_DH_BITS:
            om["dh_bits"].append((k, FIXED_DH_BITS[k]))
    gex = [k for k in om["algs"]["kex"] if k.startswith("diffie-hellman-group-exchange")]
    if gex:
        try:
            bits = _gex_min_bits(host, port, timeout, om["algs"], gex[0])
            if bits:
                om["dh_bits"].append((gex[0], bits))
        except (OSError, ValueError):
            pass
    return om


def evaluate(service, om):
    f = []
    b = om["banner"]
    if b.startswith("SSH-1."):   # SSH-1.x or SSH-1.99 (both protocols)
        f.append(finding(service, "R8", f"banner {b}"))
    if om["algs"] is None:
        return f
    weak_dh = sorted({f"{k} ({n}-bit)" for k, n in om["dh_bits"] if n <= 1024})
    if weak_dh:
        f.append(finding(service, "R7", ", ".join(weak_dh)))
    a = om["algs"]
    cbc = sorted({c for c in a["enc_cs"] + a["enc_sc"] if c.endswith("-cbc") or "-cbc@" in c})
    md5 = sorted({m for m in a["mac_cs"] + a["mac_sc"] if "md5" in m})
    rsa1 = ["ssh-rsa"] if "ssh-rsa" in a["hostkey"] else []
    ev = []
    if cbc:
        ev.append("CBC: " + ", ".join(cbc))
    if md5:
        ev.append("MD5 MAC: " + ", ".join(md5))
    if rsa1:
        ev.append("ssh-rsa (SHA-1) host-key signature")
    if ev:
        f.append(finding(service, "R9", "; ".join(ev)))
    return f


def check_all(services, timeout=5):
    findings, summary = [], {}
    for s in services:
        if s["name"] != "ssh":
            continue
        try:
            om = probe(s["host"], s["port"], timeout)
        except (OSError, ValueError) as e:
            summary[f"{s['host']}:{s['port']}"] = {"error": str(e)}
            continue  # failed handshake: no finding
        summary[f"{s['host']}:{s['port']}"] = {"banner": om["banner"], "dh": om["dh_bits"]}
        findings += evaluate(s, om)
    return findings, summary
