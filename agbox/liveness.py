"""Algorithm 1, line 18: liveness probe after the active checks on each host.

A TCP connect to a port that discovery found open. If the host stops answering
after our checks, it is added to the block set B and N_dis is incremented, so the
scan honours the 'no host disrupted' constraint (12).
"""
import socket


def alive(host, open_ports, timeout=3):
    """True if the host still answers on any previously open TCP port."""
    for port in open_ports[:5]:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def open_ports_by_host(services):
    by_host = {}
    for s in services:
        if s["proto"] == "tcp":
            by_host.setdefault(s["host"], []).append(s["port"])
    return by_host
