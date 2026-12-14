"""Block 1: scope check and scan profile (Algorithm 1, line 1)."""
import ipaddress
import json


class ScopeError(Exception):
    pass


def load_profile(path):
    with open(path) as f:
        return json.load(f)


def load_targets(path):
    targets = []
    with open(path) as f:
        for line in f:
            line = line.split("#")[0].strip()
            if line:
                targets.append(line)
    if not targets:
        raise ScopeError("target list is empty")
    return targets


def check_scope(targets, allowed_ranges):
    """Reject the whole scan if any target lies outside A. Nothing is sent before this passes."""
    nets = [ipaddress.ip_network(r, strict=False) for r in allowed_ranges]
    outside = []
    for t in targets:
        try:
            # a target may be a single address or a CIDR block
            tnet = ipaddress.ip_network(t, strict=False)
        except ValueError:
            raise ScopeError(f"'{t}' is not an IP address or network; use addresses, not names")
        if not any(tnet.subnet_of(n) for n in nets if n.version == tnet.version):
            outside.append(t)
    if outside:
        raise ScopeError("targets outside the authorised range: " + ", ".join(outside))
    return True
