"""Block 4a: TLS part of C_cry (rules R1-R7, R10, R11), probed with SSLyze used as a library."""
import datetime

from cryptography.hazmat.primitives.asymmetric import rsa
from sslyze import (Scanner, ServerScanRequest, ServerNetworkLocation, ServerNetworkConfiguration,
                    ScanCommand, ProtocolWithOpportunisticTlsEnum as STARTTLS,
                    ServerScanStatusEnum, ScanCommandAttemptStatusEnum)

from rules import finding

# Sigma_TLS of eq. (13): services that speak TLS directly or offer STARTTLS
STARTTLS_BY_NAME = {
    "smtp": STARTTLS.SMTP, "submission": STARTTLS.SMTP, "ftp": STARTTLS.FTP,
    "postgresql": STARTTLS.POSTGRES, "imap": STARTTLS.IMAP, "pop3": STARTTLS.POP3,
    "ldap": STARTTLS.LDAP, "xmpp-client": STARTTLS.XMPP, "ms-wbt-server": STARTTLS.RDP,
}
DIRECT_TLS_NAMES = {"https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps"}

PROTOCOLS = [("SSLv2", ScanCommand.SSL_2_0_CIPHER_SUITES, "ssl_2_0_cipher_suites"),
             ("SSLv3", ScanCommand.SSL_3_0_CIPHER_SUITES, "ssl_3_0_cipher_suites"),
             ("TLSv1.0", ScanCommand.TLS_1_0_CIPHER_SUITES, "tls_1_0_cipher_suites"),
             ("TLSv1.1", ScanCommand.TLS_1_1_CIPHER_SUITES, "tls_1_1_cipher_suites"),
             ("TLSv1.2", ScanCommand.TLS_1_2_CIPHER_SUITES, "tls_1_2_cipher_suites"),
             ("TLSv1.3", ScanCommand.TLS_1_3_CIPHER_SUITES, "tls_1_3_cipher_suites")]


def tls_endpoints(services):
    """TLS part of E(phi): (service, STARTTLS protocol or None)."""
    out = []
    for s in services:
        if s.get("tunnel") == "ssl" or s["name"] in DIRECT_TLS_NAMES:
            out.append((s, None))
        elif s["name"] in STARTTLS_BY_NAME:
            out.append((s, STARTTLS_BY_NAME[s["name"]]))
    return out


def _omega(scan_result):
    """Turn one SSLyze result into Omega_e = (P_e, U_e, X_e, z_e)."""
    P, U, X = [], {}, set()
    for proto, _, attr in PROTOCOLS:
        attempt = getattr(scan_result, attr)
        if attempt.status != ScanCommandAttemptStatusEnum.COMPLETED:
            continue
        accepted = attempt.result.accepted_cipher_suites
        if accepted:
            P.append(proto)
            U[proto] = [a.cipher_suite.name for a in accepted]
            for a in accepted:
                k = a.ephemeral_key
                if k is not None and k.__class__.__name__ == "DhEphemeralKeyInfo":
                    X.add(("DH", k.size))
    z = None
    ci = scan_result.certificate_info
    if ci.status == ScanCommandAttemptStatusEnum.COMPLETED and ci.result.certificate_deployments:
        chain = ci.result.certificate_deployments[0].received_certificate_chain
        if chain:
            z = chain[0]
    return {"P": P, "U": U, "X": sorted(X), "cert": z}


def probe(endpoints, timeout=5):
    """Run SSLyze on every endpoint. Returns {(host, port): Omega_e}; a failed handshake gives nothing."""
    if not endpoints:
        return {}
    scanner = Scanner(per_server_concurrent_connections_limit=4, concurrent_server_scans_limit=8)
    reqs = []
    for s, st in endpoints:
        reqs.append(ServerScanRequest(
            server_location=ServerNetworkLocation(hostname=s["host"], port=s["port"], ip_address=s["host"]),
            network_configuration=ServerNetworkConfiguration(
                tls_server_name_indication=s["host"], tls_opportunistic_encryption=st,
                network_timeout=timeout, network_max_retries=1),
            scan_commands={c for _, c, _ in PROTOCOLS} | {ScanCommand.CERTIFICATE_INFO}))
    scanner.queue_scans(reqs)
    out = {}
    for r in scanner.get_results():
        key = (r.server_location.ip_address, r.server_location.port)
        if r.scan_status != ServerScanStatusEnum.COMPLETED:
            continue  # no TLS on this port (e.g. STARTTLS not offered): no finding
        out[key] = _omega(r.scan_result)
    return out


def _cert_tests(cert, now):
    ev10, ev11 = [], []
    if cert.issuer == cert.subject:
        ev10.append("self-signed")
    if cert.not_valid_after_utc < now:
        ev10.append(f"expired {cert.not_valid_after_utc.date()}")
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey) and pk.key_size < 2048:
        ev11.append(f"RSA {pk.key_size}-bit key")
    h = cert.signature_hash_algorithm
    if h is not None and h.name in ("sha1", "md5"):
        ev11.append(f"{h.name.upper()} signature")
    return ev10, ev11


def evaluate(service, om, now=None):
    """Rule tests t_j(Omega_e) of eq. (17). One finding per failed rule per endpoint."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    f = []
    all_suites = [c for suites in om["U"].values() for c in suites]

    def suites(pred):
        return sorted({c for c in all_suites if pred(c)})

    if "SSLv2" in om["P"]:
        f.append(finding(service, "R1", "SSLv2 accepted"))
    if "SSLv3" in om["P"]:
        f.append(finding(service, "R2", "SSLv3 accepted"))
    old = [p for p in ("TLSv1.0", "TLSv1.1") if p in om["P"]]
    if old:
        f.append(finding(service, "R3", " and ".join(old) + " accepted"))
    s = suites(lambda c: "RC4" in c)
    if s:
        f.append(finding(service, "R4", ", ".join(s[:4])))
    s = suites(lambda c: "NULL" in c or "EXPORT" in c or "_anon_" in c or "anon" in c.lower())
    if s:
        f.append(finding(service, "R5", ", ".join(s[:4])))
    s = suites(lambda c: "3DES" in c or "DES_192_EDE3" in c or "DES_EDE" in c)
    if s:
        f.append(finding(service, "R6", ", ".join(s[:4])))
    weak_dh = sorted({size for kind, size in om["X"] if kind == "DH" and size <= 1024})
    if weak_dh:
        f.append(finding(service, "R7", "DHE with " + ", ".join(f"{b}-bit" for b in weak_dh) + " group"))
    if om["cert"] is not None:
        ev10, ev11 = _cert_tests(om["cert"], now)
        if ev10:
            f.append(finding(service, "R10", ", ".join(ev10)))
        if ev11:
            f.append(finding(service, "R11", ", ".join(ev11)))
    return f


def check_all(services, timeout=5):
    eps = tls_endpoints(services)
    by_key = {(s["host"], s["port"]): s for s, _ in eps}
    omegas = probe(eps, timeout)
    findings = []
    for key, om in omegas.items():
        findings += evaluate(by_key[key], om)
    summary = {f"{h}:{p}": {"protocols": om["P"], "dh": om["X"]} for (h, p), om in omegas.items()}
    return findings, summary, [f"{s['host']}:{s['port']}" for s, _ in eps]
