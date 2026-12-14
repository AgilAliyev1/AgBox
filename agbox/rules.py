"""Table II: rule and check identifiers with their single level."""
LEVEL = {
    "R1": "Critical",  # SSLv2 accepted
    "R2": "High",      # SSLv3 accepted
    "R3": "Medium",    # TLS 1.0 or 1.1 accepted
    "R4": "High",      # RC4 suite offered
    "R5": "High",      # NULL, EXPORT or anonymous suite offered
    "R6": "Medium",    # 3DES suite offered
    "R7": "High",      # finite-field DH group <= 1024 bits (TLS or SSH)
    "R8": "High",      # SSH protocol 1 accepted
    "R9": "Medium",    # CBC SSH ciphers, MD5 MACs or ssh-rsa (SHA-1) host-key signatures
    "R10": "Medium",   # certificate expired, self-signed, or wrong host name (by-name scans only)
    "R11": "Medium",   # RSA key < 2048 bits or SHA-1 certificate signature
    "Q1": "Medium",    # anonymous FTP login
    "Q2": "Critical",  # default credential accepted
    "Q3": "Medium",    # Telnet open
}

TITLE = {
    "R1": "SSLv2 is accepted", "R2": "SSLv3 is accepted", "R3": "TLS 1.0 or TLS 1.1 is accepted",
    "R4": "An RC4 cipher suite is offered", "R5": "A NULL, EXPORT or anonymous cipher suite is offered",
    "R6": "A 3DES cipher suite is offered", "R7": "Finite-field DH group of 1024 bits or less",
    "R8": "SSH protocol 1 is accepted", "R9": "Weak SSH cipher, MAC or host-key signature offered",
    "R10": "Certificate expired, self-signed or issued for another name",
    "R11": "Weak certificate key or SHA-1 signature",
    "Q1": "Anonymous FTP login succeeds", "Q2": "A default credential succeeds", "Q3": "Telnet is open",
}


def finding(service, rid, evidence):
    return {"host": service["host"], "port": service["port"], "id": rid, "type": "rule" if rid[0] == "R" else "check",
            "level": LEVEL[rid], "title": TITLE[rid], "evidence": evidence}
