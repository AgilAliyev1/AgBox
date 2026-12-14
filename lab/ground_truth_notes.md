# Ground truth G: notes (AgBox evaluation lab)

Unit of a finding: (host, port, finding id). One row per rule per service, not per cipher suite.

## Weak Box 192.168.56.101 (snapshot weak-configured)
Packages (dpkg, 1 Dec): apache2 2.4.29-1ubuntu4.27; openssh-server 1:7.6p1-4ubuntu0.7; openssl/libssl1.1 1.1.1-1ubuntu2.1~18.04.23.

Checked and ABSENT on 443 (nmap ssl-enum-ciphers, 1 Dec), so not in G:
- R1 SSLv2, R2 SSLv3: no SSL protocol listed.
- R4 RC4, R5 NULL/EXPORT/anon, R6 3DES: no such suites offered. Earlier notes expected 3DES from `ALL:!aNULL:!eNULL`; the scan shows Ubuntu 18.04 OpenSSL 1.1.1 does not offer it. G records what is observed.
- TLS 1.3 also offered (AES-GCM, CHACHA20): fine.
- R10 host-name part: certificate has no CN/SAN; only counts when scanned by name. Lab scans use IPs, so R10 here rests on self-signed.

Excluded by policy (not weaknesses under our rules): hmac-sha1 in SSH; ECDH NIST P-curves (ssh-audit "fail"); CBC TLS suites alone; nmap letter grades.

CVE rows for OpenSSH 7.6p1 and Apache 2.4.29: to be adjudicated against the Ubuntu CVE tracker for the exact package versions above (backports).

## Hardened Box 192.168.56.102 (snapshot hardened-clean)
Expected G = empty for rules. OpenSSH 10.2p1 Ubuntu 2ubuntu3.8, Apache 2.4.66. TLS 1.2/1.3 only, AEAD suites, ECDHE only, lab-CA RSA-2048 cert. CVE rows to adjudicate against the Ubuntu tracker.

### Weak Box SSH (ssh-audit 1 Dec) — R7 and R9 confirmed
Excluded from G as outside our rules: diffie-hellman-group14-sha1 (2048-bit DH, SHA-1 exchange hash), umac-64 tag size, encrypt-and-MAC modes, RSA-2048 host key "warn", NIST P-curve kex/ecdsa, hmac-sha1 / hmac-sha1-etm. R6 is a TLS cipher-suite rule; SSH 3des-cbc is covered by R9 (CBC), not R6.
CVE candidates to adjudicate in the CVE pass (not rule findings): CVE-2023-48795 Terrapin (ssh-audit flags chacha20/CBC/ETM; Ubuntu 18.04 fix only in ESM build 1:7.6p1-4ubuntu0.7+esm*, so 4ubuntu0.7 is likely affected); CVE-2002-20001 DHEat (disputed by OpenSSH; decide inclusion rule once for all tools).

## Metasploitable 2 192.168.56.103 (snapshot ms2-clean) — evidence 1 Dec
Same certificate on 25 and 5432 (CN ubuntu804-base.localdomain, self-signed, expired 2010, RSA-1024, SHA-1).
Absent: R8 (banner SSH-2.0, no protocol 1); R5 on 5432.
Outside our rules (exclude from G, possible limitation for Discussion): SSH arcfour/arcfour128/256 (R4 covers TLS suites only), ssh-dss 1024-bit host key (R11 covers certificates only), hmac-ripemd160, hmac-sha1-96, TLS compression DEFLATE (CRIME) on 25 and 5432.
Pending: R1 SSLv2 on 25; R3 TLS 1.0 on 25; Q2 default credentials (msfadmin ssh/telnet, postgres, mysql root, tomcat 8180, VNC); Q1 on 2121 ProFTPD.
Update 1 Dec 17:01: R1 SSLv2 and R3 TLS 1.0 on 25 confirmed (sslscan; nmap ssl-enum-ciphers missed TLS 1.0 over STARTTLS — note as a baseline miss). 2121 ProFTPD: ftp-anon gave no result, so anonymous login is NOT allowed (no Q1 row). Q2 confirmed on ssh, postgres, mysql (root, empty), tomcat 8180. Telnet Q2 pending manual check.
Rule/check part of G: Weak Box 6, MS2 24 confirmed + 1 pending, Hardened Box 0. CVE part of G is built later by pooling tool + baseline outputs and adjudicating (lab plan rules).
