"""Block 5: configuration checks C_cfg (Q1 anonymous FTP, Q2 default credentials, Q3 Telnet).

Each check applies only to its own service type Q(sigma) (eq. 18) and uses at most
a_max login attempts. The checks are low-impact: one anonymous login, a short list
of well-known default pairs, and a banner read for Telnet. No exploit is run.
"""
import base64
import ftplib
import shutil
import socket
import subprocess
import time
import urllib.request

from rules import finding

# Default credential lists per service type. Only the first a_max are tried (eq. 18).
DEFAULT_CREDS = {
    "ssh": [("msfadmin", "msfadmin"), ("root", "root"), ("user", "user"), ("admin", "admin")],
    "mysql": [("root", ""), ("root", "root"), ("root", "toor"), ("admin", "admin")],
    "postgresql": [("postgres", "postgres"), ("postgres", ""), ("admin", "admin")],
    "ftp": [("admin", "admin"), ("user", "user"), ("ftp", "ftp")],
    "tomcat": [("tomcat", "tomcat"), ("admin", "admin"), ("tomcat", "s3cret")],
    "telnet": [("msfadmin", "msfadmin"), ("root", "root"), ("admin", "admin")],
}


def _q1_anon_ftp(host, port, timeout):
    try:
        ftp = ftplib.FTP()
        ftp.connect(host, port, timeout=timeout)
        ftp.login()            # defaults to anonymous / anonymous@
        ftp.quit()
        return "anonymous login accepted (230)"
    except Exception:
        return None


def _q2_ssh(host, port, creds, timeout):
    import paramiko
    for user, pw in creds:
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            cli.connect(host, port=port, username=user, password=pw, timeout=timeout,
                        allow_agent=False, look_for_keys=False, banner_timeout=timeout)
            cli.close()
            return f"{user}/{pw or '(empty)'}"
        except paramiko.AuthenticationException:
            continue
        except Exception:
            return None
    return None


def _mysql_cli_login(host, port, user, pw, timeout):
    """Fallback for old MySQL (4.1/5.0 old_password), which pymysql cannot authenticate to."""
    mysql = shutil.which("mysql")
    if not mysql:
        return None
    cmd = [mysql, "-h", host, "-P", str(port), "-u", user, "--skip-ssl",
           f"--connect-timeout={int(timeout)}", "-e", "SELECT 1"]
    if pw:
        cmd.insert(1, f"-p{pw}")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
        return r.returncode == 0
    except Exception:
        return None


def _q2_mysql(host, port, creds, timeout):
    import pymysql
    old_auth = False
    for user, pw in creds:
        try:
            conn = pymysql.connect(host=host, port=port, user=user, password=pw,
                                   connect_timeout=timeout, read_timeout=timeout, ssl=None,
                                   charset="utf8")   # MySQL < 5.5 has no utf8mb4
            conn.close()
            return f"{user}/{pw or '(empty)'}"
        except pymysql.err.OperationalError as e:
            code = e.args[0] if e.args else None
            if code in (1045, 1044):            # access denied: this pair is wrong, try next
                continue
            # 1251/2059 = old auth plugin pymysql can't do: fall back to the mysql client
            if code in (1115, 1251, 2059) or "old_password" in str(e).lower() or "authentication plugin" in str(e).lower():
                old_auth = True
                break
            return None
        except Exception:
            return None
    if old_auth:
        for user, pw in creds:
            ok = _mysql_cli_login(host, port, user, pw, timeout)
            if ok:
                return f"{user}/{pw or '(empty)'}"
            if ok is None:
                return None
    return None


def _q2_postgres(host, port, creds, timeout):
    import psycopg2
    for user, pw in creds:
        try:
            conn = psycopg2.connect(host=host, port=port, user=user, password=pw,
                                    dbname=user, connect_timeout=timeout, sslmode="prefer")
            conn.close()
            return f"{user}/{pw or '(empty)'}"
        except psycopg2.OperationalError as e:
            if "password authentication failed" in str(e) or "no password supplied" in str(e):
                continue
            return None
        except Exception:
            return None
    return None


def _q2_tomcat(host, port, creds, timeout):
    for user, pw in creds:
        req = urllib.request.Request(f"http://{host}:{port}/manager/html")
        token = base64.b64encode(f"{user}:{pw}".encode()).decode()
        req.add_header("Authorization", "Basic " + token)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if r.status == 200:
                    return f"{user}/{pw}"
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                continue
            return None
        except Exception:
            return None
    return None


def _is_tomcat(service):
    blob = (service.get("product", "") + " " + service.get("extrainfo", "")).lower()
    return "tomcat" in blob or "coyote" in blob


def check_all(services, a_max=3, timeout=5):
    findings, summary = [], []
    for s in services:
        name, host, port = s["name"], s["host"], s["port"]
        if name == "ftp":                                    # Q1
            ev = _q1_anon_ftp(host, port, timeout)
            if ev:
                findings.append(finding(s, "Q1", ev))
        if name == "telnet":                                 # Q3
            findings.append(finding(s, "Q3", "Telnet (clear-text login) is open"))
        q2_type = name if (name in DEFAULT_CREDS and name != "ftp") else ("tomcat" if (name == "http" and _is_tomcat(s)) else None)
        if q2_type:                                          # Q2
            creds = DEFAULT_CREDS[q2_type][:a_max]
            fn = {"ssh": _q2_ssh, "mysql": _q2_mysql, "postgresql": _q2_postgres, "tomcat": _q2_tomcat, "telnet": _q2_telnet}.get(q2_type)
            if fn:
                try:
                    ev = fn(host, port, creds, timeout)
                except ImportError as e:
                    summary.append({"host": host, "port": port, "skipped": str(e)})
                    ev = None
                if ev:
                    findings.append(finding(s, "Q2", f"default credential {ev}"))
    return findings, summary


IAC, SE, SB, WILL, WONT, DO, DONT = 255, 240, 250, 251, 252, 253, 254


def _telnet_read(sock, until, timeout):
    """Read text from a Telnet server, refusing every option, until a marker in `until` shows up."""
    buf, end = b"", time.time() + timeout
    while time.time() < end:
        sock.settimeout(max(0.1, end - time.time()))
        try:
            data = sock.recv(1024)
        except socket.timeout:
            break
        if not data:
            break
        i = 0
        while i < len(data):
            if data[i] == IAC and i + 1 < len(data):
                cmd = data[i + 1]
                if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                    if cmd == DO:
                        sock.sendall(bytes([IAC, WONT, data[i + 2]]))
                    elif cmd == WILL:
                        sock.sendall(bytes([IAC, DONT, data[i + 2]]))
                    i += 3
                elif cmd == SB:
                    j = data.find(bytes([IAC, SE]), i)
                    i = j + 2 if j >= 0 else len(data)
                else:
                    i += 2
                continue
            buf += data[i:i + 1]
            i += 1
        if any(u in buf.lower() for u in until):
            break
    return buf.lower()


def _q2_telnet(host, port, creds, timeout):
    for user, pw in creds:
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                if b"login:" not in _telnet_read(s, [b"login:"], timeout * 2):
                    return None
                s.sendall(user.encode() + b"\r\n")
                if b"password:" not in _telnet_read(s, [b"password:"], timeout):
                    return None
                s.sendall(pw.encode() + b"\r\n")
                out = _telnet_read(s, [b"incorrect", b"$ ", b"# ", b"last login"], timeout * 2)
                if b"incorrect" in out:
                    continue
                if b"last login" in out or out.rstrip().endswith((b"$", b"#")):
                    s.sendall(b"exit\r\n")
                    return f"{user}/{pw}"
        except OSError:
            return None
    return None
