# AgBox

AgBox is a lightweight network vulnerability and cryptographic-configuration scanner for small organisations. One command takes you from a list of hosts to a single HTML report that ranks what to fix first.

What a scan does:

1. **Scope check.** Every target must be inside the authorised range in `profile.json`, or the scan is refused before any packet is sent.
2. **Discovery.** Nmap finds live hosts, open ports and service versions (`-sS -sV`).
3. **CVE matching.** Service versions are matched to CVEs from a local snapshot of the NIST NVD, with EPSS scores and the CISA KEV catalogue. The scan itself makes no online lookups.
4. **Crypto rules (R1 to R11).** TLS (through SSLyze) and SSH (own key-exchange parser) are checked for old protocols, weak ciphers, small DH groups, weak or expired certificates and weak SSH algorithms.
5. **Configuration checks (Q1 to Q3).** Anonymous FTP, a short list of well-known default credentials (at most `a_max` attempts per service) and open Telnet.
6. **Liveness probe.** Each host is checked after the active checks, so any disruption is reported.
7. **Scoring and report.** CVEs are ranked by `r = λ·CVSS/10 + (1−λ)·EPSS`, and rule and check findings by severity. Every finding comes with remediation advice.

The method and its evaluation are described in the paper in [`paper/AgBox_Research_Paper.pdf`](paper/AgBox_Research_Paper.pdf). The paper calls AgBox "the tool".

> **Only scan systems you own or are allowed to test.** AgBox tries default passwords and makes many connections. Run it in an isolated lab, such as a VirtualBox host-only network, or on networks where you have written permission.

## Repository layout

```
agbox/                  the scanner and the evaluation scripts
  agbox.py              entry point: scan and write the report
  profile.json          scan profile: authorised range, ports, timeouts, lambda
  scope.py discover.py cve_match.py tls_checks.py ssh_checks.py
  config_checks.py liveness.py rules.py scoring.py report.py
  snapshot.py           builds the local NVD / EPSS / KEV snapshot (online, run once)
  build_validation.py   builds the validation set of CVEs used to choose lambda
  tune_lambda.py        picks lambda* on that validation set
  baselines.py          baselines B1 (Nmap + vulners) and B2 (SSLyze + ssh-audit)
  openvas_convert.py    converts an OpenVAS XML report for comparison (optional)
  collect_inventory.sh  run on a target to list its listening programs and package versions
  adjudicate.py         decides which reported CVEs are real (Ubuntu CVE tracker, backports)
  evaluate.py           detection rate, false discovery rate, AP_KEV, scan time
  run_experiments.sh    the full evaluation in one go
lab/                    ground truth for the paper's three-VM lab (format example)
paper/                  the research paper
```

## Requirements

* Linux scanner machine. The paper used Kali Linux. `adjudicate.py` also needs `dpkg`, so use a Debian or Ubuntu based system.
* Python 3.10 or newer (the paper used 3.13)
* Nmap 7.9x. Discovery uses a SYN scan (`-sS`), so it must run as root.
* For the baselines only: ssh-audit, and the `vulners` Nmap script (it ships with Nmap)
* Optional: the `mysql` command-line client, used to test old MySQL servers that PyMySQL cannot log in to

```bash
sudo apt install nmap python3-venv            # on Kali / Debian / Ubuntu
git clone <this repository> && cd AgBox
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Set up a test lab

The paper's lab used three VMs on a VirtualBox host-only network, `192.168.56.0/24`:

| Host | IP | What it is |
|---|---|---|
| Weak Box | 192.168.56.101 | Ubuntu 18.04 with weak TLS and SSH settings planted on purpose (TLS 1.0/1.1, 1024-bit DH, self-signed RSA-1024 SHA-1 certificate, CBC ciphers, hmac-md5) |
| Hardened Box | 192.168.56.102 | Fully updated Ubuntu with TLS 1.2/1.3 only, as a control host |
| Metasploitable 2 | 192.168.56.103 | The intentionally vulnerable image from Rapid7 |

You can use any lab you like. Put your own network in `agbox/profile.json`:

```json
{"allowed_range": ["192.168.56.0/24"], "ports": "1-65535", "timing": 4,
 "version_intensity": 7, "timeout": 5, "a_max": 3, "workers": 8, "lambda": 0.5}
```

Then list your targets, one IP or CIDR block per line:

```bash
cd agbox
cp targets.example.txt targets.txt     # then edit it
```

## Run a scan

All commands run from `agbox/`.

**1. Discovery run, then build the data snapshot.** CVE matching reads a local snapshot. Build it once from a first run, while the scanner has Internet access:

```bash
sudo ../.venv/bin/python agbox.py -t targets.txt -o out.json -r report.html
../.venv/bin/python snapshot.py --from out.json          # writes snapshot/
```

Without an NVD API key, `snapshot.py` stays under the NVD public rate limit, which takes a few minutes. To make it faster, get a free key and run `export NVD_API_KEY=...` first.

**2. Full scan.**

```bash
sudo ../.venv/bin/python agbox.py -t targets.txt -o out.json -r report.html
```

Expected console output (your numbers will differ):

```
[*] discovering services on 3 target(s) ...
[+] 3 host(s) up, ... open service(s) in ... s
[+] ... CVE finding(s) (... uncertain)
[+] ... TLS rule finding(s) on ... TLS endpoint(s)
[+] ... SSH rule finding(s)
[+] ... configuration finding(s)
[+] liveness OK: no host disrupted (N_dis = 0)
[+] lambda = 0.5: ... rule/check finding(s), ... CVE finding(s), AP_KEV = ...
[+] written out.json and report.html
```

* `report.html` is the report. It has summary cards, rule and check findings ordered by severity, CVEs ordered by risk score (with CVSS, EPSS and KEV flag) and a fix for each finding. Open it in a browser, or print it to PDF.
* `out.json` holds the same data in machine-readable form: services, findings, timings and snapshot metadata.

Useful options: `--lam 0.35` overrides the risk weight, and `-p`/`-s` select another profile or snapshot folder.

## Choose λ (optional)

λ balances CVSS against EPSS. To choose it the way the paper does (best AP_KEV on CVEs from 2023 to 2024 that are not in your lab):

```bash
../.venv/bin/python build_validation.py          # downloads NVD yearly feeds, EPSS and KEV -> validation/
../.venv/bin/python tune_lambda.py --write       # writes lambda_star.json and sets lambda in profile.json
```

## Reproduce the evaluation (optional)

This compares AgBox with the baselines against a ground truth G.

1. **Ground truth for rules and checks.** `lab/ground_truth_G.csv` is G for the paper's three VMs, and `lab/ground_truth_notes.md` explains how it was built. For a different lab, write your own file in the same format.
2. **Inventories for CVE adjudication.** On each target, as root, run `collect_inventory.sh` and copy the output back as `inv_<ip>.txt`:

   ```bash
   scp collect_inventory.sh user@192.168.56.101:/tmp/
   ssh -t user@192.168.56.101 'sudo sh /tmp/collect_inventory.sh /tmp/inv.txt'
   scp user@192.168.56.101:/tmp/inv.txt inv_192.168.56.101.txt
   ```

   Metasploitable 2 only speaks legacy SSH algorithms. Add `-O -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group1-sha1` to `scp` and `ssh` for that host.
3. **Run everything** (needs `snapshot/` and `lambda_star.json`):

   ```bash
   sudo env PATH="$PWD/../.venv/bin:$PATH" sh run_experiments.sh 2>&1 | tee experiments.log
   ```

   The `PATH` part lets `sudo` find `sslyze` and `ssh-audit` in the virtual environment. The script uses `../.venv/bin/python` when it exists, or `$PYTHON` if you set it.

   This runs AgBox 5 times, then B1 (Nmap + vulners) and B2 (SSLyze + ssh-audit). `adjudicate.py` builds the CVE part of G (`G_cve.csv`) and `evaluate.py` writes `eval_tool.json`, `eval_b1.json` and `eval_b2.json`. The last lines print detection rate, false discovery rate, AP_KEV at λ* and at λ = 1 (CVSS only), median scan time and disrupted hosts.

To compare with OpenVAS, export its report as XML and run `python3 openvas_convert.py report.xml -o openvas_run1.json`, then pass that file to `evaluate.py`.

None of these outputs are committed, so every run gives you your own results.

## Authors

Abulfat Rzayev, Agil Aliyev and Vusal Abbasov, ADA University, Baku. Network Security and Cryptography course project.

## License

MIT. See [LICENSE](LICENSE).
