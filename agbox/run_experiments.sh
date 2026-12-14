#!/bin/sh
# Reproduce the evaluation: 5 AgBox runs, baselines B1/B2, CVE adjudication and scoring.
# Needs the targets in targets.txt up, a snapshot/ folder and lambda_star.json (see README).
cd "$(dirname "$0")"
PY=${PYTHON:-python3}; [ -x ../.venv/bin/python ] && [ -z "$PYTHON" ] && PY=../.venv/bin/python
LAM=$($PY -c "import json;print(json.load(open('lambda_star.json'))['lambda_star'])")
echo "lambda* = $LAM"
for i in 1 2 3 4 5; do
  echo "=== tool run $i $(date -u +%H:%M:%S)"
  $PY agbox.py -t targets.txt -o run$i.json -r report$i.html 2>/dev/null | grep -E "host\(s\) up|finding|lambda|liveness|written"
done
echo "=== B1 nmap+vulners $(date -u +%H:%M:%S)"
$PY baselines.py b1 -t targets.txt -o b1_run1.json
echo "=== B2 sslyze+ssh-audit $(date -u +%H:%M:%S)"
$PY baselines.py b2 --from b1_run1.json -o b2_run1.json
echo "=== adjudication $(date -u +%H:%M:%S)"
$PY adjudicate.py run1.json b1_run1.json
for n in tool b1 b2; do
  case $n in tool) R="run1.json run2.json run3.json run4.json run5.json";; b1) R=b1_run1.json;; b2) R=b2_run1.json;; esac
  $PY evaluate.py --name $n $R --gt ../lab/ground_truth_G.csv G_cve.csv --lam $LAM > /dev/null
done
$PY - <<'PY'
import json
for n in ("tool", "b1", "b2"):
    r = json.load(open(f"eval_{n}.json"))
    a, c, q = r["all"], r["cve"], r["rules_checks"]
    print(f"{n:5} ALL DR={a['DR']} FDR={a['FDR']} | rules/checks DR={q['DR']} FDR={q['FDR']} | "
          f"CVE DR={c.get('DR')} FDR={c.get('FDR')} | AP_KEV(l*)={r['AP_KEV_lambda']} AP_KEV(1)={r['AP_KEV_cvss_only']} | "
          f"T={r['T_runs']} median={r['T_median']} N_dis={r['N_dis']}")
PY
echo "=== done $(date -u +%H:%M:%S)"
