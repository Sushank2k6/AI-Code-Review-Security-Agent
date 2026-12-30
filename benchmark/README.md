# Vulnerability regression benchmark

Run from the project root after installing `requirements.txt`:

```powershell
python benchmark\run_benchmark.py
```

The harness calculates TP/FP/FN/TN, precision, recall, F1, clean-fixture false-positive rate and fixture pass rate. It includes small, hand-authored Python, Java and JavaScript examples. It is a regression suite, **not** a representative real-world benchmark: it is small, synthetic, and authored to cover the current rule set. For a defensible external evaluation, freeze a licensed benchmark corpus (e.g. curated CWE/CVE reproductions plus clean projects), split by project/repository, have findings independently labelled, and report per-CWE and per-language confidence intervals.
