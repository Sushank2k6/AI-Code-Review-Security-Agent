"""Run available static/dependency security checks and record missing tools explicitly."""
from __future__ import annotations
import json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
CHECKS = [
    ("bandit", ["bandit", "-q", "-r", str(ROOT), "-x", "tests,benchmark,venv"]),
    ("pip-audit", ["pip-audit", "-r", str(ROOT / "requirements.txt")]),
    ("semgrep", ["semgrep", "--config", str(ROOT / "security" / "semgrep-rules.yml"),
                  "--json", str(ROOT)]),
]
results=[]
for name, command in CHECKS:
    if not shutil.which(command[0]):
        results.append({"tool":name,"status":"NOT_INSTALLED","passed":None})
        continue
    p=subprocess.run(command,cwd=ROOT,capture_output=True,text=True,timeout=300)
    results.append({"tool":name,"status":"PASS" if p.returncode==0 else "FINDINGS_OR_ERROR",
                    "passed":p.returncode==0,"return_code":p.returncode,
                    "stdout":p.stdout[-8000:],"stderr":p.stderr[-8000:]})
report={"checks":results,"note":"Missing tools are not treated as passes. Review all findings manually."}
out=ROOT/"security"/"audit-results.json"; out.parent.mkdir(exist_ok=True); out.write_text(json.dumps(report,indent=2),encoding="utf-8")
print(json.dumps(report,indent=2))
raise SystemExit(1 if any(x.get("passed") is False for x in results) else 0)
