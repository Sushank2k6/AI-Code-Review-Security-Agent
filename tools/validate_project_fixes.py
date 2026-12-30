"""Local validation helper: run a project's approved test command after reviewing fixes.
This tool deliberately does not execute arbitrary commands received by the web server.
"""
from __future__ import annotations
import argparse, shlex, shutil, subprocess, sys
from pathlib import Path

ALLOWED = {
    "pytest": ["pytest", "-q"],
    "python-tests": [sys.executable, "-m", "unittest", "discover", "-v"],
    "npm-test": ["npm", "test", "--", "--runInBand"],
    "maven-test": ["mvn", "test"],
    "gradle-test": ["gradle", "test"],
    "go-test": ["go", "test", "./..."],
    "dotnet-test": ["dotnet", "test"],
}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("project_dir", type=Path); p.add_argument("--suite", choices=ALLOWED, default="python-tests")
    a = p.parse_args(); root = a.project_dir.resolve()
    if not root.is_dir(): p.error("project_dir must be an existing directory")
    cmd = ALLOWED[a.suite]
    if not shutil.which(cmd[0]) and not Path(cmd[0]).exists():
        print(f"Required command not found: {cmd[0]}"); return 2
    print("About to execute project tests:", shlex.join(cmd)); print("Project code/tests can execute arbitrary code.")
    if input("Continue? Type RUN to proceed: ").strip() != "RUN": print("Cancelled."); return 3
    return subprocess.run(cmd, cwd=root, timeout=1800).returncode

if __name__ == "__main__": raise SystemExit(main())
