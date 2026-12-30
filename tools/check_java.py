"""Run Java compiler diagnostics on a project without executing its classes.
Requires a JDK (javac). Compilation may still fail on unresolved third-party dependencies.
"""
from __future__ import annotations
import argparse, json, shutil, subprocess, tempfile
from pathlib import Path


def check_java(paths):
    javac = shutil.which("javac")
    if not javac:
        return {"available": False, "passed": False, "message": "JDK javac not found; install a JDK and add it to PATH."}
    files = [Path(p).resolve() for p in paths]
    if not files:
        return {"available": True, "passed": False, "message": "No .java files supplied."}
    with tempfile.TemporaryDirectory(prefix="java_semantic_check_") as tmp:
        out = Path(tmp) / "classes"; out.mkdir()
        cmd = [javac, "-Xlint:all", "-proc:none", "-d", str(out), *map(str, files)]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            return {"available": True, "passed": p.returncode == 0, "return_code": p.returncode,
                    "stdout": p.stdout[-12000:], "stderr": p.stderr[-12000:],
                    "scope": "Java parsing, symbol/type resolution and compiler diagnostics for supplied files/classpath only."}
        except subprocess.TimeoutExpired:
            return {"available": True, "passed": False, "message": "javac timed out after 90 seconds."}

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("files", nargs="+", help="Java source files")
    args = ap.parse_args(); result = check_java(args.files); print(json.dumps(result, indent=2))
    raise SystemExit(0 if result.get("passed") else 1)
