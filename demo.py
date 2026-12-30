"""Runs Milestones 1-4 end to end and saves the evidence in output/."""
import json, pathlib
from app import app, RAG

root = pathlib.Path(__file__).parent
out = root / "output"; out.mkdir(exist_ok=True)
c = app.test_client()

def analyze(name):
    code = (root / "samples" / name).read_text()
    r = c.post("/api/analyze", json={"code": code, "filename": name})
    assert r.status_code == 200, r.get_json()
    (out / f"{name}.analysis.json").write_text(json.dumps(r.get_json(), indent=2))
    return r.get_json()

print("\n=== MILESTONE 1: code submission + RAG knowledge base ===")
print("Knowledge base:", RAG.status()["chunks"], "chunks |", RAG.status()["backend"])
bad = c.post("/api/analyze", json={"code": "def f(:", "language": "python"})
print("Syntax validation:", bad.status_code, bad.get_json()["error"])

print("\n=== MILESTONE 2: code + security agents ===")
results = {n: analyze(n) for n in ("vulnerable.py", "Vulnerable.java")}
for n, res in results.items():
    print(f"{n}: {len(res['findings'])} findings, verdict {res['verdict']}")
    for f in res["findings"]:
        print(f"   line {f['line']:>2} [{f['severity']}] {f['title']} {f['cwe']}")

print("\n=== MILESTONE 3: remediation, PR summary, assistant ===")
res = results["vulnerable.py"]
(out / "pr_summary.md").write_text(res["summary_md"], encoding="utf-8")
(out / "fix_preview.diff").write_text(str(res["diff"]), encoding="utf-8")
chat = c.post("/api/chat", json={"session_id": res["session_id"], "question": "How do I fix finding 1?"}).get_json()
print(chat.get("answer", chat))

print("\n=== MILESTONE 4: reports ===")
for ext in ("json", "pdf", "html"):
    body = {"session_id": res["session_id"], "summary_md": res["summary_md"]}
    r = c.post(f"/api/report.{ext}", json=body)
    assert r.status_code == 200, r.data[:200]
    (out / f"report.{ext}").write_bytes(r.data)
    print("saved output/report." + ext)

print("\n=== RAG retrieval check (expected document in top 3) ===")
tests = {"SQL injection parameterized query": "02_", "command injection shell": "02_", "cross-site scripting XSS": "03_",
         "server-side request forgery SSRF": "03_", "hardcoded API key secrets": "04_", "MD5 password hashing": "04_",
         "cyclomatic complexity code smells": "05_", "OWASP Top 10 supply chain": "01_"}
hit = 0
for q, want in tests.items():
    top = [h["source"] for h in RAG.search(q, top_k=3)]
    ok = any(s.startswith(want) for s in top); hit += ok
    print("PASS" if ok else "MISS", q, "->", top[0] if top else "none")
print(f"hit@3: {hit}/{len(tests)} (small smoke test, not a benchmark)")
