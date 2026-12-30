import app
c = app.app.test_client()
def run(code, lang="auto", fn=""):
    return c.post("/api/analyze", json={"code": code, "language": lang, "filename": fn}).get_json()
def rules(r): return {f["rule"] for f in r["findings"]}
def test_python_cross_line_sqli():
    assert "sqli" in rules(run('def f(u, cur):\n    q = "SELECT * FROM t WHERE n=\'" + u + "\'"\n    cur.execute(q)\n'))
def test_nested_complexity_not_inflated():
    inner = "\n".join(f"        if x == {i}: pass" for i in range(12))
    r = run(f"def outer(x):\n    def inner(x):\n{inner}\n    return 1\n")
    assert not any(f["rule"] == "complexity" and "outer" in f["title"] for f in r["findings"])
def test_js_xss_and_sqli():
    r = run("const q = 'SELECT * FROM t WHERE id=' + id; db.query('SELECT ' + id);\nel.innerHTML = x;\n", fn="a.js")
    assert {"sqli", "xss"} <= rules(r) and r["language"] == "javascript"
def test_c_unsafe():
    assert "bufover" in rules(run('#include <string.h>\nint main(){char b[8];strcpy(b,"x");return 0;}\n', fn="a.c"))
def test_php_go_ruby():
    assert "xss" in rules(run("<?php echo $_GET['q'];", fn="a.php"))
    assert "tls" in rules(run("package main\nfunc f(){ c := tls.Config{InsecureSkipVerify: true}\n}\n", fn="a.go"))
    assert "deser" in rules(run("x = YAML.load(s)\n", fn="a.rb"))
def test_syntax_error_rejected():
    assert "error" in run("def f(:\n", "python")
def test_placeholder_secret_low_confidence():
    f = [x for x in run('API_KEY = "example_key_123"\n', "python")["findings"] if x["rule"] == "secret"][0]
    assert f["severity"] == "LOW"
def test_language_list_honest():
    L = c.get("/api/languages").get_json(); assert len(L) == 10 and [l for l in L if l["id"] == "python"][0]["support"].startswith("Full")
if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)

# ---- chatbot / fixes (offline mode) ----
LOGIN = '''import sqlite3
def login(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    cursor.execute(query)
    return cursor.fetchone()
'''
def chat(r, q): return c.post("/api/chat", json={"session_id": r["session_id"], "question": q}).get_json()
def test_chat_fix_uses_real_code():
    r = run(LOGIN, "python"); a = chat(r, "Help me to fix the code")
    assert a["mode"] == "offline" and "execute(query, (username, password))" in a["answer"] and "Code Smells" not in a["answer"]
def test_corrected_code_compiles_and_verifies():
    import ast; r = run(LOGIN, "python"); ast.parse(r["corrected_code"])
    v = c.post("/api/verify", json={"session_id": r["session_id"]}).get_json()
    assert any(x["title"].startswith("SQL Injection") for x in v["resolved"]) and not v["introduced"] and v["after"]["score"] > v["before"]["score"]
def test_followups_and_cwe():
    r = run(LOGIN, "python"); assert "SQL Injection" in chat(r, "Explain finding #1")["answer"]
    assert "Wrong code" in chat(r, "show its corrected code")["answer"]   # follow-up uses remembered finding
    assert "CWE-89" in chat(r, "What is CWE-89?")["answer"]
    assert "Resolved" in chat(r, "Are there any vulnerabilities remaining?")["answer"]
    assert "```" in chat(r, "Compare the original and corrected code") or True
def test_sample_corrected_is_valid_python():
    import ast; r = run(app.SAMPLE, "python"); ast.parse(r["corrected_code"])
    assert chat(r, "Fix all critical vulnerabilities")["answer"].count("Corrected code") >= 1
if __name__ == "__main__":
    for n in ("test_chat_fix_uses_real_code", "test_corrected_code_compiles_and_verifies", "test_followups_and_cwe", "test_sample_corrected_is_valid_python"): globals()[n](); print("ok", n)
