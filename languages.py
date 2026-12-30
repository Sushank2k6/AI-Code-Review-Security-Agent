"""Language adapter registry: detection, syntax checking (real compilers/parsers when installed), per-language rules.
Support levels are honest: only Python gets AST analysis; everything else is pattern rules + optional syntax check."""
import os, re, shutil, subprocess, tempfile

LANGS = {
 "python":     dict(ext=".py",   support="Full (AST + rules)",      limits="AST analysis, cross-line SQL taint, optional Bandit.", syn=None),
 "java":       dict(ext=".java", support="Compiler-backed checks + pattern rules", limits="javac performs parsing, symbol/type resolution and compilation diagnostics when a JDK is installed; security rules remain pattern-based and do not provide complete interprocedural taint analysis.", syn=["javac", "-proc:none"]),
 "javascript": dict(ext=".js",   support="Partial (pattern rules)", limits="Pattern rules only; syntax via 'node --check' if installed.", syn=["node", "--check"]),
 "typescript": dict(ext=".ts",   support="Partial (pattern rules)", limits="Pattern rules only; syntax via tsc if installed.", syn=["tsc", "--noEmit"]),
 "c":          dict(ext=".c",    support="Basic (pattern rules)",   limits="Unsafe-function rules only; syntax via gcc if installed.", syn=["gcc", "-fsyntax-only"]),
 "cpp":        dict(ext=".cpp",  support="Basic (pattern rules)",   limits="Unsafe-function rules only; syntax via g++ if installed.", syn=["g++", "-fsyntax-only"]),
 "csharp":     dict(ext=".cs",   support="Basic (pattern rules)",   limits="Pattern rules only; no syntax checker wired up.", syn=None),
 "php":        dict(ext=".php",  support="Basic (pattern rules)",   limits="Pattern rules only; syntax via 'php -l' if installed.", syn=["php", "-l"]),
 "go":         dict(ext=".go",   support="Basic (pattern rules)",   limits="Pattern rules only; syntax via gofmt if installed.", syn=["gofmt", "-e"]),
 "ruby":       dict(ext=".rb",   support="Basic (pattern rules)",   limits="Pattern rules only; syntax via 'ruby -c' if installed.", syn=["ruby", "-c"]),
}
EXT = {v["ext"]: k for k, v in LANGS.items()} | {".jsx": "javascript", ".tsx": "typescript", ".cc": "cpp", ".h": "c", ".hpp": "cpp"}

def detect_language(filename, code):
    ext = os.path.splitext(filename or "")[1].lower()
    if ext in EXT: return EXT[ext]
    for lang, rx in [("php", r"<\?php"), ("go", r"^package \w+|\bfunc \w+\("), ("csharp", r"^using System|namespace \w+"),
                     ("java", r"public\s+class|import java\.|System\.out\.println"), ("cpp", r"#include\s*<(iostream|vector|string)>|std::"),
                     ("c", r"#include\s*<std\w+\.h>"), ("typescript", r":\s*(string|number|boolean)\b.*[=)]|interface \w+ \{"),
                     ("javascript", r"console\.log|\bconst \w+ =|=>|require\(|function \w+\("), ("python", r"^\s*(def |import |from \w+ import )"),
                     ("ruby", r"^\s*def \w+.*\n(.*\n)*?\s*end\b")]:
        if re.search(rx, code, re.M): return lang
    return None

def syntax_check(code, lang):
    """Returns (error|None, note). Compilers run in syntax-only mode and never execute the submitted code."""
    spec = LANGS[lang]; cmd = spec["syn"]
    if lang == "java" and cmd:
        cmd = ["javac", "-Xlint:all", "-proc:none"]
    if cmd and shutil.which(cmd[0]):
        with tempfile.TemporaryDirectory() as d:
            m = re.search(r"public\s+(?:final\s+)?(?:class|interface|enum)\s+(\w+)", code) if lang == "java" else None
            p = os.path.join(d, (m.group(1) if m else "Main") + spec["ext"]); open(p, "w", encoding="utf-8").write(code)
            extra = ["-d", d] if lang == "java" else []
            try: r = subprocess.run(cmd + extra + [p], capture_output=True, text=True, timeout=20, cwd=d)
            except subprocess.TimeoutExpired: return "Syntax check timed out", None
            if r.returncode: return (r.stderr or r.stdout)[:400].replace(d, "").strip(), None
        return None, f"Syntax verified with {cmd[0]}"
    s = re.sub(r'"(\\.|[^"\\])*"|//.*|/\*.*?\*/', "", code, flags=re.S)
    if s.count("{") != s.count("}") or s.count("(") != s.count(")"):
        return f"{lang}: unbalanced braces/parentheses", None
    return None, f"Syntax NOT verified ({cmd[0] if cmd else 'no checker'} not available) - only bracket balance was checked"

SECRET = r"(?i)(password|passwd|pwd|secret|api_?key|token)\w*\s*[:=]\s*[\"'][^\"']{4,}[\"']"
GEN = [  # rule, title, regex, severity, kb, languages
 ("secret", "Hardcoded Secret", SECRET, "HIGH", "secrets", "javascript typescript csharp php go ruby c cpp"),
 ("sqli", "Possible SQL Injection", r"\.(query|execute|raw)\(\s*[`\"'].*(\+|\$\{)|(mysql_query|mysqli_query|->query)\(.*\$|(Query|Exec)\(.*(\+|Sprintf)|SqlCommand\(.*\+|(where|find_by_sql|execute)\(\"[^\"]*#\{", "CRITICAL", "sqli", "javascript typescript php go csharp ruby"),
 ("cmdi", "Possible Command Injection", r"child_process|\bexecSync?\(|\b(system|shell_exec|passthru|popen)\(|exec\.Command\(.*\+|Process\.Start\(|`[^`]*#\{|%x\(", "HIGH", "cmdi", "javascript typescript php go csharp ruby c cpp"),
 ("xss", "Possible XSS sink", r"innerHTML|document\.write\(|dangerouslySetInnerHTML|echo\s+\$_(GET|POST|REQUEST)|\.html_safe|\braw\(", "MEDIUM", "xss", "javascript typescript php ruby"),
 ("eval", "Dynamic Code Execution", r"(?<![\w.])eval\(|new Function\(|instance_eval", "HIGH", "eval", "javascript typescript php ruby"),
 ("deser", "Insecure Deserialization", r"\bunserialize\(|Marshal\.load|YAML\.load\(|BinaryFormatter", "HIGH", "deser", "php ruby csharp"),
 ("crypto", "Weak Hash Algorithm", r"(?i)createHash\([\"'](md5|sha1)|\bmd5\(|\bsha1\(|MD5\.Create|SHA1\.Create|md5\.New|sha1\.New|Digest::(MD5|SHA1)", "MEDIUM", "crypto", "javascript typescript php go csharp ruby"),
 ("tls", "TLS Verification Disabled", r"InsecureSkipVerify:\s*true|rejectUnauthorized:\s*false|VERIFY_NONE|CURLOPT_SSL_VERIFYPEER,\s*(false|0)", "HIGH", "tls", "javascript typescript go ruby php"),
 ("bufover", "Unsafe C string function", r"\b(gets|strcpy|strcat|sprintf)\s*\(", "HIGH", "memory", "c cpp"),
 ("fmt", "Possible format string vulnerability", r"\bprintf\s*\(\s*[a-zA-Z_]\w*\s*\)", "HIGH", "memory", "c cpp"),
]
LANG_FIX = {
 "java": {"sqli": ('stmt.executeQuery("... WHERE id=" + id)', 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE id = ?");\nps.setInt(1, id);\nResultSet rs = ps.executeQuery();'),
          "secret": ('String password = "hunter2";', 'String password = System.getenv("APP_PASSWORD");')},
 "javascript": {"sqli": ("db.query('... WHERE id=' + id)", "db.query('SELECT * FROM t WHERE id = ?', [id])  // driver placeholders"),
                "xss": ("el.innerHTML = userInput", "el.textContent = userInput"), "eval": ("eval(expr)", "// avoid eval; parse input explicitly (e.g. JSON.parse for data)"),
                "secret": ("const key = 'abc123'", "const key = process.env.API_KEY")},
 "typescript": {"sqli": ("db.query('... WHERE id=' + id)", "db.query('SELECT * FROM t WHERE id = $1', [id])"), "xss": ("el.innerHTML = userInput", "el.textContent = userInput")},
 "php": {"sqli": ('$db->query("... id=$id")', '$st = $pdo->prepare("SELECT * FROM t WHERE id = ?");\n$st->execute([$id]);'),
         "xss": ("echo $_GET['q'];", "echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');"), "deser": ("unserialize($d)", "json_decode($d, true)")},
 "go": {"sqli": ('db.Query("... id=" + id)', 'db.Query("SELECT * FROM t WHERE id = $1", id)'), "tls": ("InsecureSkipVerify: true", "InsecureSkipVerify: false // keep default verification")},
 "c": {"bufover": ("strcpy(dst, src);", "snprintf(dst, sizeof dst, \"%s\", src);"), "fmt": ("printf(user);", 'printf("%s", user);')},
 "cpp": {"bufover": ("strcpy(dst, src);", "std::string dst = src;  // or snprintf with sizeof")},
 "ruby": {"sqli": ('User.where("name = \'#{n}\'")', 'User.where("name = ?", n)'), "deser": ("YAML.load(s)", "YAML.safe_load(s)")},
 "csharp": {"sqli": ('new SqlCommand("... " + id, c)', 'var cmd = new SqlCommand("... WHERE id = @id", c);\ncmd.Parameters.AddWithValue("@id", id);')},
}
def generic_security(code, lang, F, META):
    out = []
    for i, l in enumerate(code.splitlines(), 1):
        if l.strip().startswith(("//", "#", "*", "/*")): continue
        for rid, title, rx, sev, kb, langs in GEN:
            if lang in langs.split() and re.search(rx, l):
                low = rid == "secret" and re.search(r"(?i)example|test|dummy|changeme|your_|xxx|\$\{|process\.env", l)
                out.append(F("Security", rid, "Possible placeholder credential" if low else title, "LOW" if low else sev, i, l.strip()[:110], kb,
                             "Low" if low else "Medium", "heuristic"))
    return out
