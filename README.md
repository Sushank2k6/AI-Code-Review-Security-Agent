# AI Code Review & Security Analysis Agent

A local-first Flask application for static code review, security checks, remediation guidance, a persistent RAG knowledge base, and downloadable review reports.

## What is included

### Five agent roles
1. **Code Analysis Agent** — Python AST quality checks and Java/code-pattern quality checks.
2. **Security Vulnerability Agent** — configured static rules for SQL injection, secrets, command injection, unsafe dynamic execution, insecure deserialization, weak hashes, XSS sinks, CSRF disablement, TLS verification disablement, debug mode and selected access-control patterns. Python optionally uses Bandit when installed.
3. **Remediation Agent** — rule-specific suggested fixes and safe configured edits; review the diff before accepting. Some findings require manual changes.
4. **PR Summary Agent** — verdict, severity counts, security/quality scores, findings and remediation roadmap.
5. **Conversational Code Assistant** — session-aware follow-up answers using retrieved knowledge-base passages; optional external LLM provider support.

### RAG knowledge base
- Ingests PDF, DOCX, TXT, Markdown, HTML, Python, Java, JavaScript, TypeScript, JSON and YAML documents.
- Extracts text, splits it into overlapping chunks and persists chunk metadata.
- Uses Sentence Transformers embeddings if the optional package and model are available.
- Uses a lightweight deterministic local feature-hash vector fallback otherwise.
- Retrieves top-k relevant passages with source filename and PDF page metadata.
- Built-in secure-coding guidance is indexed automatically on first startup.
- User-added reference files are indexed through the portal and survive restarts.
- Uploaded source documents are never executed.

### Reports
- Markdown, JSON, HTML and PDF export.
- Corrected-code download and re-analysis verification.

## Windows setup (recommended)

Use Python **3.11** (Python 3.11.9 is suitable).

1. Extract the ZIP to a normal folder, for example `C:\AI_CODE_REVIEW_SECURITY_AGENT`.
2. Double-click `setup.bat`. It creates `venv` and installs the dependencies.
3. After setup finishes, double-click `run.bat`.
4. Open `http://127.0.0.1:5000` in Chrome or Edge.

### PowerShell alternative

```powershell
cd C:\AI_CODE_REVIEW_SECURITY_AGENT
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

If PowerShell blocks activation, run this in the same terminal:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

## Optional semantic embeddings

The default install is intentionally lightweight and works without downloading a large ML model. The local feature-hash retrieval fallback is automatic.

To enable Sentence Transformers embeddings (requires internet for the first model download and substantial disk/RAM), activate the venv and run:

```powershell
pip install -r requirements-optional.txt
```

The default model is `sentence-transformers/all-MiniLM-L6-v2`. Set `RAG_EMBEDDING_MODEL` in `.env` if you want a different locally available model. The first run may take time to download model files. Restart the app after installation.

## Optional LLM answers

The app works without an API key. In that mode, responses are based on static findings and retrieved local knowledge-base text.

For natural-language generation, copy `.env.example` to `.env`, configure one provider key supported by `chatbot.py`, and install `python-dotenv` (already included). **Note:** the current app reads environment variables directly; if using `.env`, add `from dotenv import load_dotenv; load_dotenv()` near the top of `app.py` before provider configuration is read.

When an external LLM provider is enabled, submitted code, findings, conversation context and retrieved snippets may be sent to that provider. Review its privacy and retention policy before using it with confidential code.

## Using the application

1. Paste Python or Java code, or upload a `.py` / `.java` source file.
2. Select the language or use auto-detect.
3. Select **Analyze**.
4. Review findings, severity, CWE/OWASP mapping, remediation suggestions and corrected code.
5. Review the diff and select **Verify fix** to re-run static analysis.
6. Upload approved OWASP/security guideline documents in the RAG section.
7. Ask follow-up questions in the assistant panel. The assistant displays retrieved source labels.
8. Export Markdown, JSON, HTML or PDF reports.

## Knowledge-base API

- `GET /api/knowledge-base/status`
- `POST /api/knowledge-base/upload` — multipart field `file`; optional `category`.
- `POST /api/knowledge-base/search` — JSON body: `{"query":"parameterized SQL query","top_k":5}`.

The upload limit is 12 MB per file. PDF text extraction does not OCR scanned/image-only PDFs; OCR them before ingestion.

## Tests

From the project directory with the virtual environment active:

```powershell
python -m unittest discover -s tests -v
python -m py_compile app.py chatbot.py languages.py rag\engine.py agents\*.py orchestration\*.py
```

The included tests cover RAG chunking/retrieval, duplicate prevention, persistence, chatbot-to-RAG retrieval, and orchestration merging. Run them on your machine after installing requirements.

## Important limitations and safe use

- This is **static analysis**, not proof that code is secure. Findings are heuristic and can include false positives or miss vulnerabilities.
- Java support uses configured pattern rules and an optional local `javac` syntax check; it is not a full Java semantic/data-flow analyzer.
- The Python SQL taint logic is intentionally limited and is not whole-program taint analysis.
- Automated fixes are suggestions. Inspect the corrected code and run your own unit/integration tests before merging.
- The security/quality scores are project heuristics, not CVSS scores or an industry certification.
- The app is intended for local development. Do not expose the Flask development server directly to the public internet.
- Keep `knowledge_base/index/` private: it stores extracted document text and local vectors. Do not index credentials, private customer data or documents you are not authorized to use.

## Troubleshooting

**`py` is not recognized:** Install Python 3.11 and enable “Add Python to PATH”.

**`pip install` fails:** Check internet access, then run `python -m pip install --upgrade pip` and retry.

**Port 5000 is busy:** Close the other process using port 5000, or change the `port=5000` value at the bottom of `app.py`.

**The RAG panel shows zero user documents:** Built-in guides are indexed automatically; upload your own PDF/DOCX/TXT/MD guideline using the panel.

**Semantic model download fails:** The app automatically falls back to local feature-hash retrieval. You can continue using the project offline.

**PDF export says dependency missing:** Run `pip install reportlab` inside the activated virtual environment.

## Validation, benchmark and deployment hardening

- **Regression benchmark:** `python benchmark/run_benchmark.py` reports TP/FP/FN/TN, precision, recall, F1 and clean-fixture false-positive rate. The included corpus is deliberately small and synthetic; it must not be presented as real-world accuracy.
- **Java compiler validation:** install a JDK and put `javac` on `PATH`. Java validation then invokes `javac -Xlint:all -proc:none` for parser, symbol and type diagnostics. This is compiler-backed semantic validation of supplied sources, not full interprocedural security taint analysis. Optional Semgrep rules add local taint/pattern checks when Semgrep is installed.
- **Automated checks:** `python -m unittest discover -s tests -v`; HTTP integration tests are enabled when Flask is installed. `python tools/security_audit.py` runs Bandit and pip-audit when installed; missing scanners are reported as not installed, never as passes.
- **Validate real project fixes:** run `python tools/validate_project_fixes.py <project-folder> --suite pytest` (or `python-tests`, `npm-test`, `maven-test`, `gradle-test`, `go-test`, `dotnet-test`). It asks for confirmation because project tests execute project code. Static re-analysis alone is not proof that a fix is behaviorally correct.
- **Local run:** `setup.bat`, then `run.bat`. The development server binds to `127.0.0.1` and debug mode is disabled.
- **Production-shaped run:** set `APP_ENV=production`, `APP_ACCESS_USERNAME`, and `APP_ACCESS_PASSWORD`, then run `run_production.bat`. This uses Waitress and HTTP Basic authentication. Put it behind a TLS reverse proxy before exposing it to a network; do not expose the Waitress listener directly to the public internet. Set a stable `FLASK_SECRET_KEY` and `COOKIE_SECURE=1` behind HTTPS.

### What this package cannot truthfully certify

It does not claim complete Java interprocedural data-flow analysis, externally validated vulnerability precision/recall, a live browser session on your Windows machine, or a deployed production service. Those require a representative labelled corpus, the target JDK/dependencies and project test suites, and a real deployment environment. The supplied benchmark and test commands make those validations reproducible rather than pretending they have already happened.
