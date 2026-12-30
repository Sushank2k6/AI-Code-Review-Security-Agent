# Run guide (Windows PowerShell, VS Code)
Needs Python 3.11 or newer. Extract the ZIP, open the folder in VS Code, then open Terminal.

```powershell
cd AI_CODE_REVIEW_SECURITY_AGENT
py -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe demo.py                       # Milestones 1-4, saves output\
.\venv\Scripts\python.exe -m unittest discover -s tests  # expect OK
.\venv\Scripts\python.exe app.py                         # open http://127.0.0.1:5000
```
No database step: storage is created automatically. No API key needed (offline mode).
Press Ctrl+C to stop. `py` not found: install Python from python.org. Port busy: `$env:PORT="5001"`.

## In the browser
1. Upload `samples\vulnerable.py` (then `samples\Vulnerable.java`) and run analysis.
2. Show findings and fixes, ask the assistant "How do I fix finding 1?".
3. Download the reports.

## Milestones
| Milestone | What to show | Evidence |
|---|---|---|
| 1 Submission + RAG | syntax check, chunk count | demo.py section M1 |
| 2 Code + security agents | findings with severity and CWE | output\*.analysis.json |
| 3 Remediation, summary, assistant | fix advice with retrieved source | output\pr_summary.md |
| 4 Reports + testing | PDF, HTML, JSON | output\report.* |

## RAG files
`knowledge_base\sources\*.md` (5 documents, short summaries written for this project, with OWASP references).
They are indexed at startup. `rag\engine.py` does chunking, vectors and retrieval.
After editing a document, delete `knowledge_base\index` so old chunks are removed.
Default retrieval is local hashed word vectors. For semantic embeddings (large download):
`.\venv\Scripts\python.exe -m pip install sentence-transformers`, then delete the index.

## Limits (say these honestly)
- Detection is rule-based (Python AST plus patterns) and can miss issues or raise false alarms.
- Finding labels use OWASP 2021 numbering; the knowledge base summarises the 2025 list.
- Not built: GitHub/GitLab integration, user accounts and roles, SBOM, sandboxed test execution.
