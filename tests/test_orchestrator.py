import unittest
from orchestration import AgentOrchestrator

def code_agent(code, lang):
    return [{"agent":"CodeAnalysis","rule":"smell","title":"Long method","severity":"LOW","score":2,
             "line":1,"message":"Refactor","cwe":"","kind":"heuristic"}]

def security_agent(code, lang):
    return [{"agent":"Security","rule":"sqli","title":"SQL Injection","severity":"CRITICAL","score":9.5,
             "line":2,"message":"Use parameters","cwe":"CWE-89","kind":"confirmed-pattern"}]

def remediate(findings, lang):
    for f in findings: f["after"]="Use a parameterized query."
    return findings

def summarize(findings, lang, lines):
    return "Summary", "BLOCKED", {"CRITICAL":1}, 

class OrchestratorTests(unittest.TestCase):
    def test_runs_agents_and_merges_findings(self):
        runner=AgentOrchestrator(code_agent, security_agent, remediate, summarize)
        result=runner.run("line1\nline2","python")
        self.assertEqual(len(result["findings"]),2)
        self.assertEqual(result["findings"][0]["id"],1)
        self.assertIn("after",result["findings"][0])
        self.assertEqual(result["verdict"],"BLOCKED")

if __name__ == "__main__": unittest.main()
