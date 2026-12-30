from concurrent.futures import ThreadPoolExecutor
from agents import CodeAnalysisAgent, SecurityVulnerabilityAgent, RemediationAgent, PRSummaryAgent

class AgentOrchestrator:
    """Runs code-quality and security agents concurrently, then remediation and PR summary."""
    def __init__(self, code_analyzer, security_scanner, remediator, summarizer, max_workers=2):
        self.code_agent = CodeAnalysisAgent(code_analyzer)
        self.security_agent = SecurityVulnerabilityAgent(security_scanner)
        self.remediation_agent = RemediationAgent(remediator)
        self.summary_agent = PRSummaryAgent(summarizer)
        self.max_workers = max_workers

    def run(self, source_code, language):
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            code_future = pool.submit(self.code_agent.run, source_code, language)
            security_future = pool.submit(self.security_agent.run, source_code, language)
            findings = code_future.result() + security_future.result()
        unique = []
        for finding in sorted(findings, key=lambda f: (f["agent"] == "Bandit", -f["score"])):
            if finding.get("cwe") and any(
                item.get("line") == finding.get("line") and item.get("cwe") == finding.get("cwe")
                for item in unique
            ):
                continue
            if finding.get("agent") == "Security" and finding.get("rule") == "sqli" and any(
                item.get("rule") == "sqli" and abs(item.get("line", 0) - finding.get("line", 0)) <= 6
                and item.get("kind") == "confirmed-pattern" for item in unique
            ):
                continue
            unique.append(finding)
        unique.sort(key=lambda f: (-f["score"], f["line"]))
        for number, finding in enumerate(unique, 1):
            finding["id"] = number
        self.remediation_agent.run(unique, language)
        summary, verdict, counts = self.summary_agent.run(unique, language, len(source_code.splitlines()))
        return {"findings": unique, "summary_md": summary, "verdict": verdict, "counts": counts}
