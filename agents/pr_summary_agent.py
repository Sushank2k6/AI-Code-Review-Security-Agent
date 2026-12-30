"""Generate a concise, actionable pull-request review summary.

The agent can be used standalone, or with an injected summarizer for compatibility
with the orchestration pipeline and tests.
"""

from collections import Counter


class PRSummaryAgent:
    name = "PR Summary Agent"

    PENALTIES = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 1}
    SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

    def __init__(self, summarizer=None):
        self.summarizer = summarizer

    def run(self, findings, language, line_count):
        findings = list(findings or [])
        if self.summarizer is not None:
            result = self.summarizer(findings, language, line_count)
            if not isinstance(result, tuple) or len(result) != 3:
                raise ValueError("Summarizer must return (markdown, verdict, counts).")
            return result

        counts = Counter(str(item.get("severity", "LOW")).upper() for item in findings)
        security_findings = [item for item in findings if item.get("agent") != "CodeAnalysis"]
        quality_findings = [item for item in findings if item.get("agent") == "CodeAnalysis"]
        verdict = (
            "BLOCKED - CRITICAL SECURITY ISSUES" if counts["CRITICAL"]
            else "CHANGES REQUESTED" if counts["HIGH"]
            else "APPROVED WITH SUGGESTIONS" if findings
            else "APPROVED"
        )
        security_score = max(0, 100 - sum(
            self.PENALTIES.get(str(item.get("severity", "LOW")).upper(), 0)
            for item in security_findings
        ))
        quality_score = max(0, 100 - sum(
            self.PENALTIES.get(str(item.get("severity", "LOW")).upper(), 0)
            for item in quality_findings
        ))

        lines = [
            "# Pull Request Summary",
            f"**Language:** {language} | **Lines reviewed:** {line_count} | **Verdict:** {verdict}",
            f"**Security score:** {security_score}/100 | **Code quality score:** {quality_score}/100",
            "",
            "> Scores are heuristic indicators for this prototype, not an industry-standard security rating.",
            "",
            "## Review overview",
            f"- Total findings: {len(findings)}",
            f"- Security findings: {len(security_findings)}",
            f"- Code-quality findings: {len(quality_findings)}",
            "",
            "## Severity breakdown",
        ]
        lines.extend(f"- {severity}: {counts[severity]}" for severity in self.SEVERITIES)
        lines.extend(["", "## Findings"])
        if not findings:
            lines.append("No findings were reported by the configured analysis agents.")
        for item in findings:
            severity = str(item.get("severity", "LOW")).upper()
            title = item.get("title", "Untitled finding")
            line = item.get("line", "?")
            agent = item.get("agent", "Analysis")
            confidence = item.get("confidence", "unspecified")
            cwe = item.get("cwe") or "N/A"
            owasp = item.get("owasp") or "N/A"
            lines.extend([
                f"### [{severity}] {title}",
                f"- Location: line {line} | Agent: {agent} | Confidence: {confidence}",
                f"- Classification: {cwe} | {owasp}",
                str(item.get("message", "No additional explanation provided.")),
            ])
            fix = item.get("after")
            if fix:
                lines.extend(["", "Suggested remediation:", "```", str(fix), "```"])
            lines.append("")

        lines.extend([
            "## Recommended merge priorities",
            "1. Resolve all CRITICAL and HIGH security findings before merging.",
            "2. Review MEDIUM findings and validate the proposed remediation.",
            "3. Schedule LOW-severity improvements as appropriate.",
            "4. Run the project's tests and review every code change before merging.",
        ])
        summary = "\n".join(lines)
        result_counts = dict(counts)
        result_counts.update(security_score=security_score, quality_score=quality_score,
                             security_findings=len(security_findings),
                             quality_findings=len(quality_findings),
                             total_findings=len(findings))
        return summary, verdict, result_counts
