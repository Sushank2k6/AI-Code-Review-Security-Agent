class RemediationAgent:
    name = "Remediation Agent"
    def __init__(self, remediator): self.remediator = remediator
    def run(self, findings, language):
        return self.remediator(findings, language)
