class SecurityVulnerabilityAgent:
    name = "Security Vulnerability Agent"
    def __init__(self, scanner): self.scanner = scanner
    def run(self, source_code, language):
        return self.scanner(source_code, language)
