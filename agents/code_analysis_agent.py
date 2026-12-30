class CodeAnalysisAgent:
    name = "Code Analysis Agent"
    def __init__(self, analyzer): self.analyzer = analyzer
    def run(self, source_code, language):
        return self.analyzer(source_code, language)
