class ConversationalCodeAssistant:
    """RAG-backed assistant adapter; delegates session-aware dialogue to chatbot service."""
    name = "Conversational Code Assistant"
    def __init__(self, chat_service): self.chat_service = chat_service
    def ask(self, session_id, question):
        return self.chat_service(session_id, question)
