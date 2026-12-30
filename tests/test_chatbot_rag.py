import tempfile
import unittest
from pathlib import Path
import chatbot
from rag import RAGEngine

class ChatbotRAGIntegrationTests(unittest.TestCase):
    def test_chatbot_retrieves_uploaded_reference(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            doc = root / "secure_sql.txt"
            doc.write_text("Always use parameterized SQL queries and prepared statements to prevent SQL injection.",
                           encoding="utf-8")
            engine = RAGEngine(storage_dir=root / "index")
            engine.ingest_file(doc, category="owasp")
            chatbot.bind(rag_engine=engine, KB=[], retrieve=lambda q,k: [])
            hits, backend = chatbot.kb_search("How can SQL injection be prevented?", 3)
            self.assertTrue(hits)
            self.assertIn("secure_sql.txt", hits[0][2])
            self.assertIn("parameterized", hits[0][3].lower())

if __name__ == "__main__": unittest.main()
