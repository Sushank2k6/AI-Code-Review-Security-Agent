import tempfile
import unittest
from pathlib import Path
from rag import RAGEngine


class RAGEngineTests(unittest.TestCase):
    def test_chunking_and_search(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            source = base / "owasp.txt"
            source.write_text(
                "SQL injection occurs when untrusted input is concatenated into SQL. "
                "Use parameterized queries and prepared statements.\n\n"
                "Cross-site scripting occurs when output is not encoded. "
                "Use context-aware output encoding.", encoding="utf-8")
            engine = RAGEngine(storage_dir=base / "index", chunk_size=300, overlap=30)
            result = engine.ingest_file(source)
            self.assertGreater(result["added_chunks"], 0)
            hits = engine.search("How do I prevent SQL injection?", top_k=3)
            self.assertTrue(hits)
            self.assertIn("parameterized", " ".join(x["text"] for x in hits).lower())
            self.assertEqual(hits[0]["source"], "owasp.txt")

    def test_deduplication_and_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            source = base / "guide.md"
            source.write_text("# Secrets\nNever hardcode API keys.", encoding="utf-8")
            first = RAGEngine(storage_dir=base / "index")
            one = first.ingest_file(source)
            two = first.ingest_file(source)
            self.assertGreater(one["added_chunks"], 0)
            self.assertEqual(two["added_chunks"], 0)
            second = RAGEngine(storage_dir=base / "index")
            self.assertEqual(second.status()["chunks"], first.status()["chunks"])


if __name__ == "__main__":
    unittest.main()
