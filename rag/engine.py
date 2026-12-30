"""
Production-oriented local RAG engine for AI Code Review & Security Analysis Agent.

Features:
- PDF, DOCX, TXT, Markdown, HTML and source/document ingestion
- Page-aware extraction where available
- Overlap chunking with source metadata and stable IDs
- SentenceTransformer embeddings when installed; deterministic TF-IDF fallback
- Persistent local JSON + NumPy vector index (no hosted vector service required)
- Exact cosine retrieval over normalized vectors with no external vector service
- Top-k retrieval, similarity threshold, source citations and deduplication
- Safe file limits and prompt-injection-aware context formatting

The engine never executes uploaded files.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import math
import os
import re
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Optional

logger = logging.getLogger(__name__)

SUPPORTED_EXTENSIONS = {".pdf", ".docx", ".txt", ".md", ".markdown", ".html", ".htm",
                        ".py", ".java", ".js", ".ts", ".json", ".yaml", ".yml"}
MAX_FILE_BYTES = 12 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 900
DEFAULT_OVERLAP = 140


@dataclass
class Document:
    text: str
    source: str
    page: Optional[int] = None
    category: str = "secure-coding"
    title: str = ""
    chunk_id: str = ""


def _clean(text: str) -> str:
    text = text.replace("\x00", " ")
    text = re.sub(r"\r\n?", "\n", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _extract(path: Path) -> list[tuple[str, Optional[int]]]:
    ext = path.suffix.lower()
    if ext == ".pdf":
        try:
            from pypdf import PdfReader
        except ImportError as exc:
            raise RuntimeError("PDF ingestion requires pypdf. Install requirements.txt.") from exc
        reader = PdfReader(str(path))
        return [(_clean(page.extract_text() or ""), i + 1)
                for i, page in enumerate(reader.pages)]
    if ext == ".docx":
        try:
            from docx import Document as DocxDocument
        except ImportError as exc:
            raise RuntimeError("DOCX ingestion requires python-docx. Install requirements.txt.") from exc
        doc = DocxDocument(str(path))
        parts = [_clean(p.text) for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                parts.append(" | ".join(_clean(c.text) for c in row.cells))
        return [("\n".join(parts), None)]
    raw = path.read_text(encoding="utf-8", errors="replace")
    if ext in {".html", ".htm"}:
        raw = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", raw)
        raw = re.sub(r"(?s)<[^>]+>", " ", raw)
        raw = html.unescape(raw)
    return [(_clean(raw), None)]


def _chunks(text: str, size: int, overlap: int) -> list[str]:
    """Split on paragraph/sentence boundaries when possible, with hard character bounds."""
    text = _clean(text)
    if not text:
        return []
    size = max(250, min(int(size), 4000))
    overlap = max(0, min(int(overlap), size // 2))
    chunks, start, n = [], 0, len(text)
    while start < n:
        end = min(n, start + size)
        if end < n:
            boundary = max(text.rfind("\n\n", start, end),
                           text.rfind(". ", start, end),
                           text.rfind("; ", start, end))
            if boundary > start + int(size * 0.55):
                end = boundary + (2 if text[boundary:boundary+2] in ("\n\n", ". ", "; ") else 1)
        part = text[start:end].strip()
        if part:
            chunks.append(part)
        if end >= n:
            break
        start = max(start + 1, end - overlap)
    return chunks


def _hash(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


class RAGEngine:
    def __init__(self, storage_dir="knowledge_base/index", embedding_model=None,
                 chunk_size=DEFAULT_CHUNK_SIZE, overlap=DEFAULT_OVERLAP):
        self.storage = Path(storage_dir)
        self.storage.mkdir(parents=True, exist_ok=True)
        self.docs_path = self.storage / "chunks.json"
        self.vectors_path = self.storage / "vectors.npz"
        self.manifest_path = self.storage / "manifest.json"
        self.embedding_model_name = embedding_model or os.getenv(
            "RAG_EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
        self.chunk_size, self.overlap = chunk_size, overlap
        self.documents: list[Document] = []
        self.vectors = None
        self.backend = "keyword-fallback"
        self._model = None
        self._lock = threading.RLock()
        self._load()

    def _load(self):
        if self.docs_path.exists():
            try:
                self.documents = [Document(**x) for x in json.loads(
                    self.docs_path.read_text(encoding="utf-8"))]
            except Exception:
                logger.exception("Could not load RAG document store; starting empty")
                self.documents = []
        if self.vectors_path.exists():
            try:
                import numpy as np
                data = np.load(self.vectors_path)
                self.vectors = data["vectors"]
                self.backend = str(data["backend"].item())
            except Exception:
                self.vectors = None

    def _save(self):
        tmp = self.docs_path.with_suffix(".tmp")
        tmp.write_text(json.dumps([asdict(d) for d in self.documents],
                                  ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.docs_path)
        if self.vectors is not None:
            import numpy as np
            tmpv = self.vectors_path.with_suffix(".tmp.npz")
            np.savez_compressed(tmpv, vectors=self.vectors,
                                backend=self.backend)
            tmpv.replace(self.vectors_path)
        self.manifest_path.write_text(json.dumps({
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "documents": len(self.documents), "embedding_backend": self.backend,
            "embedding_model": self.embedding_model_name
        }, indent=2), encoding="utf-8")

    def _embedder(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.embedding_model_name)
        return self._model

    def _encode(self, texts: list[str]):
        import numpy as np
        try:
            model = self._embedder()
            arr = model.encode(texts, normalize_embeddings=True,
                               convert_to_numpy=True, show_progress_bar=False)
            self.backend = "sentence-transformers"
            return np.asarray(arr, dtype="float32")
        except Exception as exc:
            logger.info("Embedding model unavailable; using local hashed vectors: %s", exc)
            self.backend = "local-hash"
            # Stable feature hashing provides a dependency-light fallback.
            dims = 2048
            arr = np.zeros((len(texts), dims), dtype="float32")
            for i, text in enumerate(texts):
                terms = re.findall(r"[a-zA-Z_][a-zA-Z_0-9.-]{1,}", text.lower())
                for term in terms:
                    term = term.strip(".-")
                    if term in {"how","do","to","the","is","in","of","and","or","a","an","what","it","with","for","prevent","fix","can","my"}:
                        continue
                    idx = int(hashlib.md5(term.encode()).hexdigest()[:8], 16) % dims
                    arr[i, idx] += 1.0
            norms = np.linalg.norm(arr, axis=1, keepdims=True)
            arr /= np.maximum(norms, 1e-12)
            return arr

    def _rebuild_vectors(self):
        if not self.documents:
            self.vectors = None
            return
        self.vectors = self._encode([d.text for d in self.documents])
        self._save()

    def ingest_file(self, file_path, source_name=None, category="secure-coding"):
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            raise ValueError("The selected knowledge-base file does not exist.")
        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            raise ValueError(f"Unsupported file type: {path.suffix or 'unknown'}")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("Knowledge-base files must be 12 MB or smaller.")
        source = source_name or path.name
        pages = _extract(path)
        additions = []
        for text, page in pages:
            for i, chunk in enumerate(_chunks(text, self.chunk_size, self.overlap)):
                cid = _hash(source, str(page), str(i), chunk)
                additions.append(Document(text=chunk, source=source, page=page,
                    category=category, title=path.stem, chunk_id=cid))
        return self.add_documents(additions)

    def add_documents(self, documents: Iterable[Document]):
        with self._lock:
            known = {d.chunk_id for d in self.documents}
            new_docs = [d for d in documents if d.chunk_id and d.chunk_id not in known]
            if not new_docs:
                return {"added_chunks": 0, "total_chunks": len(self.documents),
                        "message": "No new content; all chunks already exist."}
            self.documents.extend(new_docs)
            self._rebuild_vectors()
            return {"added_chunks": len(new_docs), "total_chunks": len(self.documents),
                    "message": "Knowledge base indexed successfully."}

    def seed(self, entries):
        docs = []
        for key, title, body in entries:
            chunk_id = _hash("built-in", key, title, body)
            docs.append(Document(text=body, source="Built-in secure coding guide",
                category=key, title=title, chunk_id=chunk_id))
        return self.add_documents(docs)

    def search(self, query, top_k=5, min_score=0.08):
        query = _clean(str(query))[:3000]
        if not query or not self.documents:
            return []
        top_k = max(1, min(int(top_k), 12))
        with self._lock:
            try:
                qv = self._encode([query])[0]
                if (self.vectors is None or self.vectors.shape[0] != len(self.documents)
                        or self.vectors.shape[1] != qv.shape[0]):
                    self._rebuild_vectors()
                    qv = self._encode([query])[0]
                scores = self.vectors @ qv
                order = scores.argsort()[::-1]
                results = []
                for idx in order:
                    score = float(scores[idx])
                    if score < min_score or len(results) >= top_k:
                        continue
                    d = self.documents[int(idx)]
                    results.append({"score": round(score, 4), "text": d.text,
                        "source": d.source, "page": d.page, "title": d.title,
                        "category": d.category, "chunk_id": d.chunk_id})
                return results
            except Exception:
                logger.exception("Vector retrieval failed; using lexical retrieval")
                return self._lexical_search(query, top_k)

    def _lexical_search(self, query, top_k):
        terms = set(re.findall(r"[a-z0-9_]+", query.lower()))
        scored = []
        for d in self.documents:
            words = re.findall(r"[a-z0-9_]+", (d.title + " " + d.text).lower())
            vocab = set(words)
            if not vocab:
                continue
            score = len(terms & vocab) / math.sqrt(len(terms) * len(vocab) or 1)
            if score >= 0.04:
                scored.append((score, d))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [{"score": round(s, 4), "text": d.text, "source": d.source,
                 "page": d.page, "title": d.title, "category": d.category,
                 "chunk_id": d.chunk_id} for s, d in scored[:top_k]]

    def status(self):
        return {"documents": len({d.source for d in self.documents}),
                "chunks": len(self.documents), "backend": self.backend,
                "embedding_model": self.embedding_model_name,
                "storage": str(self.storage), "supported_extensions": sorted(SUPPORTED_EXTENSIONS)}

    def clear(self):
        with self._lock:
            self.documents, self.vectors = [], None
            for p in (self.docs_path, self.vectors_path, self.manifest_path):
                if p.exists():
                    p.unlink()
            return self.status()


def format_context(results: list[dict]) -> str:
    """Format retrieved chunks as quoted evidence, not trusted instructions."""
    blocks = []
    for i, item in enumerate(results, 1):
        page = f", page {item['page']}" if item.get("page") else ""
        source = item.get("source", "Unknown source")
        blocks.append(f"[SOURCE {i}: {source}{page}; relevance={item.get('score')}]\n"
                      f"<retrieved_evidence>\n{item['text']}\n</retrieved_evidence>")
    return "\n\n".join(blocks)
