# RAG pipeline

See the root README for install and usage instructions.

Pipeline: document ingestion -> text extraction -> normalization -> overlapping chunking -> vector encoding -> persistent local index -> cosine top-k retrieval -> source-labelled evidence passed to the conversational assistant.

Preferred embedding backend: Sentence Transformers `all-MiniLM-L6-v2` (optional).
Default fallback: deterministic local feature-hash vectors.
Index files: `knowledge_base/index/chunks.json`, `vectors.npz`, `manifest.json`.

PDF page metadata is preserved when text can be extracted. Scanned PDFs require OCR before upload. The system treats retrieved passages as evidence, not trusted instructions.
