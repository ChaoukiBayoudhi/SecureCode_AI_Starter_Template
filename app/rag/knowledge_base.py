import json
from pathlib import Path
from typing import List
from app.models.schemas import RAGCitation


class SecurityRAGStore:
    """
    Security RAG store indexing OWASP, CWE, and NIST SSDF guidance.
    TODO(student): Connect to Qdrant with real embeddings (e.g., sentence-transformers)
    and full OWASP Cheat Sheet / CWE / NIST SP 800-218 corpora.
    """

    def __init__(self, seed_path: Path | None = None) -> None:
        default_path = Path(__file__).resolve().parents[2] / "rag_corpus" / "owasp_cwe_nist_seed.json"
        path = seed_path or default_path
        with open(path, "r", encoding="utf-8") as f:
            self._docs = json.load(f)

    def retrieve(self, cwe_id: str, top_k: int = 2) -> List[RAGCitation]:
        exact = [RAGCitation(**d) for d in self._docs if d["cwe_id"] == cwe_id]
        if exact:
            return exact[:top_k]
        return [RAGCitation(**d) for d in self._docs[:top_k]]
