# SecureCode AI — ING5-SE Starter Template (Université SESAME 2026–2027)

This starter template guides you in building **SecureCode AI**, an autonomous, test-driven multi-agent secure code review and automated vulnerability remediation platform supporting **Python**, **Java**, and **JavaScript**.

## Defining 5-Pillar Architecture
1. **Multi-Agent AI (`app/agents/`)**: Role-separated agents (Understanding, Investigator, RAG Remediation, Test Generator, Independent Validator) with bounded retries.
2. **Security RAG (`app/rag/`, `rag_corpus/`)**: Grounded retrieval from OWASP, CWE, and NIST SSDF.
3. **Workflow Automation (`workflows/n8n_securecode_pipeline.json`)**: `n8n` (or Activepieces/Node-RED/Kestra) orchestrating pipeline stages.
4. **Isolated Sandbox Execution (`app/sandbox/`)**: Hardened Docker Sandboxes (or gVisor/Firecracker/Kata/Podman) with `--network=none`, `--cap-drop=ALL`, and resource limits.
5. **Independent Security Validation (`app/agents/`, `tests/`)**: 4-pillar verification (Functional, Security PoC, Regression, Independent Adversarial).

## Quickstart
```bash
cp .env.example .env
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
uvicorn app.main:app --reload --port 8000
```

Or launch the full stack with Docker Compose:
```bash
docker compose up --build
```

## Student Roadmap (`TODO(student)`)
Search for `TODO(student)` across the codebase to complete:
1. Full Java & JavaScript AST/SAST integration (Tree-sitter, SpotBugs/PMD, ESLint, Semgrep).
2. Expanded ML vulnerability classification & prioritization dataset + evaluation report.
3. Full Qdrant vector ingestion of OWASP Top 10:2025, ASVS 5.0, CWE, and NIST SP 800-218.
4. Live LLM integration (Groq / Ollama / OpenAI-compatible) with strict Pydantic output schemas.
5. Live Docker/gVisor/Firecracker sandbox execution of generated functional, security, regression, and adversarial tests.
6. SARIF + PDF report export and interactive dashboard UI.
