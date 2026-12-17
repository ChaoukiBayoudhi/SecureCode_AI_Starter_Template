# SecureCode AI — FastAPI Starter Template

<p align="center">
  <strong>Université SESAME · ING5-SE · Academic Year 2026–2027</strong><br>
  Secure Software Development &amp; Agentic Application Security<br>
  Instructor: <strong>Chaouki Bayoudhi</strong>
</p>

<p align="center">
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI 0.115.6" src="https://img.shields.io/badge/FastAPI-0.115.6-009688?logo=fastapi&logoColor=white">
  <img alt="Pydantic 2.10.4" src="https://img.shields.io/badge/Pydantic-2.10.4-E92063">
  <img alt="scikit-learn 1.6.0" src="https://img.shields.io/badge/scikit--learn-1.6.0-F7931E?logo=scikitlearn&logoColor=white">
  <img alt="Qdrant client 1.12.1" src="https://img.shields.io/badge/Qdrant-1.12.1-DC244C">
  <img alt="License academic starter" src="https://img.shields.io/badge/use-ING5--SE%20exam%20starter-0B3C5D">
</p>

<p align="center">
  Official <strong>Python / FastAPI</strong> scaffold for the final exam project
  <em>SecureCode AI: Intelligent Multi-Agent Secure Code Review and Automated Vulnerability Remediation Platform</em>.
</p>

> This repository is a **starter**, not a finished exam solution. It wires the five required pillars into a runnable FastAPI service so you can replace stubs with a real SAST/AST engine, ML model, RAG store, multi-agent loop, n8n workflow, and isolated sandbox.

---

## Table of contents

- [Choose your stack](#choose-your-stack)
- [What the exam requires](#what-the-exam-requires)
- [What this starter already does](#what-this-starter-already-does)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Quickstart](#quickstart)
- [API](#api)
- [Sample vulnerable programs](#sample-vulnerable-programs)
- [n8n workflow](#n8n-workflow)
- [Security RAG seed](#security-rag-seed)
- [Student roadmap](#student-roadmap)
- [Hardening notes for this scaffold](#hardening-notes-for-this-scaffold)
- [References](#references)

---

## Choose your stack

Pick **one** starter. All three target the same SecureCode AI exam.

| Stack | Repository | Default port |
| --- | --- | --- |
| **FastAPI** (this repo) | [SecureCode_AI_Starter_Template](https://github.com/ChaoukiBayoudhi/SecureCode_AI_Starter_Template) | `8000` |
| Django | [securecode-ai-django-template](https://github.com/ChaoukiBayoudhi/securecode-ai-django-template) | `8000` |
| Spring Boot | [securecode-ai-springboot-template](https://github.com/ChaoukiBayoudhi/securecode-ai-springboot-template) | `8080` |

---

## What the exam requires

SecureCode AI must accept **Python**, **Java**, or **JavaScript** source and run a closed loop:

1. **Multi-agent AI** — Understanding, Investigator, RAG Remediation, Test Generator, Independent Validator
2. **Security RAG** — grounded retrieval from OWASP, CWE, and NIST SSDF
3. **Workflow automation** — n8n, Activepieces, Node-RED, or Kestra
4. **Isolated sandbox** — Docker Sandboxes, gVisor, Firecracker, Kata, or rootless Podman
5. **Independent validation** — functional, security (PoC), regression, and adversarial tests

A single-pass LLM wrapper is not enough. Every proposed patch must be verified with evidence.

---

## What this starter already does

| Pillar | Starter behavior | Your job |
| --- | --- | --- |
| Web API | FastAPI app with `/health` and `POST /api/v1/analyze` | Auth, RBAC, upload limits, dashboard |
| SAST / AST | Python `ast` walk for `eval`, `exec`, `os.system`, `os.popen`, `cursor.execute` | Tree-sitter + Semgrep / Bandit / SpotBugs / ESLint for all three languages |
| ML ranking | scikit-learn `RandomForestClassifier` trained on a 6-row toy set | Real labeled dataset + Precision / Recall / F1 |
| RAG | Exact CWE lookup in `rag_corpus/owasp_cwe_nist_seed.json` | Qdrant embeddings over full OWASP / CWE / NIST corpora |
| Agents | Deterministic CWE-78 rewrite (`os.system` → `subprocess.run`) with max 3 retries | Real LLM agents with typed contracts and prompt-injection defenses |
| Sandbox | Hardened `docker run` command builder; validation currently **dry-run** | Live container execution of the four test suites |
| Workflow | Importable n8n JSON that calls `http://web-api:8000/api/v1/analyze` | HMAC-protected webhook, retries, reporting |
| Reports | JSON `TraceableReport` | SARIF 2.1.0 + PDF + UI diffs |

---

## Architecture

```mermaid
flowchart LR
    Dev[Developer submission] --> API[FastAPI /api/v1/analyze]
    API --> SAST[SAST + AST]
    API --> ML[ML risk prioritizer]
    SAST --> Loop[Closed-loop agents]
    ML --> Loop
    Loop --> RAG[OWASP / CWE / NIST RAG]
    Loop --> SBX[Isolated sandbox]
    SBX -->|fail, retry ≤ 3| Loop
    SBX -->|all 4 suites pass| Report[Traceable report]
    N8N[n8n workflow] --> API
```

Pipeline status values currently emitted:

- `CLEAN_NO_FINDINGS`
- `VERIFIED_BY_SANDBOX`
- `UNVERIFIED_MAX_RETRIES`

---

## Repository layout

```text
SecureCode_AI_Starter_Template/
├── app/
│   ├── main.py                 # FastAPI routes
│   ├── models/schemas.py       # Pydantic contracts
│   ├── analyzers/ast_sast.py   # Python AST + Java/JS regex stubs
│   ├── ml/risk_prioritizer.py  # RandomForest baseline
│   ├── rag/knowledge_base.py   # Seed JSON retriever
│   ├── agents/orchestrator.py  # Bounded closed loop
│   ├── sandbox/runner.py       # Hardened Docker command + dry-run
│   ├── security/auth.py        # Path sanitizer + n8n HMAC helper
│   └── reporting/report_builder.py
├── rag_corpus/owasp_cwe_nist_seed.json
├── samples/                    # python_vuln, java_vuln, js_vuln
├── tests/test_pipeline.py
├── workflows/n8n_securecode_pipeline.json
├── docker-compose.yml          # API + Qdrant + n8n
├── Dockerfile
├── requirements.txt
└── .env.example
```

---

## Prerequisites

- Python 3.12+ (Dockerfile uses `python:3.12-slim`)
- `pip`
- Optional: Docker + Docker Compose for the full stack
- Optional: a local or free LLM endpoint (Ollama is the default in `.env.example`)

Pinned runtime libraries in `requirements.txt`:

- `fastapi==0.115.6`
- `uvicorn==0.34.0`
- `pydantic==2.10.4`
- `scikit-learn==1.6.0`
- `numpy==2.2.1`
- `httpx==0.28.1`
- `qdrant-client==1.12.1`
- `pytest==8.3.4`

---

## Quickstart

```bash
git clone https://github.com/ChaoukiBayoudhi/SecureCode_AI_Starter_Template.git
cd SecureCode_AI_Starter_Template

cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python3 -m unittest discover -s tests -v
uvicorn app.main:app --reload --port 8000
```

Health check:

```bash
curl -s http://127.0.0.1:8000/health
```

Full stack (API + Qdrant + n8n). Create `.env` first — Compose loads `env_file: .env`:

```bash
cp .env.example .env
docker compose up --build
```

| Service | URL |
| --- | --- |
| SecureCode API | http://localhost:8000 |
| Qdrant | http://localhost:6333 |
| n8n | http://localhost:5678 |

Never commit a real `.env`. The example file contains placeholders only.

---

## API

### `GET /health`

```json
{"status": "ok", "service": "SecureCode AI"}
```

### `POST /api/v1/analyze`

Request body (`CodeSubmission`):

```json
{
  "project_name": "python-lab",
  "language": "python",
  "filename": "app.py",
  "source_code": "import os\nos.system('ping -c 1 ' + host)\n"
}
```

Constraints from `app/models/schemas.py`:

- `project_name`: 2–100 characters
- `language`: `python` | `java` | `javascript`
- `filename`: 1–255 characters
- `source_code`: 1–200,000 characters

Example:

```bash
curl -s http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "project_name": "python-lab",
    "language": "python",
    "filename": "app.py",
    "source_code": "import os, sqlite3\n\ndef lookup_user(username):\n    conn = sqlite3.connect(\"users.db\")\n    cur = conn.cursor()\n    cur.execute(f\"SELECT id, role FROM users WHERE username = '\''{username}'\''\")\n    return cur.fetchall()\n\ndef ping_host(host):\n    os.system(f\"ping -c 1 {host}\")\n"
  }'
```

The response is a `TraceableReport`: `scan_id`, findings, ML scores, patches, sandbox validation results, and status.

On the bundled Python sample, the analyzer reports CWE-89 first and CWE-78 second. The stub remediator only rewrites CWE-78, and the loop currently patches **only the first finding**. That sample therefore returns `UNVERIFIED_MAX_RETRIES` with an empty `patches` list until you implement real remediation for every finding.

OpenAPI docs: http://127.0.0.1:8000/docs

---

## Sample vulnerable programs

Use these as first fixtures. They are intentionally insecure.

| File | Weakness |
| --- | --- |
| `samples/python_vuln/app.py` | CWE-89 SQL injection + CWE-78 `os.system` |
| `samples/java_vuln/UserController.java` | CWE-89 concatenated `executeQuery` |
| `samples/js_vuln/server.js` | CWE-79 `innerHTML` + CWE-95 `eval` |

The current Python analyzer is expected to flag the Python sample. Java and JavaScript still use regex stubs — replace them before the exam demo.

---

## n8n workflow

Import `workflows/n8n_securecode_pipeline.json` into n8n (`http://localhost:5678`).

Current nodes:

1. **Submission Webhook** — `POST /webhook/securecode-submit`
2. **Run SAST + ML + Agents** — `POST http://web-api:8000/api/v1/analyze`
3. **Check Sandbox Verification** — branches on `status == VERIFIED_BY_SANDBOX`

Harden the workflow before you treat it as exam-ready:

- Verify `X-SecureCode-Signature` (or equivalent) with `verify_n8n_hmac`
- Do not expose the webhook without a secret
- Restrict outbound HTTP nodes (SSRF)
- Keep credentials in n8n vault / environment variables

---

## Security RAG seed

`rag_corpus/owasp_cwe_nist_seed.json` currently indexes four notes:

| `doc_id` | CWE | Topic |
| --- | --- | --- |
| `OWASP-A03-CWE89` | CWE-89 | Parameterized SQL |
| `OWASP-A03-CWE78` | CWE-78 | Command injection |
| `OWASP-A03-CWE79` | CWE-79 | XSS / `innerHTML` |
| `NIST-SSDF-PW8` | CWE-95 | No `eval` / `exec` on untrusted input |

`SecurityRAGStore.retrieve(cwe_id)` returns exact CWE matches. If none exist, it falls back to the first seed documents. Replace this with Qdrant + embeddings and cite retrieved IDs in every patch.

---

## Student roadmap

Search the tree for `TODO(student)`.

1. **Multi-language SAST/AST** — Tree-sitter plus Semgrep, Bandit, SpotBugs/PMD, and ESLint security rules. Record sink, line, CWE, and reachability.
2. **ML evaluation** — train on a labeled set and report Precision, Recall, and F1. Keep the RandomForest baseline only as a starting point.
3. **Real RAG** — ingest OWASP Top 10, OWASP ASVS, CWE, and NIST SP 800-218 into Qdrant; filter by `cwe_id` and language.
4. **Five agents** — split Understanding, Investigator, Remediation, Test Generator, and Independent Validator. Use typed JSON/Pydantic payloads. Treat submitted code as untrusted data.
5. **Live sandbox** — drop `dry_run=True` and execute tests with `--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, memory/CPU/PID limits, non-root UID, and a timeout.
6. **Four-pillar validation** — functional, security PoC, regression, adversarial. Feed failures back for at most 3 retries.
7. **Platform security** — authentication, RBAC (`Developer`, `Security_Reviewer`, `Admin`), rate limits, Zip Slip defenses, audit logs.
8. **Evidence** — SARIF + PDF reports, side-by-side diffs, n8n execution traces.
9. **Dashboard** — submission history, prioritized findings, citations, sandbox logs.

---

## Hardening notes for this scaffold

These are intentional teaching gaps, not production defaults:

- The API has **no authentication**. Anyone who can reach port 8000 can submit code.
- `docker-compose.yml` mounts `/var/run/docker.sock` so the API can spawn sibling sandboxes. Treat that as a privileged control plane and lock it down.
- Sandbox validation is a **string dry-run** until you implement live containers.
- HMAC verification exists in `app/security/auth.py` but is **not wired** into the FastAPI routes or the n8n webhook.
- `.env.example` uses placeholder secrets (`change-me-…`, `LLM_API_KEY=ollama`). Replace them locally; never publish real keys.

---

## References

- [OWASP Top 10](https://owasp.org/Top10/) and [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [MITRE CWE](https://cwe.mitre.org/)
- [NIST SP 800-218 SSDF](https://csrc.nist.gov/pubs/sp/800/218/final)
- [OWASP GenAI Security Project](https://genai.owasp.org/)
- [Semgrep](https://semgrep.dev/docs/) · [Tree-sitter](https://tree-sitter.github.io/tree-sitter/)
- [n8n docs](https://docs.n8n.io/) · [Qdrant](https://qdrant.tech/documentation/)
- [FastAPI](https://fastapi.tiangolo.com/)

---

<p align="center">
  Université SESAME · Department of Computer Science &amp; Software Engineering · Tunis<br>
  ING5-SE 2026–2027 · SecureCode AI · Chaouki Bayoudhi
</p>
