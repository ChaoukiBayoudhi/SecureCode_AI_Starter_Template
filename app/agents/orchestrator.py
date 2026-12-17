import difflib
from typing import List, Tuple
from app.models.schemas import PatchProposal, RAGCitation, SASTFinding, ValidationResult
from app.rag.knowledge_base import SecurityRAGStore
from app.sandbox.runner import IsolatedSandboxRunner


class MultiAgentRemediationPipeline:
    """
    Closed-loop 5-agent pipeline with bounded retries and separation of duties.
    TODO(student): Connect each agent role to your LLM provider (Groq/Ollama/LangGraph)
    while keeping untrusted source code strictly isolated from system instructions.
    """

    def __init__(self, max_retries: int = 3) -> None:
        self.max_retries = max_retries
        self.rag = SecurityRAGStore()
        self.sandbox = IsolatedSandboxRunner()

    def _generate_minimal_patch(self, source_code: str, finding: SASTFinding, citations: List[RAGCitation]) -> str:
        # Starter deterministic remediation example for CWE-78 os.system -> subprocess.run
        if finding.cwe_id == "CWE-78" and "os.system(" in source_code:
            patched = source_code.replace("import os", "import subprocess")
            patched = patched.replace("os.system(", "subprocess.run([")
            return patched
        return source_code

    def run_closed_loop(
        self, source_code: str, findings: List[SASTFinding]
    ) -> Tuple[List[PatchProposal], List[ValidationResult], str]:
        if not findings:
            return [], [], "CLEAN_NO_FINDINGS"

        patches: List[PatchProposal] = []
        validations: List[ValidationResult] = []
        top_finding = findings[0]
        citations = self.rag.retrieve(top_finding.cwe_id)

        current_code = source_code
        final_status = "UNVERIFIED_MAX_RETRIES"

        for attempt in range(1, self.max_retries + 1):
            candidate_code = self._generate_minimal_patch(current_code, top_finding, citations)
            val = self.sandbox.run_validation_suites(candidate_code, attempt=attempt, dry_run=True)
            validations.append(val)

            if val.all_passed:
                diff = "\n".join(
                    difflib.unified_diff(
                        source_code.splitlines(),
                        candidate_code.splitlines(),
                        fromfile="before",
                        tofile="after",
                        lineterm="",
                    )
                )
                patches.append(
                    PatchProposal(
                        finding_id=top_finding.finding_id,
                        patched_code=candidate_code,
                        unified_diff=diff,
                        citations=citations,
                        explanation=f"Remediated {top_finding.cwe_id} grounded in {citations[0].doc_id}.",
                    )
                )
                final_status = "VERIFIED_BY_SANDBOX"
                break
            current_code = candidate_code

        return patches, validations, final_status
