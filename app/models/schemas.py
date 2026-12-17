from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class SupportedLanguage(str, Enum):
    PYTHON = "python"
    JAVA = "java"
    JAVASCRIPT = "javascript"


class CodeSubmission(BaseModel):
    project_name: str = Field(..., min_length=2, max_length=100)
    language: SupportedLanguage
    filename: str = Field(..., min_length=1, max_length=255)
    source_code: str = Field(..., min_length=1, max_length=200_000)


class SASTFinding(BaseModel):
    finding_id: str
    rule_id: str
    cwe_id: str
    title: str
    line_number: int
    code_snippet: str
    sink_name: str
    taint_reachable: bool = True
    base_severity: str = "HIGH"


class MLRiskScore(BaseModel):
    finding_id: str
    is_true_positive_prob: float
    priority_score: float
    priority_rank: int


class RAGCitation(BaseModel):
    doc_id: str
    source: str
    cwe_id: str
    recommendation: str


class PatchProposal(BaseModel):
    finding_id: str
    patched_code: str
    unified_diff: str
    citations: List[RAGCitation]
    explanation: str


class ValidationResult(BaseModel):
    functional_passed: bool
    security_poc_blocked: bool
    regression_passed: bool
    adversarial_passed: bool
    sandbox_logs: str
    attempt_number: int

    @property
    def all_passed(self) -> bool:
        return (
            self.functional_passed
            and self.security_poc_blocked
            and self.regression_passed
            and self.adversarial_passed
        )


class TraceableReport(BaseModel):
    scan_id: str
    project_name: str
    language: SupportedLanguage
    findings: List[SASTFinding]
    risk_scores: List[MLRiskScore]
    patches: List[PatchProposal]
    validation_results: List[ValidationResult]
    status: str
