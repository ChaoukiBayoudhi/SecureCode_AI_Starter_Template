import uuid
from typing import List
from app.models.schemas import (
    MLRiskScore,
    PatchProposal,
    SASTFinding,
    SupportedLanguage,
    TraceableReport,
    ValidationResult,
)


def build_traceable_report(
    project_name: str,
    language: SupportedLanguage,
    findings: List[SASTFinding],
    risk_scores: List[MLRiskScore],
    patches: List[PatchProposal],
    validation_results: List[ValidationResult],
    status: str,
) -> TraceableReport:
    """Builds a structured evidence report (TODO(student): add SARIF 2.1.0 & PDF export)."""
    return TraceableReport(
        scan_id=str(uuid.uuid4()),
        project_name=project_name,
        language=language,
        findings=findings,
        risk_scores=risk_scores,
        patches=patches,
        validation_results=validation_results,
        status=status,
    )
