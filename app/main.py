from fastapi import FastAPI
from app.agents.orchestrator import MultiAgentRemediationPipeline
from app.analyzers.ast_sast import run_sast_ast
from app.ml.risk_prioritizer import MLVulnerabilityPrioritizer
from app.models.schemas import CodeSubmission, TraceableReport
from app.reporting.report_builder import build_traceable_report

app = FastAPI(title="SecureCode AI", version="1.0.0")
ml_prioritizer = MLVulnerabilityPrioritizer()
agent_pipeline = MultiAgentRemediationPipeline(max_retries=3)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "SecureCode AI"}


@app.post("/api/v1/analyze", response_model=TraceableReport)
def analyze_submission(submission: CodeSubmission) -> TraceableReport:
    findings = run_sast_ast(submission.language, submission.source_code)
    risk_scores = ml_prioritizer.prioritize(findings)
    patches, validations, status = agent_pipeline.run_closed_loop(submission.source_code, findings)
    return build_traceable_report(
        project_name=submission.project_name,
        language=submission.language,
        findings=findings,
        risk_scores=risk_scores,
        patches=patches,
        validation_results=validations,
        status=status,
    )
