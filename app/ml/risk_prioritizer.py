from typing import List, Tuple
from app.models.schemas import MLRiskScore, SASTFinding

try:
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import precision_recall_fscore_support
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

SEVERITY_MAP = {"LOW": 0.25, "MEDIUM": 0.5, "HIGH": 0.8, "CRITICAL": 1.0}
HIGH_RISK_CWES = {"CWE-78", "CWE-89", "CWE-95", "CWE-502", "CWE-22"}


class MLVulnerabilityPrioritizer:
    """
    ML classifier & prioritizer estimating true-positive probability and risk rank.
    Uses scikit-learn RandomForestClassifier when installed, with a deterministic fallback.
    TODO(student): Train on a larger labeled vulnerability benchmark (e.g., Juliet/CVEfixes)
    and log Precision, Recall, F1-score, and ROC-AUC in your report.
    """

    def __init__(self) -> None:
        self.model = None
        if HAS_SKLEARN:
            self.model = RandomForestClassifier(n_estimators=25, random_state=42)
            self._fit_baseline()

    def _fit_baseline(self) -> None:
        X_train = np.array([
            [1.0, 1.0, 1.0, 0.4],
            [0.8, 1.0, 1.0, 0.5],
            [0.8, 0.0, 1.0, 0.3],
            [0.5, 0.0, 0.0, 0.2],
            [0.25, 0.0, 0.0, 0.1],
            [0.8, 1.0, 0.0, 0.3],
        ])
        y_train = np.array([1, 1, 1, 0, 0, 0])
        self.model.fit(X_train, y_train)

    def _extract_features(self, f: SASTFinding) -> List[float]:
        sev = SEVERITY_MAP.get(f.base_severity.upper(), 0.5)
        high_cwe = 1.0 if f.cwe_id in HIGH_RISK_CWES else 0.0
        reachable = 1.0 if f.taint_reachable else 0.0
        snip_len = min(1.0, len(f.code_snippet) / 120.0)
        return [sev, high_cwe, reachable, snip_len]

    def prioritize(self, findings: List[SASTFinding]) -> List[MLRiskScore]:
        if not findings:
            return []
        features = [self._extract_features(f) for f in findings]
        if HAS_SKLEARN and self.model is not None:
            probs = [float(p) for p in self.model.predict_proba(np.array(features))[:, 1]]
        else:
            probs = [min(0.99, 0.35 * feat[0] + 0.35 * feat[1] + 0.30 * feat[2]) for feat in features]

        scored = []
        for f, p in zip(findings, probs):
            sev = SEVERITY_MAP.get(f.base_severity.upper(), 0.5)
            priority = round(float(0.6 * p + 0.4 * sev), 4)
            scored.append((f.finding_id, round(float(p), 4), priority))

        scored.sort(key=lambda item: item[2], reverse=True)
        return [
            MLRiskScore(
                finding_id=fid,
                is_true_positive_prob=prob,
                priority_score=prio,
                priority_rank=rank,
            )
            for rank, (fid, prob, prio) in enumerate(scored, start=1)
        ]

    def evaluate(self, X_test, y_test) -> Tuple[float, float, float]:
        if not HAS_SKLEARN or self.model is None:
            raise RuntimeError("scikit-learn is required for evaluate()")
        preds = self.model.predict(X_test)
        p, r, f1, _ = precision_recall_fscore_support(y_test, preds, average="binary", zero_division=0)
        return float(p), float(r), float(f1)
