import unittest
from pathlib import Path
from app.analyzers.ast_sast import run_sast_ast
from app.ml.risk_prioritizer import MLVulnerabilityPrioritizer
from app.models.schemas import SupportedLanguage
from app.rag.knowledge_base import SecurityRAGStore
from app.sandbox.runner import IsolatedSandboxRunner
from app.security.auth import sanitize_submission_path


class TestSecureCodeStarter(unittest.TestCase):
    def test_path_traversal_blocked(self):
        base = Path("/tmp/securecode_test")
        with self.assertRaises(ValueError):
            sanitize_submission_path(base, "../../etc/passwd.txt")

    def test_python_ast_detects_sqli_and_cmdi(self):
        code = Path("samples/python_vuln/app.py").read_text(encoding="utf-8")
        findings = run_sast_ast(SupportedLanguage.PYTHON, code)
        cwes = {f.cwe_id for f in findings}
        self.assertIn("CWE-89", cwes)
        self.assertIn("CWE-78", cwes)

    def test_ml_prioritizer_ranks_findings(self):
        code = Path("samples/python_vuln/app.py").read_text(encoding="utf-8")
        findings = run_sast_ast(SupportedLanguage.PYTHON, code)
        scores = MLVulnerabilityPrioritizer().prioritize(findings)
        self.assertEqual(len(scores), len(findings))
        self.assertEqual(scores[0].priority_rank, 1)

    def test_rag_retrieves_grounded_citation(self):
        citations = SecurityRAGStore().retrieve("CWE-89")
        self.assertTrue(len(citations) >= 1)
        self.assertEqual(citations[0].cwe_id, "CWE-89")

    def test_sandbox_command_has_hardening_flags(self):
        cmd = IsolatedSandboxRunner().build_docker_command("python:3.12-slim", "/tmp", ["pytest"])
        self.assertIn("--network=none", cmd)
        self.assertIn("--cap-drop=ALL", cmd)
        self.assertIn("--read-only", cmd)


if __name__ == "__main__":
    unittest.main()
