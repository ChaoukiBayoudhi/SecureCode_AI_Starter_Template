import ast
import re
from typing import List
from app.models.schemas import SASTFinding, SupportedLanguage


DANGEROUS_PYTHON_SINKS = {
    "eval": ("CWE-95", "Use of eval() on untrusted input"),
    "exec": ("CWE-95", "Use of exec() on untrusted input"),
    "system": ("CWE-78", "OS Command Injection via os.system()"),
    "popen": ("CWE-78", "OS Command Injection via os.popen()"),
    "execute": ("CWE-89", "Potential SQL Injection in cursor.execute()"),
}


def analyze_python_ast(source_code: str) -> List[SASTFinding]:
    """Deterministic Python AST analyzer detecting dangerous sinks."""
    findings: List[SASTFinding] = []
    lines = source_code.splitlines()
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return [
            SASTFinding(
                finding_id="PY-SYNTAX-0",
                rule_id="python.syntax.error",
                cwe_id="CWE-20",
                title=f"Syntax error in submitted Python code: {exc.msg}",
                line_number=exc.lineno or 1,
                code_snippet="",
                sink_name="parser",
                taint_reachable=False,
                base_severity="LOW",
            )
        ]

    idx = 1
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in DANGEROUS_PYTHON_SINKS:
                cwe_id, title = DANGEROUS_PYTHON_SINKS[func_name]
                lineno = getattr(node, "lineno", 1)
                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
                findings.append(
                    SASTFinding(
                        finding_id=f"PY-{idx:03d}",
                        rule_id=f"python.ast.{func_name}",
                        cwe_id=cwe_id,
                        title=title,
                        line_number=lineno,
                        code_snippet=snippet,
                        sink_name=func_name,
                        taint_reachable=True,
                        base_severity="CRITICAL" if cwe_id in {"CWE-78", "CWE-89"} else "HIGH",
                    )
                )
                idx += 1
    return findings


def run_sast_ast(language: SupportedLanguage, source_code: str) -> List[SASTFinding]:
    """Dispatches SAST + AST analysis by language."""
    if language == SupportedLanguage.PYTHON:
        return analyze_python_ast(source_code)

    # TODO(student): Replace regex starter stubs with Tree-sitter + Semgrep/SpotBugs/ESLint
    findings: List[SASTFinding] = []
    lines = source_code.splitlines()
    patterns = [
        (r"(Statement|executeQuery|createQuery)\s*\(", "CWE-89", "Potential SQL Injection", "SQL.execute"),
        (r"(Runtime\.getRuntime\(\)\.exec|exec\(|eval\(|innerHTML)", "CWE-78", "Dangerous execution or XSS sink", "sink"),
    ]
    for i, line in enumerate(lines, start=1):
        for regex, cwe, title, sink in patterns:
            if re.search(regex, line):
                findings.append(
                    SASTFinding(
                        finding_id=f"{language.value.upper()[:2]}-{len(findings)+1:03d}",
                        rule_id=f"{language.value}.starter.{sink}",
                        cwe_id=cwe,
                        title=title,
                        line_number=i,
                        code_snippet=line.strip(),
                        sink_name=sink,
                        taint_reachable=True,
                        base_severity="HIGH",
                    )
                )
    return findings
