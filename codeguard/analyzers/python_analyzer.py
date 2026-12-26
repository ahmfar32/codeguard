"""Analyze Python files for security and quality issues."""
import ast
import re
from pathlib import Path
from typing import List, Dict


DANGEROUS_CALLS = {
    "eval": "Arbitrary code execution via eval()",
    "exec": "Arbitrary code execution via exec()",
    "compile": "Dynamic code compilation — potential code injection",
    "pickle.loads": "Unsafe deserialization — use json instead",
    "subprocess.call": "Shell injection risk — use subprocess.run with list args",
    "os.system": "Shell injection risk — use subprocess.run instead",
    "input": "In Python 2 this evaluates code; check Python version",
}

HARDCODED_SECRET_RE = re.compile(
    r'(?i)(password|secret|api_key|token|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']'
)

SQL_INJECTION_RE = re.compile(
    r'(execute|cursor\.execute)\s*\(\s*[f"\'](.*%s.*|.*\{.*\}.*)["\']',
    re.IGNORECASE,
)


def analyze_file(path: Path) -> List[Dict]:
    """Return a list of issues found in a single Python file."""
    issues = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return [{"file": str(path), "line": 0, "severity": "error",
                 "message": f"Could not read file: {e}"}]

    lines = source.splitlines()

    # --- Hardcoded secrets ---
    for i, line in enumerate(lines, start=1):
        if HARDCODED_SECRET_RE.search(line):
            issues.append({
                "file": str(path), "line": i, "severity": "critical",
                "type": "hardcoded_secret",
                "message": "Hardcoded secret detected — move to env variable",
                "snippet": line.strip(),
            })
        if SQL_INJECTION_RE.search(line):
            issues.append({
                "file": str(path), "line": i, "severity": "high",
                "type": "sql_injection",
                "message": "Possible SQL injection — use parameterized queries",
                "snippet": line.strip(),
            })

    # --- AST-based checks ---
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        issues.append({"file": str(path), "line": e.lineno or 0, "severity": "error",
                       "type": "syntax_error", "message": f"Syntax error: {e.msg}",
                       "snippet": ""})
        return issues

    for node in ast.walk(tree):
        # Dangerous function calls
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = f"{getattr(node.func.value, 'id', '')}." \
                            f"{node.func.attr}"
            if func_name in DANGEROUS_CALLS:
                issues.append({
                    "file": str(path),
                    "line": node.lineno,
                    "severity": "high",
                    "type": "dangerous_call",
                    "message": DANGEROUS_CALLS[func_name],
                    "snippet": lines[node.lineno - 1].strip()
                    if node.lineno <= len(lines) else "",
                })

        # assert statements in production code
        if isinstance(node, ast.Assert):
            issues.append({
                "file": str(path), "line": node.lineno, "severity": "medium",
                "type": "assert_in_code",
                "message": "assert is stripped by Python -O; use proper checks",
                "snippet": lines[node.lineno - 1].strip()
                if node.lineno <= len(lines) else "",
            })

        # Bare except clauses
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            issues.append({
                "file": str(path), "line": node.lineno, "severity": "medium",
                "type": "bare_except",
                "message": "Bare except catches everything including KeyboardInterrupt",
                "snippet": "except Exception:",
            })

        # TODO / FIXME / HACK comments via inline check
    for i, line in enumerate(lines, start=1):
        if re.search(r"#\s*(TODO|FIXME|HACK|XXX)", line, re.IGNORECASE):
            issues.append({
                "file": str(path), "line": i, "severity": "info",
                "type": "todo_comment",
                "message": "Unresolved TODO/FIXME/HACK comment",
                "snippet": line.strip(),
            })

    return issues


def analyze_directory(root: Path) -> List[Dict]:
    """Walk a project directory and analyze every .py file."""
    all_issues: List[Dict] = []
    for py_file in sorted(root.rglob("*.py")):
        # Skip common virtual-env and cache dirs
        parts = py_file.parts
        skip_dirs = {"venv", ".venv", "env", "__pycache__", ".git",
                     "node_modules", "dist", "build", ".eggs"}
        if any(p in skip_dirs for p in parts):
            continue
        all_issues.extend(analyze_file(py_file))
    return all_issues
