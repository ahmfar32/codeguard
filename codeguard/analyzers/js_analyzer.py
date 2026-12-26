"""Analyze JavaScript / TypeScript files for common security issues."""
import re
from pathlib import Path
from typing import List, Dict


DANGEROUS_PATTERNS = [
    (re.compile(r'\beval\s*\('), "high", "eval() — arbitrary code execution"),
    (re.compile(r'innerHTML\s*='), "high", "innerHTML assignment — XSS risk, use textContent"),
    (re.compile(r'document\.write\s*\('), "high", "document.write() — XSS risk"),
    (re.compile(r'dangerouslySetInnerHTML'), "high", "dangerouslySetInnerHTML — XSS risk in React"),
    (re.compile(r'(?i)(password|secret|api_?key|token)\s*[:=]\s*["\'][^"\']{4,}["\']'),
     "critical", "Hardcoded secret — move to environment variable"),
    (re.compile(r'http://'), "medium", "HTTP (not HTTPS) — use HTTPS"),
    (re.compile(r'\bconsole\.log\b'), "info", "console.log left in code"),
    (re.compile(r'TODO|FIXME|HACK', re.IGNORECASE), "info", "Unresolved TODO/FIXME/HACK"),
    (re.compile(r'\.exec\s*\(.*\$\{'), "high", "Shell exec with template literal — injection risk"),
]


def analyze_file(path: Path) -> List[Dict]:
    issues = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return [{"file": str(path), "line": 0, "severity": "error",
                 "message": f"Could not read file: {e}"}]

    for i, line in enumerate(source.splitlines(), start=1):
        for pattern, severity, message in DANGEROUS_PATTERNS:
            if pattern.search(line):
                issues.append({
                    "file": str(path), "line": i,
                    "severity": severity,
                    "type": "js_issue",
                    "message": message,
                    "snippet": line.strip(),
                })
    return issues


def analyze_directory(root: Path) -> List[Dict]:
    all_issues: List[Dict] = []
    extensions = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
    skip_dirs = {"node_modules", ".git", "dist", "build", ".next", "out"}
    for f in sorted(root.rglob("*")):
        if f.suffix not in extensions:
            continue
        if any(p in skip_dirs for p in f.parts):
            continue
        all_issues.extend(analyze_file(f))
    return all_issues
