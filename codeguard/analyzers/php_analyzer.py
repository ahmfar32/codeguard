"""Analyze PHP files for security issues."""
import re
from pathlib import Path
from typing import List, Dict


PATTERNS = [
    # Critical
    (re.compile(r'\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\['), "critical",
     "php_user_input", "Direct use of user input — validate and sanitize first"),
    (re.compile(r'(?i)(password|secret|api_key|token|passwd)\s*=\s*["\'][^"\']{4,}["\']'),
     "critical", "hardcoded_secret", "Hardcoded secret — move to env variable"),

    # High
    (re.compile(r'\beval\s*\('), "high", "eval", "eval() — arbitrary code execution"),
    (re.compile(r'\bsystem\s*\('), "high", "system_call", "system() — shell injection risk"),
    (re.compile(r'\bexec\s*\('), "high", "exec_call", "exec() — shell injection risk"),
    (re.compile(r'\bpassthru\s*\('), "high", "passthru", "passthru() — shell injection risk"),
    (re.compile(r'\bshell_exec\s*\('), "high", "shell_exec", "shell_exec() — shell injection risk"),
    (re.compile(r'`[^`]*\$'), "high", "backtick_exec", "Backtick execution with variable — shell injection"),
    (re.compile(r'\bpreg_replace\s*\([^,]*e["\']'), "high", "preg_e_flag",
     "preg_replace with /e flag executes code (deprecated)"),
    (re.compile(r'\bmysql_query\s*\(.*\$'), "high", "mysql_injection",
     "mysql_query with variable — SQL injection risk; use PDO/prepared statements"),
    (re.compile(r'(?i)SELECT.*WHERE.*\$'), "high", "raw_sql",
     "Raw SQL with variable — use prepared statements"),
    (re.compile(r'\binclude\s*\(\s*\$'), "high", "dynamic_include",
     "Dynamic include with variable — LFI/RFI risk"),
    (re.compile(r'\brequire\s*\(\s*\$'), "high", "dynamic_require",
     "Dynamic require with variable — LFI/RFI risk"),
    (re.compile(r'\bfile_get_contents\s*\([^)]*http'), "high", "ssrf",
     "file_get_contents with URL — potential SSRF"),
    (re.compile(r'\bunserialize\s*\('), "high", "unserialize",
     "unserialize() on untrusted data — object injection risk"),

    # Medium
    (re.compile(r'\becho\s+\$'), "medium", "xss_echo",
     "echo with variable — potential XSS; use htmlspecialchars()"),
    (re.compile(r'\bprint\s+\$'), "medium", "xss_print",
     "print with variable — potential XSS; use htmlspecialchars()"),
    (re.compile(r'\berror_reporting\s*\(\s*E_ALL\s*\)'), "medium", "error_reporting",
     "E_ALL error reporting on — disable in production"),
    (re.compile(r'\bdisplay_errors\s*=\s*1'), "medium", "display_errors",
     "display_errors=1 — disable in production"),
    (re.compile(r'\bmd5\s*\('), "medium", "weak_hash",
     "MD5 is cryptographically broken — use password_hash() for passwords"),
    (re.compile(r'\bsha1\s*\('), "medium", "weak_hash_sha1",
     "SHA1 is weak for passwords — use password_hash()"),
    (re.compile(r'\bmt_rand\s*\(\s*\)'), "medium", "weak_random",
     "mt_rand() is not cryptographically secure — use random_bytes()"),

    # Info
    (re.compile(r'//\s*(TODO|FIXME|HACK|XXX)', re.IGNORECASE), "info", "todo",
     "Unresolved TODO/FIXME/HACK comment"),
    (re.compile(r'var_dump\s*\('), "info", "var_dump",
     "var_dump() left in code — remove before production"),
    (re.compile(r'print_r\s*\('), "info", "print_r",
     "print_r() left in code — remove before production"),
]

SKIP_DIRS = {"vendor", ".git", "node_modules", "cache", ".cache"}


def analyze_file(path: Path) -> List[Dict]:
    issues = []
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return [{"file": str(path), "line": 0, "severity": "error",
                 "message": f"Could not read file: {e}"}]

    for i, line in enumerate(source.splitlines(), start=1):
        for pattern, severity, issue_type, message in PATTERNS:
            if pattern.search(line):
                issues.append({
                    "file": str(path), "line": i,
                    "severity": severity,
                    "type": issue_type,
                    "message": message,
                    "snippet": line.strip()[:120],
                })
                break  # one issue per line per pass
    return issues


def analyze_directory(root: Path) -> List[Dict]:
    all_issues: List[Dict] = []
    for f in sorted(root.rglob("*.php")):
        if any(p in SKIP_DIRS for p in f.parts):
            continue
        all_issues.extend(analyze_file(f))
    return all_issues
