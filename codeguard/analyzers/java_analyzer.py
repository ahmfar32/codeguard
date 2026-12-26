"""Analyze Java files for security issues."""
import re
from pathlib import Path
from typing import List, Dict


PATTERNS = [
    # Critical
    (re.compile(r'(?i)(password|secret|apiKey|api_key|token)\s*=\s*"[^"]{4,}"'),
     "critical", "hardcoded_secret", "Hardcoded secret — use environment variables or a vault"),

    # High
    (re.compile(r'Runtime\.getRuntime\(\)\.exec\('), "high", "runtime_exec",
     "Runtime.exec() — shell injection risk; use ProcessBuilder with a list"),
    (re.compile(r'ProcessBuilder\([^)]*\+'), "high", "process_builder_concat",
     "ProcessBuilder with string concatenation — injection risk"),
    (re.compile(r'Statement\.execute[^(]*\(.*\+'), "high", "sql_concat",
     "SQL built by concatenation — use PreparedStatement"),
    (re.compile(r'"SELECT|INSERT|UPDATE|DELETE[^"]*"\s*\+'), "high", "raw_sql",
     "Raw SQL string with concatenation — use PreparedStatement"),
    (re.compile(r'\.executeQuery\(\s*"'), "high", "raw_query",
     "executeQuery with string literal — use PreparedStatement"),
    (re.compile(r'ObjectInputStream\s+'), "high", "object_deserialize",
     "ObjectInputStream deserialization — remote code execution risk"),
    (re.compile(r'XMLDecoder\s+'), "high", "xml_decoder",
     "XMLDecoder — arbitrary code execution risk"),
    (re.compile(r'ScriptEngine.*eval\('), "high", "script_eval",
     "ScriptEngine.eval() — arbitrary code execution"),
    (re.compile(r'Class\.forName\([^)]*\+'), "high", "class_forname",
     "Class.forName with dynamic name — class injection risk"),

    # Medium
    (re.compile(r'MessageDigest\.getInstance\("MD5"\)'), "medium", "md5",
     "MD5 is broken — use SHA-256 or bcrypt for passwords"),
    (re.compile(r'MessageDigest\.getInstance\("SHA-1"\)'), "medium", "sha1",
     "SHA-1 is weak — use SHA-256 minimum"),
    (re.compile(r'DESKeySpec'), "medium", "des",
     "DES is broken — use AES-256"),
    (re.compile(r'new\s+Random\(\)'), "medium", "weak_random",
     "java.util.Random is not cryptographically secure — use SecureRandom"),
    (re.compile(r'catch\s*\(\s*Exception\s+\w+\s*\)\s*\{\s*\}'), "medium", "empty_catch",
     "Empty catch block — exception silently swallowed"),
    (re.compile(r'e\.printStackTrace\(\)'), "medium", "print_stack_trace",
     "printStackTrace() leaks stack trace to output — use a logger"),
    (re.compile(r'System\.out\.print'), "medium", "sysout",
     "System.out.print — use a proper logger (SLF4J/Log4j)"),

    # Info
    (re.compile(r'//\s*(TODO|FIXME|HACK|XXX)', re.IGNORECASE), "info", "todo",
     "Unresolved TODO/FIXME/HACK comment"),
    (re.compile(r'@SuppressWarnings\("unchecked"\)'), "info", "suppress_unchecked",
     "Unchecked warning suppressed — verify cast is safe"),
]

SKIP_DIRS = {".git", "build", "target", "out", ".gradle", ".idea", "node_modules"}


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
                break
    return issues


def analyze_directory(root: Path) -> List[Dict]:
    all_issues: List[Dict] = []
    for f in sorted(root.rglob("*.java")):
        if any(p in SKIP_DIRS for p in f.parts):
            continue
        all_issues.extend(analyze_file(f))
    return all_issues
