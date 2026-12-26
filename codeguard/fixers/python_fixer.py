"""Auto-fix simple Python issues in-place."""
import re
from pathlib import Path
from typing import List, Tuple


def _fix_bare_excepts(source: str) -> Tuple[str, int]:
    """Replace `except Exception:` with `except Exception:`."""
    fixed, count = re.subn(r'\bexcept\s*:', 'except Exception:', source)
    return fixed, count


def _add_env_placeholder_comment(source: str) -> Tuple[str, int]:
    """
    Flag hardcoded secrets with an inline comment so the developer notices.
    Does NOT auto-delete values (too risky to auto-replace secrets).
    """
    pattern = re.compile(
        r'(?i)(password|secret|api_key|token|passwd|pwd)\s*=\s*(["\'][^"\']{4,}["\'])'
    )
    count = [0]

    def replacer(m):
        count[0] += 1
        return m.group(0) + "  # CODEGUARD: move to env variable"

    fixed = pattern.sub(replacer, source)
    return fixed, count[0]


def fix_file(path: Path, dry_run: bool = False) -> List[str]:
    """
    Apply all fixers to a single Python file.
    Returns a list of human-readable change descriptions.
    If dry_run is True, prints diffs but does not write.
    """
    try:
        original = path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return [f"ERROR reading {path}: {e}"]

    source = original
    changes: List[str] = []

    source, n = _fix_bare_excepts(source)
    if n:
        changes.append(f"  • Replaced {n} bare except(s) with 'except Exception:'")

    source, n = _add_env_placeholder_comment(source)
    if n:
        changes.append(f"  • Flagged {n} hardcoded secret(s) with CODEGUARD comment")

    if source != original and not dry_run:
        path.write_text(source, encoding="utf-8")

    return changes
