"""Format and print CodeGuard scan results."""
from typing import List, Dict

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "info": 3, "error": -1}
SEVERITY_COLOR = {
    "critical": "\033[91m",   # bright red
    "high":     "\033[31m",   # red
    "medium":   "\033[33m",   # yellow
    "info":     "\033[36m",   # cyan
    "error":    "\033[35m",   # magenta
}
RESET = "\033[0m"
BOLD  = "\033[1m"


def _sev_icon(severity: str) -> str:
    return {"critical": "🔴", "high": "🟠", "medium": "🟡",
            "info": "🔵", "error": "❌"}.get(severity, "⚪")


def print_report(issues: List[Dict], use_color: bool = True) -> None:
    if not issues:
        print(f"\n{BOLD}✅  No issues found.{RESET}\n")
        return

    sorted_issues = sorted(
        issues,
        key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "info"), 99),
                       x.get("file", ""), x.get("line", 0))
    )

    counts: Dict[str, int] = {}
    current_file = None

    for issue in sorted_issues:
        f = issue.get("file", "?")
        if f != current_file:
            print(f"\n{BOLD}📄  {f}{RESET}")
            current_file = f

        sev = issue.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
        color = SEVERITY_COLOR.get(sev, "") if use_color else ""

        line = issue.get("line", 0)
        msg  = issue.get("message", "")
        snip = issue.get("snippet", "")

        print(f"  {_sev_icon(sev)} {color}[{sev.upper():8}]{RESET} "
              f"line {line:4} — {msg}")
        if snip:
            print(f"             {BOLD}{snip[:120]}{RESET}")

    print("\n" + "─" * 60)
    summary = "  ".join(
        f"{_sev_icon(s)} {c} {s}" for s, c in
        sorted(counts.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 99))
    )
    total = sum(counts.values())
    print(f"{BOLD}Summary:{RESET} {total} issue(s)   {summary}")
    print("─" * 60 + "\n")


def issues_to_dict(issues: List[Dict]) -> Dict:
    """Return a JSON-serializable summary."""
    counts: Dict[str, int] = {}
    for iss in issues:
        s = iss.get("severity", "info")
        counts[s] = counts.get(s, 0) + 1
    return {"total": len(issues), "by_severity": counts, "issues": issues}
