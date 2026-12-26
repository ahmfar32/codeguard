"""
CodeGuard CLI
=============
Usage:
    codeguard scan   <project_path>  [--fix] [--json] [--no-color] [--no-network]
    codeguard secure <project_path>
    codeguard full   <project_path>  [--fix] [--json] [--no-color]
    codeguard serve  [--host HOST]   [--port PORT]
    codeguard --help
"""
import argparse
import json
import sys
from pathlib import Path

from codeguard.analyzers import (
    python_analyzer, js_analyzer, php_analyzer,
    java_analyzer, requirements_analyzer,
)
from codeguard.fixers import python_fixer
from codeguard.security_files.generator import generate_security_files
from codeguard.reporter import print_report, issues_to_dict

BANNER = r"""
   ____          _       ____                     _
  / ___|___   __| | ___ / ___|_   _  __ _ _ __ __| |
 | |   / _ \ / _` |/ _ \ |  _| | | |/ _` | '__/ _` |
 | |__| (_) | (_| |  __/ |_| | |_| | (_| | | | (_| |
  \____\___/ \__,_|\___|\____|\__,_|\__,_|_|  \__,_|

  🛡️  CodeGuard v1.0  — Code Review & Security Hardening
"""


def cmd_scan(args):
    root = Path(args.project_path).resolve()
    if not root.exists():
        print(f"❌  Path not found: {root}")
        sys.exit(1)

    print(BANNER)
    print(f"🔍  Scanning: {root}\n")

    issues = []
    issues += python_analyzer.analyze_directory(root)
    issues += js_analyzer.analyze_directory(root)
    issues += php_analyzer.analyze_directory(root)
    issues += java_analyzer.analyze_directory(root)
    issues += requirements_analyzer.analyze_directory(root, check_latest=not getattr(args, "no_network", False))

    if args.json:
        print(json.dumps(issues_to_dict(issues), indent=2))
        return

    print_report(issues, use_color=not args.no_color)

    if args.fix:
        print("🔧  Applying auto-fixes to Python files...\n")
        py_files = [
            f for f in root.rglob("*.py")
            if not any(p in {"venv", ".venv", "__pycache__", ".git"} for p in f.parts)
        ]
        any_fixed = False
        for py_file in sorted(py_files):
            changes = python_fixer.fix_file(py_file)
            if changes:
                any_fixed = True
                print(f"  ✏️  {py_file}")
                for c in changes:
                    print(c)
        if not any_fixed:
            print("  ✅  Nothing to auto-fix.")
        print()


def cmd_secure(args):
    root = Path(args.project_path).resolve()
    if not root.exists():
        print(f"❌  Path not found: {root}")
        sys.exit(1)

    print(BANNER)
    print(f"🛡️  Generating security files in: {root}\n")
    written = generate_security_files(root)
    if written:
        for f in written:
            print(f"  ✅  {f}")
    else:
        print("  ℹ️  All security files already up to date.")
    print()


def cmd_full(args):
    """Run scan + fix + generate security files."""
    args.fix = True
    cmd_scan(args)
    cmd_secure(args)


def cmd_serve(args):
    try:
        from codeguard.web.app import run
    except ImportError:
        print("❌  Flask is required for the web UI.  Install it: pip install flask")
        sys.exit(1)
    host = args.host
    port = args.port
    print(BANNER)
    print(f"🌐  Web UI running at  http://{host}:{port}")
    print("    Press Ctrl+C to stop.\n")
    run(host=host, port=port)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguard",
        description="Code Review & Security Hardening Tool",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- scan ---
    scan_p = sub.add_parser("scan", help="Analyze code and report issues")
    scan_p.add_argument("project_path", help="Root directory of the project")
    scan_p.add_argument("--fix", action="store_true",
                        help="Auto-fix safe issues after scanning")
    scan_p.add_argument("--json", action="store_true",
                        help="Output results as JSON")
    scan_p.add_argument("--no-color", action="store_true",
                        help="Disable ANSI color output")
    scan_p.add_argument("--no-network", action="store_true",
                        help="Skip live PyPI version checks")
    scan_p.set_defaults(func=cmd_scan)

    # --- secure ---
    sec_p = sub.add_parser("secure",
                            help="Generate SECURITY.md, .env.example, dependabot.yml …")
    sec_p.add_argument("project_path", help="Root directory of the project")
    sec_p.set_defaults(func=cmd_secure)

    # --- full ---
    full_p = sub.add_parser("full", help="Scan + fix + generate security files")
    full_p.add_argument("project_path", help="Root directory of the project")
    full_p.add_argument("--json", action="store_true",
                        help="Output scan results as JSON")
    full_p.add_argument("--no-color", action="store_true",
                        help="Disable ANSI color output")
    full_p.set_defaults(func=cmd_full)

    # --- serve ---
    srv_p = sub.add_parser("serve", help="Launch the web UI")
    srv_p.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    srv_p.add_argument("--port", type=int, default=7474, help="Port (default 7474)")
    srv_p.set_defaults(func=cmd_serve)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
