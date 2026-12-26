"""CodeGuard Web UI — Flask application."""
import json
import threading
from pathlib import Path
from flask import Flask, request, jsonify, Response
from codeguard.analyzers import (
    python_analyzer, js_analyzer, php_analyzer,
    java_analyzer, requirements_analyzer,
)
from codeguard.fixers import python_fixer
from codeguard.security_files.generator import generate_security_files
from codeguard.reporter import issues_to_dict

app = Flask(__name__, static_folder=None)

# ── SSE progress helper ───────────────────────────────────────────────────────

def _sse(data: dict) -> str:
    return f"data: {json.dumps(data)}\n\n"


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    html = (Path(__file__).parent / "index.html").read_text(encoding="utf-8")
    return Response(html, mimetype="text/html")


@app.route("/api/scan")
def api_scan():
    """
    Stream scan results as Server-Sent Events.
    Query params:
      path        — project root (required)
      fix         — "1" to auto-fix
      secure      — "1" to generate security files
      no_network  — "1" to skip PyPI version checks
    """
    project_path = request.args.get("path", "").strip()
    do_fix = request.args.get("fix") == "1"
    do_secure = request.args.get("secure") == "1"
    no_network = request.args.get("no_network") == "1"

    def generate():
        if not project_path:
            yield _sse({"type": "error", "message": "No path provided"})
            return

        root = Path(project_path).resolve()
        if not root.exists():
            yield _sse({"type": "error", "message": f"Path not found: {root}"})
            return

        yield _sse({"type": "status", "message": f"Scanning {root}…"})

        all_issues = []

        yield _sse({"type": "status", "message": "Analyzing Python files…"})
        py_issues = python_analyzer.analyze_directory(root)
        all_issues.extend(py_issues)
        yield _sse({"type": "partial", "lang": "python", "count": len(py_issues)})

        yield _sse({"type": "status", "message": "Analyzing JavaScript/TypeScript…"})
        js_issues = js_analyzer.analyze_directory(root)
        all_issues.extend(js_issues)
        yield _sse({"type": "partial", "lang": "js", "count": len(js_issues)})

        yield _sse({"type": "status", "message": "Analyzing PHP files…"})
        php_issues = php_analyzer.analyze_directory(root)
        all_issues.extend(php_issues)
        yield _sse({"type": "partial", "lang": "php", "count": len(php_issues)})

        yield _sse({"type": "status", "message": "Analyzing Java files…"})
        java_issues = java_analyzer.analyze_directory(root)
        all_issues.extend(java_issues)
        yield _sse({"type": "partial", "lang": "java", "count": len(java_issues)})

        yield _sse({"type": "status", "message": "Checking requirements.txt…"})
        req_issues = requirements_analyzer.analyze_directory(root, check_latest=not no_network)
        all_issues.extend(req_issues)
        yield _sse({"type": "partial", "lang": "requirements", "count": len(req_issues)})

        # Auto-fix
        fixes_applied = []
        if do_fix:
            yield _sse({"type": "status", "message": "Applying auto-fixes…"})
            py_files = [
                f for f in root.rglob("*.py")
                if not any(p in {"venv", ".venv", "__pycache__", ".git"} for p in f.parts)
            ]
            for pf in sorted(py_files):
                changes = python_fixer.fix_file(pf)
                if changes:
                    fixes_applied.append({"file": str(pf), "changes": changes})
            yield _sse({"type": "fixes", "fixes": fixes_applied})

        # Security files
        sec_written = []
        if do_secure:
            yield _sse({"type": "status", "message": "Generating security files…"})
            sec_written = generate_security_files(root)
            yield _sse({"type": "security_files", "files": sec_written})

        result = issues_to_dict(all_issues)
        result["fixes"] = fixes_applied
        result["security_files"] = sec_written
        yield _sse({"type": "done", "result": result})

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})


def run(host: str = "127.0.0.1", port: int = 7474, debug: bool = False):
    app.run(host=host, port=port, debug=debug, threaded=True)
