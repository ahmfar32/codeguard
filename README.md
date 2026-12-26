# 🛡️ CodeGuard

**Code Review & Security Hardening Tool**

Scan any project, auto-fix issues, and add security files in one command.

---

## Install

```bash
pip install -e .
```

## Commands

| Command | What it does |
|---|---|
| `codeguard scan <path>` | Scan and report issues |
| `codeguard scan <path> --fix` | Scan **and** auto-fix |
| `codeguard secure <path>` | Generate security files only |
| `codeguard full <path>` | Scan + fix + security files |

## Options

| Flag | Description |
|---|---|
| `--fix` | Auto-fix safe issues (bare excepts, flag secrets) |
| `--json` | Print JSON output instead of colored text |
| `--no-color` | Disable ANSI colors |

## What it checks

### Python
| Check | Severity |
|---|---|
| Hardcoded secrets (password=, api_key=…) | 🔴 Critical |
| `eval()` / `exec()` calls | 🟠 High |
| SQL injection patterns | 🟠 High |
| `os.system()` / `subprocess.call()` | 🟠 High |
| Bare `except:` | 🟡 Medium |
| `assert` in production code | 🟡 Medium |
| TODO/FIXME/HACK comments | 🔵 Info |

### JavaScript / TypeScript
| Check | Severity |
|---|---|
| `eval()` | 🟠 High |
| `innerHTML =` assignment | 🟠 High |
| `dangerouslySetInnerHTML` | 🟠 High |
| Hardcoded secrets | 🔴 Critical |
| `http://` URLs | 🟡 Medium |
| `console.log` left in | 🔵 Info |

## Security files generated

| File | Purpose |
|---|---|
| `SECURITY.md` | Vulnerability reporting policy |
| `.env.example` | Template for environment variables |
| `.gitignore` | Secrets block appended |
| `.github/dependabot.yml` | Automatic dependency updates |
| `.github/CODEOWNERS` | Code ownership & review rules |
| `.pre-commit-config.yaml` | Pre-commit hooks (secret detection…) |

## Example

```bash
# Full audit of a project
codeguard full C:\Users\you\my-project

# JSON report for CI
codeguard scan ./my-project --json > report.json
```
