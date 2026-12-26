# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| latest  | ✅        |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

Please email the maintainers at **security@example.com** with:

1. A description of the vulnerability.
2. Steps to reproduce it.
3. Potential impact and affected versions.
4. Any suggested fix (optional).

We will acknowledge your report within **48 hours** and aim to release a fix
within **14 days** for critical issues.

## Security Best Practices for Contributors

- Never commit secrets, API keys, or passwords. Use environment variables.
- Always validate and sanitize user input.
- Use parameterized queries — never string-format SQL.
- Keep dependencies up to date (`pip audit` / `npm audit`).
- Run CodeGuard before every pull request.
