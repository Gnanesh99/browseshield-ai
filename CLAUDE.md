# BrowseShield AI

Chrome extension (Manifest V3) with two modules:
- Protect: labels pages Safe / Suspicious / High Risk with reasons.
- Audit: scans an uploaded project ZIP and reports security findings.
Full requirements and phases are in docs/PRD.md. Read it first.

## Stack
Extension: plain JavaScript, HTML, CSS (no framework).
ML: Python, pandas, scikit-learn, Random Forest, exported to JSON.
Audit service: Python, FastAPI, Semgrep, npm audit, pip-audit.
Development runs in Claude Code on the web (cloud Linux VM). The user tests the extension locally in Windows Chrome. Tests: pytest.

## Rules
- Work on ONE phase at a time. Do not start the next phase.
- Do not add features, libraries or files not in docs/PRD.md. Ask first.
- Protect makes no network calls. No secrets in code.
- Never use the words 'safe' or 'secure' as a guarantee. Use 'No significant threat detected'.
- Never invent results. Only record measured numbers in docs/results.md.
- Keep code in small modules that match the structure in the PRD.
- After finishing, explain what you wrote in simple words.
