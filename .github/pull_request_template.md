## What

## Checklist

- [ ] Default cases stay safe by default: no lasting change on a secure target, nothing destructive on a vulnerable one; anything else lives in `throwaway/`
- [ ] Every new or changed case has a secure-target PASS test and a vulnerable-target FAIL test in `tests/<project>/scenarios.py`
- [ ] Every case cites its WSTG section or OWASP Cheat Sheet, and the action-platform issue it guards when it is a regression
- [ ] No real deploy, release or merge; shared-instance requests stay inside the sandbox project
- [ ] No token, password or finding detail in the diff, the PR or its logs
- [ ] `ruff`, `mypy`, `lint-imports` and `pytest --cov` pass locally
- [ ] No reference to AI or AI tools in commits, this text, code, comments or docs (no Claude, Codex, Gemini, ChatGPT, Copilot, no AI Co-Authored-By, no "Generated with")
