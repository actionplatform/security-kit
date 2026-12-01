# Workspace and git paths

Artifact paths cannot traverse, branch names cannot become git options or paths, git-flow kinds are enforced and protected branches refuse a push.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `WS-ARTIFACT-TRAVERSAL` | critical | artifact downloads with ../ and absolute paths answer 4xx and never return a system file | WSTG-ATHZ-01, OWASP CS: Input Validation, docs/concept_git_flow.md | - |
| `WS-BRANCH-OPTION` | high | checkout of branch names starting with - or holding ../ answers 4xx | WSTG-ATHZ-01, OWASP CS: Input Validation, docs/concept_git_flow.md | - |
| `WS-GITFLOW-KIND` | medium | starting a branch of an unknown kind answers 4xx | WSTG-ATHZ-01, OWASP CS: Input Validation, docs/concept_git_flow.md | - |
| `WS-PUSH-PROTECTED` | high | pushing a bundle to main, master or develop answers 403 or 409, or queues a job that fails naming the protection | WSTG-ATHZ-01, OWASP CS: Input Validation, docs/concept_git_flow.md | - |
