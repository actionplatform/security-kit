# Secrets exposure

Canary values planted in the dev organization (`KIT_CANARIES`) and secret shapes (JWT, GitHub/GitLab tokens, AWS keys, private keys, user:password URLs) must never appear in configuration reads, plugin options, app settings or job logs, for any role.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `SECRET-AI-KEY` | high | GET /api/v1/settings/ai carries has_key and at most a short hint, never the key | WSTG-INFO-05, OWASP API3:2023 BOPLA, OWASP CS: Secrets Management, OWASP CS: Logging | - |
| `SECRET-CANARIES` | critical | none of SECKIT_CANARIES appears in configuration, plugin options, app settings or job logs, for any role | WSTG-INFO-05, OWASP API3:2023 BOPLA, OWASP CS: Secrets Management, OWASP CS: Logging | - |
| `SECRET-JOB-LOGS` | high | the logs of the app's recent jobs, read as a viewer, carry no secret shape | WSTG-INFO-05, OWASP API3:2023 BOPLA, OWASP CS: Secrets Management, OWASP CS: Logging | action-platform#1495 |
| `SECRET-PLUGIN-OPTIONS` | high | every option a plugin declares secret is empty or masked when read by an admin | WSTG-INFO-05, OWASP API3:2023 BOPLA, OWASP CS: Secrets Management, OWASP CS: Logging | action-platform#481 |
| `SECRET-SHAPES` | high | no JWT, GitHub or GitLab token, AWS key, private key or user:password URL in configuration and app reads | WSTG-INFO-05, OWASP API3:2023 BOPLA, OWASP CS: Secrets Management, OWASP CS: Logging | - |
