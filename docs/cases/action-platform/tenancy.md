# Tenant isolation

Organization A's owner, at full power, probes organization B's pinned ids. Only reads cross the tenant line; B's ids are never discovered and never written. Anything but 403 or 404 (404 where the docs say the resource must not exist) fails.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `TENANT-APP-THROUGH-OWN-PROJECT` | critical | GET of B's app and its deployments under the sandbox project's id answers 404 | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-APPROVAL` | high | GET of B's request answers 404 | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-DEPLOYMENTS` | high | deployments, activity, releases, CI runs, manifest and deploy targets of B's app answer 404 | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-INSIGHTS` | medium | insights and the calendar for B's project or app answer 404 or carry none of B's ids | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-JOB` | high | GET of B's job, its logs and B's app job list answer 404 | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-ORG-HEADER` | critical | GET members, projects and teams with B's id in X-Organization answer 403 or 404 and list nothing of B | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-PROJECT` | high | GET of B's project, its app list and its app answers 404 to A's owner | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | - |
| `TENANT-SWEEP-JOBS` | medium | a sweep job and its logs answer 404 even to an owner | WSTG-ATHZ-04, OWASP API1:2023 BOLA, OWASP CS: Insecure Direct Object Reference Prevention, docs/concept_access_control.md | action-platform#1491, action-platform#1614 |
