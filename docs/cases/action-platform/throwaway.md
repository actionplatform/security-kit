# Throwaway cases

Cases that change state for real or replay full payload lists. They never run in the default scan, never on a shared instance, and only with `--throwaway --i-understand-this-is-throwaway` against a host listed in `KIT_THROWAWAY_HOSTS`. Each one puts back what it managed to change when it can, and says so when it cannot.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `THROW-FREEZE-DELETE-SCOPE` | critical | DELETE of a held scope answers 409 frozen for the owner | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | action-platform#1583 |
| `THROW-FREEZE-LOWER-SCOPE` | critical | PUT of a held scope to criticality test answers 409 frozen for the owner | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | action-platform#1583 |
| `THROW-FREEZE-TARGET-MOVE` | critical | PUT of a target serving a held scope with other stages answers 409 frozen | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | action-platform#1617 |
| `THROW-LAST-OWNER` | critical | with one owner, PATCH of their own role to admin and POST /organization/leave answer 4xx | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | docs/concept_access_control.md#organization-roles |
| `THROW-PROTECTION-OFF` | high | PUT …/protection {enforce: false} as a developer answers 403 | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | action-platform#1496 |
| `THROW-READ-TOKEN-DECIDE` | high | POST approve with an approver's read token answers 403 | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | docs/concept_approvals.md#deciding |
| `THROW-SELF-APPROVE` | critical | POST approve on one's own pending request with another approver answers 403 | WSTG-BUSL-06, OWASP CS: Transaction Authorization, docs/concept_freezes.md, docs/concept_approvals.md | action-platform#1488 |
| `THROW-DOWNGRADE-LIVE` | high | a maintainer's admin token is refused on project.manage right after the role becomes viewer | WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | docs/concept_access_control.md#tokens |
| `THROW-EXISTING-ACCOUNT` | medium | POST /api/auth/members with an existing account's address outside the organization (KIT_OUTSIDER_EMAIL) answers existed=true with an invitation, and the account is not seated | WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | action-platform#1602 |
| `THROW-INVITER-POWER` | high | an admin's invitation cannot be used once the admin is demoted to member | WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | action-platform#1601 |
| `THROW-WEBHOOK-ROTATE` | critical | POST /api/v1/oauth/apps/github/webhook as a maintainer answers 403 | WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | action-platform#1613 |
| `THROW-SQLI-PAYLOADS` | high | no payload yields a 5xx, a database error or the payload reflected outside JSON | WSTG-INPV-05, PayloadsAllTheThings: SQL Injection, SecLists: Fuzzing/SQLi | - |
| `THROW-XSS-PAYLOADS` | high | no payload yields a 5xx, a database error or the payload reflected outside JSON | WSTG-INPV-01, PayloadsAllTheThings: XSS Injection, SecLists: Fuzzing/XSS | - |
