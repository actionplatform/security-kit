# Web and API consistency

The web app holds no copy of the rules: it reads the rule table (`GET /api/v1/access`) and each caller's grants (`GET /api/v1/organizations`) to hide or disable what the API refuses. Those answers must match the documented model. Checking the rendered buttons themselves is manual (see methodology.md).

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `WEBAPI-CALLER-GRANTS` | medium | GET /api/v1/organizations gives org.manage only to owners and admins, and offers no scope beyond the role's | WSTG-ATHZ-02, OWASP CS: Authorization, docs/concept_access_control.md#permissions | - |
| `WEBAPI-RULE-TABLE` | medium | GET /api/v1/access gives each team role and each token scope exactly the documented permissions | WSTG-ATHZ-02, OWASP CS: Authorization, docs/concept_access_control.md#permissions | - |
