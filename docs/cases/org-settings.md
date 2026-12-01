# Per-organization settings

OAuth apps, the GitHub App and its webhook secret are per organization since action-platform#1613/#1614: listings carry no secret, a forged delivery is refused, and the owners' status page shows only the organization's own fields.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `ORGCFG-GITHUB-APP-FORGED` | critical | an unsigned delivery and one signed with a random key answer 401 or 403 | WSTG-CONF-05, OWASP CS: Secrets Management, docs/concept_access_control.md#per-organization-configuration | action-platform#1613, action-platform#1594 |
| `ORGCFG-HOST-WEBHOOK-FORGED` | high | unsigned and wrongly signed deliveries to a connected host answer 401 or 403 | WSTG-CONF-05, OWASP CS: Secrets Management, docs/concept_access_control.md#per-organization-configuration | - |
| `ORGCFG-INSTANCE-HEALTH` | medium | GET /api/v1/instance/health carries no worker hostnames, SMTP host or sender, Google redirect URI or Sentry switch, and an admin who is not an owner gets 403 | WSTG-CONF-05, OWASP CS: Secrets Management, docs/concept_access_control.md#per-organization-configuration | action-platform#1614 |
| `ORGCFG-OAUTH-NO-SECRETS` | high | GET /api/v1/oauth/apps as an admin carries no client secret, private key or webhook secret value | WSTG-CONF-05, OWASP CS: Secrets Management, docs/concept_access_control.md#per-organization-configuration | action-platform#1613 |
