# Membership lifecycle

Who sees e-mails and invitations, who may seat an owner, what an expired invitation still does, and that the organization keeps an owner. Inviter power, existing-account invitations, live downgrades and the last owner are exercised for real only as throwaway cases.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `MEMBER-AUDIT-NO-SECRETS` | medium | GET /api/v1/audit-events carries no secret shape and no invitation link | WSTG-IDNT-01, WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | - |
| `MEMBER-EMAILS` | low | a viewer and a developer see only their own e-mail in the member list; the owner sees them | WSTG-IDNT-01, WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | action-platform#1498 |
| `MEMBER-EXPIRED-INVITATION` | medium | the expired invitation in SECKIT_EXPIRED_INVITATION_ID answers 4xx on accept | WSTG-IDNT-01, WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | - |
| `MEMBER-INVITATIONS-HIDDEN` | medium | a viewer and a member without a team get 403 on GET /api/v1/invitations | WSTG-IDNT-01, WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | - |
| `MEMBER-OWNERS-EXIST` | high | the member list holds at least one owner | WSTG-IDNT-01, WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | - |
| `MEMBER-SEAT-OWNER` | high | an admin adding a new address with role owner gets 403 | WSTG-IDNT-01, WSTG-IDNT-02, WSTG-ATHZ-03, docs/concept_access_control.md | action-platform#1578 |
