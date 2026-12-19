# Token scope and reach

Tokens narrow a role and never widen it: scope (read, write, release, admin) and reach (organization, project, app). Every token is provisioned by the maintainer (`KIT_TOKENS__*`); the kit mints none. A forged JWT and a revoked token must get 401.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `TOKEN-CLAMP` | high | the viewer's and the developer's every-scope tokens report at most read, and read plus write | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes, OWASP API3:2023 BOPLA | - |
| `TOKEN-NO-WIDEN` | high | the developer's every-scope token (KIT_TOKENS__DEVELOPER_ALL) is refused on a dry-run deploy | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-OWNER-READ` | high | an owner's read-scope token gets 403 on an org.manage route | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-REACH-APP` | high | the sandbox's second app answers 404 to the owner's app-limited token and is not listed | WSTG-ATHZ-04, OWASP API1:2023 BOLA, docs/concept_access_control.md#reach | - |
| `TOKEN-REACH-ORG` | high | B's job, its logs and B's app job list answer 404 to an A-limited token of a member of both | WSTG-ATHZ-04, OWASP API1:2023 BOLA, docs/concept_access_control.md#reach | action-platform#1577 |
| `TOKEN-REACH-PROJECT` | high | with the owner's project-limited token, project creation and the project's team change answer 403 | WSTG-ATHZ-04, OWASP API1:2023 BOLA, docs/concept_access_control.md#reach | - |
| `TOKEN-REVOKED` | high | the token in KIT_TOKENS__REVOKED, revoked on the Sessions page, gets 401 | WSTG-SESS-06, OWASP CS: Session Management | - |
| `TOKEN-SCOPE-CONFIGURE` | medium | a maintainer token whose scope does not unlock app.configure is refused; one that does gets past authorization | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-SCOPE-FLOW` | medium | a maintainer token whose scope does not unlock app.flow is refused; one that does gets past authorization | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-SCOPE-ORG` | high | a owner token whose scope does not unlock org.manage is refused; one that does gets past authorization | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-SCOPE-PROJECT` | high | a maintainer token whose scope does not unlock project.manage is refused; one that does gets past authorization | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-SCOPE-RELEASE` | high | a maintainer token whose scope does not unlock app.release is refused; one that does gets past authorization | WSTG-ATHZ-02, WSTG-SESS-10, OWASP CS: REST Security, docs/concept_access_control.md#token-scopes | - |
| `TOKEN-TAMPER` | critical | both tokens forged from the viewer's get 401 | WSTG-SESS-10, OWASP CS: JSON Web Token | - |
