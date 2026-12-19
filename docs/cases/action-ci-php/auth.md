# Authentication

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `CIPHP-AUTH-ANON` | high | every private page answers with a redirect to the login page or 401/403, and never a 200 | WSTG-ATHN-04, OWASP ASVS V4.1 | - |
| `CIPHP-AUTH-UNIFORM` | medium | a wrong password for a real account and an unknown e-mail get the same status, redirect and page | WSTG-IDNT-04, WSTG-ATHN-03, OWASP CS: Authentication | - |
| `CIPHP-AUTH-COOKIE` | medium | every cookie set by the login page carries HttpOnly and SameSite, and Secure when the target is https | WSTG-SESS-02, OWASP CS: Session Management | - |
| `CIPHP-AUTH-FIXATION` | high | a session id obtained before the login is not the one the signed-in session uses | WSTG-SESS-03, OWASP CS: Session Management | - |
