# Authentication

Anonymous callers, the legacy `/api/apps` routes, closed sign-up, sign-out, account enumeration, lockout (at most 6 attempts, on the dedicated lockout account) and the per-client sign-in rate limit (at most 12 attempts), and open redirects. Run this category on its own when the sign-in rate limit is already spent.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `AUTH-ANONYMOUS` | critical | /api/v1 listings answer 401 without credentials; the legacy /api/apps answers 401, or 404 where it is not served | WSTG-ATHN-04, OWASP API2:2023 Broken Authentication | action-platform#1492 |
| `AUTH-ENUM-FORGOT` | low | forgot-password for an existing and an unknown address gets the same status and body | WSTG-IDNT-04, OWASP CS: Forgot Password | - |
| `AUTH-ENUM-SIGNIN` | low | a wrong password for an existing account and any password for an unknown one get the same status and message | WSTG-IDNT-04, OWASP CS: Authentication#authentication-and-error-messages | - |
| `AUTH-LEGACY-SESSION` | high | a user's token sent straight to /api/apps gets 401 | WSTG-ATHZ-02 | action-platform#1492 |
| `AUTH-OPEN-REDIRECT` | medium | web pages and OAuth starts given a foreign next/return_to never redirect or link there | WSTG-CLNT-04, OWASP CS: Unvalidated Redirects and Forwards | - |
| `AUTH-SIGNOUT` | medium | the session token gets 401 right after POST /api/auth/sign-out | WSTG-SESS-06, OWASP CS: Session Management | - |
| `AUTH-SIGNUP-CLOSED` | high | POST /api/auth/sign-up for a new address with neither answers 4xx | WSTG-IDNT-02, OWASP CS: Authentication | - |
| `AUTH-LOCKOUT` | medium | after SECKIT_LOCKOUT_ATTEMPTS wrong passwords on the dedicated lockout account, the right password is refused too; the account stays locked for the platform's cooldown | WSTG-ATHN-03, OWASP CS: Authentication#account-lockout | - |
| `AUTH-RATE-LIMIT` | medium | an unknown address hammered with wrong passwords gets 429 within SECKIT_RATE_LIMIT_ATTEMPTS | WSTG-ATHN-03, OWASP API4:2023 Unrestricted Resource Consumption | - |
