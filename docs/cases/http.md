# HTTP hardening

Content Security Policy, framing, HSTS and companions, fingerprints, CORS, the web app's cross-site write refusal, TRACE and error content types.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `HTTP-API-ERRORS-JSON` | low | 404 and 422 answers of the API are application/json | WSTG-ERRH-01, OWASP CS: Error Handling | - |
| `HTTP-CORS` | high | for Origin evil.seckit.invalid and null, no Access-Control-Allow-Origin naming them or * with credentials | WSTG-CLNT-07, OWASP CS: HTML5 Security#cross-origin-resource-sharing | - |
| `HTTP-CSP` | medium | Content-Security-Policy has script-src with a nonce or strict-dynamic and no 'unsafe-inline', frame-ancestors 'none' and base-uri 'self' | WSTG-CONF-12, OWASP CS: Content Security Policy | - |
| `HTTP-CSRF-ORIGIN` | high | a mutating /api/v1 call through the web with the session cookie and a foreign Origin, or only a foreign Referer, answers 403 before the API | WSTG-SESS-05, OWASP CS: Cross-Site Request Forgery Prevention | - |
| `HTTP-FINGERPRINT` | low | no X-Powered-By header and no version number in Server, on the web and the API | WSTG-INFO-02, OWASP CS: HTTP Headers | - |
| `HTTP-FRAMING` | medium | X-Frame-Options DENY or SAMEORIGIN, or CSP frame-ancestors 'none' | WSTG-CLNT-09, OWASP CS: Clickjacking Defense | - |
| `HTTP-TRACE` | low | TRACE answers 405 or another refusal on the web and the API, never 200 with the request echoed | WSTG-CONF-06 | - |
| `HTTP-TRANSPORT` | low | Strict-Transport-Security with max-age of at least 180 days on https, X-Content-Type-Options nosniff and a Referrer-Policy | WSTG-CONF-07, OWASP CS: HTTP Headers | - |
