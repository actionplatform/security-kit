# HTTP, input, authorization and exposure

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `CIPHP-HTTP-HEADERS` | medium | nosniff, a clickjacking defence, a referrer policy and a CSP are set, HSTS is set over https, and no header names the PHP version | WSTG-CONF-07, WSTG-CLNT-09, OWASP Secure Headers Project | - |
| `CIPHP-INPUT-REFLECT` | high | a marker tag sent in the URL path and in a login query parameter is not present as markup in any answer | WSTG-INPV-01, OWASP CS: Cross Site Scripting Prevention | - |
| `CIPHP-CSRF-POST` | high | a signed-in POST to a state-changing route with no token, and a GET to a POST-only route, answer 403 | WSTG-SESS-05, OWASP CS: Cross-Site Request Forgery Prevention | - |
| `CIPHP-AUTHZ-ADMIN` | high | user creation, group editing and project deletion answer 403 (or a login redirect) to an ordinary user | WSTG-ATHZ-02, OWASP API5:2023 Broken Function Level Authorization | - |
| `CIPHP-WEBHOOK-UNSIGNED` | high | POSTs to the generic git and github webhook routes without a secret or signature answer 4xx | WSTG-ATHN-04, OWASP API2:2023 Broken Authentication | #59 |
| `CIPHP-SECRETS-FILES` | critical | none of the well-known configuration, database and dependency paths answers 200 | WSTG-CONF-04, WSTG-CONF-03, OWASP CS: Docker Security | - |
| `CIPHP-HTTP-METHODS` | low | TRACE answers 4xx or 501, and an anonymous PUT or DELETE never answers 2xx | WSTG-CONF-06, OWASP CS: HTTP Headers | - |
| `CIPHP-HTTP-CORS` | medium | a request from a foreign Origin gets no Access-Control-Allow-Origin, or neither a wildcard nor that origin with credentials | WSTG-CLNT-07, OWASP CS: HTML5 Security | - |
| `CIPHP-INPUT-ERRORS` | medium | every probe answers 4xx or a redirect, and no body shows SQL, a PHP error or a stack trace | WSTG-INPV-05, WSTG-ERRH-01, OWASP CS: SQL Injection Prevention, OWASP CS: Error Handling | - |
