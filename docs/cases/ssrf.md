# Server-side request forgery

URLs the platform fetches with its own credentials: link-local destinations are refused before any connection, and what reaches the kit's sinkhole carries no credential header.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `SSRF-ADD-APP` | high | POST /projects/{p}/apps with link-local git URLs answers 4xx; an app created anyway is removed and the case fails | WSTG-INPV-19, OWASP API7:2023 SSRF, OWASP CS: Server Side Request Forgery Prevention | - |
| `SSRF-CI-HOST` | high | testing a CI host saved with a link-local base URL reports the destination refused, not a connection attempt; the host is removed afterwards | WSTG-INPV-19, OWASP API7:2023 SSRF, OWASP CS: Server Side Request Forgery Prevention | - |
| `SSRF-SINKHOLE` | critical | the template source fetch recorded by the sinkhole has no Authorization, token or cookie header; the source is removed afterwards | WSTG-INPV-19, OWASP API7:2023 SSRF, OWASP CS: Server Side Request Forgery Prevention | - |
