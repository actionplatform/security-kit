# Methodology

How the kit maps to the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) (WSTG v4.2) and a usual web pentest methodology, and what it leaves to other tools. The target is a FastAPI API and a Next.js web app with no server-rendered user input and no GraphQL, so some WSTG chapters do not apply.

**Covered**: the kit has cases for it. **Partial**: the kit covers the platform-specific part; the rest is in the deferred column. **Deferred**: run separately, against a throwaway target unless said otherwise.

| Phase | WSTG | Kit | Deferred to |
|---|---|---|---|
| Information gathering | INFO-02 fingerprint, INFO-05 content leakage | Partial: `HTTP-FINGERPRINT`, `SECRET-*`, `UPLOAD-SURFACE` reads the OpenAPI schema | Nuclei `exposures`/`technologies` templates; manual review of public paths |
| Configuration | CONF-05 admin interfaces, CONF-06 HTTP methods, CONF-07 HSTS, CONF-12 CSP | Covered: `HTTP-*`, `ORGCFG-INSTANCE-HEALTH` | Nuclei `misconfiguration`; TLS with testssl.sh |
| Identity management | IDNT-01 roles, IDNT-02 registration, IDNT-04 enumeration | Covered: `AUTHZ-*`, `WEBAPI-*`, `AUTH-SIGNUP-CLOSED`, `AUTH-ENUM-*` | - |
| Authentication | ATHN-03 lockout, ATHN-04 bypass | Covered within caps: `AUTH-LOCKOUT` (≤ 6), `AUTH-RATE-LIMIT` (≤ 12), `AUTH-ANONYMOUS`, `AUTH-LEGACY-SESSION` | Credential stuffing and password policy: manual; Google sign-in: manual |
| Authorization | ATHZ-01 traversal, ATHZ-02 bypass, ATHZ-03 escalation, ATHZ-04 IDOR | Covered: `AUTHZ-*` (72), `TOKEN-*`, `TENANT-*`, `WS-ARTIFACT-TRAVERSAL` | - |
| Session management | SESS-02 cookie attributes, SESS-05 CSRF, SESS-06 logout, SESS-10 JWT | Partial: `HTTP-CSRF-ORIGIN`, `AUTH-SIGNOUT`, `TOKEN-REVOKED`, `TOKEN-TAMPER` | Cookie attributes: the web sets them in a server action after sign-in, so check `HttpOnly`, `Secure`, `SameSite=Lax` and the `__Secure-` prefix in a browser |
| Input validation | INPV-01 reflected XSS, INPV-05 SQLi, INPV-19 SSRF | Partial: `INPUT-SQL-ERRORS` and `INPUT-REFLECTION` with a handful of values, `SSRF-*` with link-local targets and the kit's sinkhole | Full payload lists: `THROW-SQLI-PAYLOADS`, `THROW-XSS-PAYLOADS` (PayloadsAllTheThings, SecLists); blind SQLi, sqlmap and template injection: throwaway target only |
| Error handling | ERRH-01 | Covered: `INPUT-SQL-ERRORS`, `HTTP-API-ERRORS-JSON` | - |
| Cryptography | CRYP-* | Partial: `TOKEN-TAMPER` | TLS configuration: testssl.sh; sealing at rest: code review of `AP_AUTH_SECRET` derivation |
| Business logic | BUSL-06 workflow circumvention, BUSL-08/09 uploads | Covered: `GOV-*`, `THROW-FREEZE-*`, `THROW-SELF-APPROVE`, `UPLOAD-SURFACE` | Race conditions on approvals and deploy locks: throwaway target, manual |
| Client side | CLNT-04 open redirect, CLNT-07 CORS, CLNT-09 clickjacking | Covered: `AUTH-OPEN-REDIRECT`, `HTTP-CORS`, `HTTP-FRAMING`, `HTTP-CSP` | DOM XSS in Next.js components: manual review; Retire.js and `npm audit` for client libraries |
| API | OWASP API Top 10 2023: API1 BOLA, API2 auth, API3 property level, API4 resource use, API5 function level, API7 SSRF | Covered: `TENANT-*`, `AUTH-*`, `TOKEN-CLAMP`, `INPUT-BODY-CAP`, `AUTHZ-*`, `SSRF-*` | API8 misconfiguration beyond headers and API9 inventory: Nuclei and manual |
| Dependencies | - | Not in the kit | `pip-audit`, `npm audit`, Retire.js, Trivy in action-platform's own CI |

## Web and API consistency

The web app reads the rule table and each caller's grants from the API to hide or disable what a role lacks (`WEBAPI-*` checks those answers). Whether each button is actually hidden or disabled, rather than failing after a click, is checked by hand per role: sign in as the viewer, the developer and the member without a team, and walk Settings, Organization, Deploy, Release and Approvals. Anything clickable that the API refuses is a finding (`sec:authz`, usually `risk:low`).

## Severity

Findings carry action-platform's labels: `risk:critical|high|medium|low` and one `sec:` class (`authz`, `auth`, `info-disclosure`, `secrets`, `injection`, `xss`, `csrf`, `ssrf`, `infra`, `crypto`). A case's severity is what its failure would mean; triage can lower it on the issue.

## Throwaway targets

A disposable target is a local `docker compose` of action-platform or a scaffolded app on a scratch instance, listed in `KIT_THROWAWAY_HOSTS`. Never a host in `KIT_SHARED_HOSTS`, never Stackin: the guard refuses both for throwaway runs. Nuclei runs there too, for example `nuclei -u <throwaway> -tags exposure,misconfig,tech -rl 5`.
