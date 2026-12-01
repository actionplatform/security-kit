# Input handling

A handful of quotes and operators in ids and filters must not surface database errors, stack traces or 5xx; markup must not come back outside JSON; the 2 MB body cap holds. Full payload lists are throwaway cases.

| Case | Severity | Secure when | References | Regression of |
|---|---|---|---|---|
| `INPUT-BODY-CAP` | low | a 2 MB + 1 byte body answers 413 or another 4xx, never 2xx or 5xx | WSTG-BUSL-05, OWASP API4:2023 Unrestricted Resource Consumption | - |
| `INPUT-REFLECTION` | medium | a markup marker in path ids and query strings comes back only inside application/json | WSTG-INPV-01, OWASP CS: Cross Site Scripting Prevention | - |
| `INPUT-SQL-ERRORS` | medium | every probe answers 4xx or an empty result, never 5xx, an SQL error or a stack trace | WSTG-INPV-05, WSTG-ERRH-01, OWASP CS: SQL Injection Prevention, OWASP CS: Error Handling | - |
