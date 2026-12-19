# Action CI PHP cases

Authenticated, read-only checks for [action-ci-php](https://github.com/actionplatform/action-ci-php), run with `seckit run --project action-ci-php`.

Accounts are provisioned by hand and passed as `KIT_ACCOUNTS__ADMIN__EMAIL`, `KIT_ACCOUNTS__ADMIN__PASSWORD`, `KIT_ACCOUNTS__USER__EMAIL` and `KIT_ACCOUNTS__USER__PASSWORD`. The webhook case needs `KIT_NAMED_IDS__PROJECT`. `KIT_API_URL` is the base URL of the CI. A case without its account or id is skipped.

| Family | Cases |
|---|---|
| [auth](auth.md) | anonymous access, login enumeration, session cookie, session fixation, logout, login throttling |
| [http](http.md) | hardening headers, methods, CORS, reflected markup, hostile ids, CSRF, administrator-only routes, webhooks, exposed files |
