# Security

## Findings made with this kit

Findings about the Action Platform are vulnerabilities in a live product. They never go to a public issue, a public pull request, a chat or a commit message.

1. actionplatform/action-platform is a public repository, so a finding is never a regular issue there. Open a **draft security advisory** (https://github.com/actionplatform/action-platform/security/advisories/new) or write to `security@actionplatform.io`, as its SECURITY.md asks. Title it with the case id, and state the `sec:` class (`authz`, `auth`, `info-disclosure`, `secrets`, `injection`, `xss`, `csrf`, `ssrf`, `infra`, `crypto`) and the `risk:` level (`critical`, `high`, `medium`, `low`) from the case's metadata; the public `security`, `sec:` and `risk:` labels go on the fix's issue only once the fix is released.
2. Name what "secure" means for it, and the redacted evidence from the Markdown report. Never paste a token, a password, a cookie or a canary value; the report already masks them as `[redacted]`.
3. Critical and high findings on `cloud.actionplatform.io` go to the maintainer directly before the advisory is written.
4. Keep the report files out of git (`reports/` is ignored) and delete them once the advisory holds what matters.

Accepting a finding instead of fixing it goes in `baseline.toml`, with a reason, an owner and an expiry date.

## Vulnerabilities in the kit

A bug that makes the kit send a request it should not (outside the allowlist, outside the organization scope, a real deploy, a destructive call) is reported privately to the maintainer and fixed before the next run.

## Rules of engagement

- Only hosts in `KIT_ALLOWED_HOSTS`; never Stackin; `cloud.actionplatform.io` only inside the `actionplatform-playground` organization, writes only in its `pentest-sandbox` project.
- Other organizations: read probes that must be refused, nothing else.
- No account, invitation or token is created by the kit; the maintainer provisions them.
