# security-kit

Authenticated, read-only security tests for the Action Platform: the library, `apps/api` and `apps/web`. It acts as each role the platform knows, sends every mutating route a body that changes nothing for a caller who is allowed, and checks that everyone else is refused, the way [docs/concept_access_control.md](https://github.com/actionplatform/action-platform/blob/master/docs/concept_access_control.md) says.

## What it is

- **The focused, authenticated, read-only layer.** 147 default cases in 14 families: RBAC per role and route, token scope and reach, tenant isolation, approvals and freezes, per-organization OAuth and GitHub App settings, membership, secrets exposure, workspace and git paths, web/API consistency, HTTP hardening, input handling, SSRF, upload surface, authentication. See [docs/cases/](docs/cases).
- **A regression suite.** Cases name the action-platform issue they guard (#1488, #1489, #1490, #1495, #1496, #1497, #1577, #1578, #1580, #1582, #1583, #1600, #1613, #1614, #1616, #1617, …).
- **Proven on both sides.** Every case has a test against a fake platform that is secure (the case must pass) and one that is vulnerable (it must fail).

## What it is not

- Not a fuzzer, not an exploitation tool, not a CVE scanner. Payload lists (PayloadsAllTheThings, SecLists), Nuclei templates and dependency audits are complementary and run as a separate step against a throwaway target: see [methodology.md](methodology.md).
- Not destructive. Default cases never leave a lasting change on a secure target and never do anything destructive on a vulnerable one. Never a real deploy, release or merge: deploys are dry runs, releases and merges carry bodies the API must refuse. The 13 cases that change state for real live in `src/security_kit/throwaway/` and need `--throwaway --i-understand-this-is-throwaway` plus a disposable host.
- Not a token factory. The kit creates no account, no invitation and no token; a maintainer provisions them ([docs/accounts.md](docs/accounts.md)).

## Guards

- **Allowlist.** Every request goes to a host in `KIT_ALLOWED_HOSTS` or is refused before it leaves.
- **Denylist.** `stackin.io` (any subdomain) and anything in `KIT_DENIED_HOSTS` are refused, allowlisted or not. No bypass flag.
- **Shared instance.** Any host in `KIT_SHARED_HOSTS` (the hosted platform) is accepted only with `KIT_ORG_SCOPE` set to the `actionplatform-playground` organization, the one id built into the kit. There, writes go only to the `pentest-sandbox` project (or to `seckit-absent-*` ids that do not exist), reads of other projects are refused, and another organization's ids are only ever *read* by the cross-tenant cases, which expect 403 or 404. A request outside that scope is not sent and its case is reported as skipped.
- **Opt-in on the playground.** `KIT_ORG_WRITES` admits a fixed list of org-level write routes in the scoped organization, inside a snapshot and restore; `KIT_SANDBOX_THROWAWAY` runs the throwaway cases that stay inside the sandbox project. Both are off by default and each needs its own acknowledgement flag. The restore may send up to 200 requests beyond the run's cap.
- **Volume.** Sequential, `KIT_REQUESTS_PER_SECOND` (default 2, at most 10), `KIT_MAX_REQUESTS` per run (default 1500, at most 5000), at most 3 retries. Lockout: at most 6 attempts, on a dedicated account. Sign-in rate limit: at most 12 attempts, with an address that does not exist.
- **Redaction in one place.** Tokens, passwords, cookies, canaries and secret shapes are masked before they reach a report or the terminal.

## Run it

```bash
poetry install
poetry run seckit list                              # the cases, no settings needed
poetry run seckit list --project action-ci-php      # the cases of another project (default: action-platform)
poetry run seckit check                             # target against the guards, then /api/version
poetry run seckit setup --i-understand-this-writes  # create the sandbox project
poetry run seckit run --dry-run                     # the plan: target, scope, accounts found, cases; no network
poetry run seckit run --fail-on high                # reports/seckit-<time>.json and .md
poetry run seckit teardown --i-understand-this-writes
```

Every project has its own cases, fixtures and docs; `--project action-platform|action-ci-php` picks one (setup and teardown are action-platform only). Selection: `--id`, `--category`, `--severity`. A finding at or above `--fail-on` exits 1; an error exits 2; a refused target exits 3. Accepted risks go in [baseline.toml](baseline.toml) with a reason and an expiry date, after which the finding counts again.

The JSON report has a versioned schema (`schema_version`), counts per category, and per case the status, the severity (`risk:critical|high|medium|low`, as on action-platform's security issues), the `sec:` class, what "secure" means, the references, and the redacted evidence.

CI runs lint, types, layers, tests with coverage, the dependency audit and a secret scan on every pull request. The scan itself is `workflow_dispatch` only ([scan.yml](.github/workflows/scan.yml)), defaults to a dry run, and reads its settings from a GitHub environment.

## Settings

All settings are `KIT_*` environment variables; [docs/accounts.md](docs/accounts.md) lists every one with a setup guide.

## Layout

```
src/security_kit/
  core/                          settings, guards, request policy, HTTP client, redaction, models, registry, reports, baseline, sinkhole
  runner/                        engine and the `seckit` CLI
  projects/action_platform/      fixtures (accounts, world, permission model, probes, sandbox setup), cases (one module per family), throwaway
  projects/action_ci_php/        fixtures (web login, CSRF token, cookies), cases: auth, browser, csrf, exposure, webhook
tests/action_platform/           a fake platform, a secure and a vulnerable scenario per case, core and CLI tests
tests/action_ci_php/             a fake CI with one switchable flaw per case
docs/cases/<project>/            one page per case family
docs/                            accounts, references
```

`.importlinter` enforces `runner → projects → core`, projects independent of each other, and `cases | throwaway → fixtures` inside a project. Contributing: [CONTRIBUTING.md](CONTRIBUTING.md). Reporting what the kit finds: [SECURITY.md](SECURITY.md).
