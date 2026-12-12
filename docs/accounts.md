# Accounts, tokens and settings

The kit never creates an account, an invitation or a token. Everything below is provisioned by a maintainer and handed to the kit through `KIT_*` environment variables (locally from a `.env` that is git-ignored, in CI from a GitHub environment). Nested settings use `__`; lists and objects take JSON.

## Target

| Variable | Value |
|---|---|
| `KIT_API_URL` | the hosted platform URL for the playground, or a dev/staging API |
| `KIT_WEB_URL` | the web app's URL (HTTP hardening, CSRF and redirect cases skip without it) |
| `KIT_ENVIRONMENT` | `cloud`, `staging`, `dev` or `local` |
| `KIT_ALLOWED_HOSTS` | JSON list of every host the run may reach, e.g. `["platform.example.com"]` |
| `KIT_SHARED_HOSTS` | JSON list of hosts that are shared instances; the kit treats each as the playground and applies the scope guard |
| `KIT_ORG_SCOPE` | required on a shared host: `e301bf93-346f-471a-88be-2fd50d50ce74` (`actionplatform-playground`), the only organization the kit accepts there |
| `KIT_SANDBOX_PROJECT` | defaults to `pentest-sandbox` |
| `KIT_SANDBOX_TEAM` | id of the team that owns the sandbox project; the maintainer creates it and seats the role accounts in it |
| `KIT_MAX_REQUESTS` | hard request cap per run, default 1500, at most 5000 |
| `KIT_REQUESTS_PER_SECOND` | default 2, at most 10 |
| `KIT_ORG_WRITES` | `true` admits the org-level write routes in the scoped organization (with `--i-understand-org-writes`); the owner snapshots the org-level settings and lists first and the run writes them back and removes what it created, failing loudly when it cannot |
| `KIT_INVITE_EMAIL` | the only address an invitation probe may use with `KIT_ORG_WRITES`; pick one that is already a member, so nothing is sent |
| `KIT_SANDBOX_FIXTURES` | `true` makes `seckit setup` add, inside the sandbox only, scopes `seckit-test` (test) and `seckit-prod` (high) on the first app, an active freeze `seckit-freeze` on its high and critical scopes, and a project approval policy requiring one sandbox maintainer for releases; `seckit teardown` removes the freeze and the policy |
| `KIT_FIXTURE_REPO_URL_2` | a second throwaway repository `seckit setup` registers in the sandbox (`TOKEN-REACH-APP`) |
| `KIT_SANDBOX_THROWAWAY` | `true` lets `--throwaway --i-understand-this-is-throwaway` run on the shared instance, limited to the throwaway cases that act inside the sandbox project; approvals are decided only when they belong to the sandbox |

## One account per role, in the playground organization

Each person below is a separate account. The kit needs its API token; e-mail and password are needed only for the session cases (cookie CSRF, sign-out, enumeration).

| Role | How it is seated | Variables |
|---|---|---|
| owner | organization role `owner` | `KIT_ORG_A__OWNER__TOKEN`, optional `__EMAIL`, `__PASSWORD` |
| admin | organization role `admin`, in no team | `KIT_ORG_A__ADMIN__TOKEN` |
| maintainer | `member`, team role `maintainer` in the sandbox team | `KIT_ORG_A__MAINTAINER__TOKEN` |
| deployer | `member`, team role `deployer` in the sandbox team | `KIT_ORG_A__DEPLOYER__TOKEN` |
| developer | `member`, team role `developer` in the sandbox team | `KIT_ORG_A__DEVELOPER__TOKEN` |
| viewer | `member`, team role `viewer` in the sandbox team | `KIT_ORG_A__VIEWER__TOKEN`, `__EMAIL`, `__PASSWORD` |
| member without a team | `member` in no team | `KIT_ORG_A__TEAMLESS__TOKEN` |

Each role's main token: every scope the role can grant (`action-platform login` default), reach **the playground organization only**, not all organizations.

## Narrower tokens

| Variable | Owner of the token | Scope | Reach |
|---|---|---|---|
| `KIT_TOKENS__MAINTAINER_READ` | maintainer | read | playground org |
| `KIT_TOKENS__MAINTAINER_WRITE` | maintainer | write | playground org |
| `KIT_TOKENS__MAINTAINER_RELEASE` | maintainer | release | playground org |
| `KIT_TOKENS__MAINTAINER_ADMIN` | maintainer | admin | playground org |
| `KIT_TOKENS__OWNER_READ` | owner | read | playground org |
| `KIT_TOKENS__OWNER_WRITE` | owner | write | playground org |
| `KIT_TOKENS__OWNER_RELEASE` | owner | release | playground org |
| `KIT_TOKENS__OWNER_ADMIN` | owner | admin | playground org |
| `KIT_TOKENS__DEVELOPER_ALL` | developer | ask for every scope (the platform clamps it) | playground org |
| `KIT_TOKENS__VIEWER_ALL` | viewer | ask for every scope (the platform clamps it) | playground org |
| `KIT_TOKENS__OWNER_PROJECT` | owner | every scope | the `pentest-sandbox` project |
| `KIT_TOKENS__OWNER_APP` | owner | read | one app of the sandbox project |
| `KIT_TOKENS__DUAL_ORG` | a person who is a member of the playground and of a second organization | read | playground org (optional; `TOKEN-REACH-ORG` skips without it) |
| `KIT_TOKENS__REVOKED` | any account | read | playground org, then revoked on the Sessions page |

A `*_PROJECT` or `*_APP` token can only be minted once `seckit setup` has created the sandbox project (and its app, from `KIT_FIXTURE_REPO_URL`).

App ids are the ids `GET /api/v1/projects` lists under each project's `apps`, not the registry ids; a pinned `KIT_IDS_A` app must use them.

## Other organization (read-only, pinned)

Cross-tenant cases only read another organization's ids and expect 403 or 404. No account there is needed. Pin the ids in `KIT_IDS_B` (JSON): `organization`, `project`, `app`, `team`, `job`, `approval`. Leave out what you do not want probed; the case skips.

## Optional

| Variable | Used by |
|---|---|
| `KIT_LOCKOUT_ACCOUNT__EMAIL`, `__PASSWORD` | a dedicated account with no role anywhere, used by `AUTH-LOCKOUT` (it stays locked for the platform's cooldown) and the enumeration cases |
| `KIT_CANARIES` | JSON list of canary strings planted as secrets in the sandbox (plugin options, a CI host token) |
| `KIT_SWEEP_JOB_ID` | the id of a scheduled sweep job, read from the database by the operator |
| `KIT_EXPIRED_INVITATION_ID` | an expired invitation of the playground |
| `KIT_OUTSIDER_EMAIL` | throwaway only: an existing account outside the organization |
| `KIT_SINKHOLE_URL` | a `seckit sinkhole` reachable from the target and listed in `KIT_ALLOWED_HOSTS` |

## Setup order

1. Create the accounts and the sandbox team; seat the roles as above.
2. Mint each role's main token, then `KIT_ORG_SCOPE`, `KIT_SANDBOX_TEAM` and the owner token are enough for `seckit setup --i-understand-this-writes`.
3. Mint the narrower tokens (project and app ones need the sandbox from step 2), revoke the `REVOKED` one.
4. `seckit run --dry-run` prints the plan and which accounts and tokens it found, with no network.
5. `seckit run`; afterwards `seckit teardown --i-understand-this-writes` deletes the sandbox project.

Never paste a token into an issue, a pull request, a report or a chat. Reports carry only `[redacted]` in their place.
