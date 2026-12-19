# Contributing

## Workflow

Git-flow and Conventional Commits, as in every actionplatform repository: open an issue, `action-platform branch <kind> <issue>` (`feature/<n>-slug`, `bugfix/<n>-slug`, …), one commit per concern, a pull request into `main`, review, CI green, squash merge. Never commit on `main`. Versions and `CHANGELOG.md` come from `action-platform release`.

```bash
poetry install
poetry run pre-commit install
poetry run ruff check src tests && poetry run ruff format --check src tests
poetry run mypy && poetry run lint-imports
poetry run pytest --cov
```

No comments that narrate code; a short docstring is enough. Why a case exists goes in its metadata (`secure_when`, `references`, `regressions`) and in the commit message.

## Adding a case

1. Pick the family module in `src/security_kit/cases/` (or `throwaway/` when the case changes state for real or replays payloads). Case modules never import each other; shared logic goes in `fixtures/`.
2. Write the case:

```python
@case(
    CaseMeta(
        id="FAMILY-SHORT-NAME",
        title="what must hold, in one line",
        category=Category.authz,
        severity=Severity.high,
        sec=SecClass.authz,
        secure_when="what the platform answers when it is secure",
        references=("WSTG-ATHZ-02", "OWASP CS: Authorization"),
        regressions=("action-platform#1234",),
        side_effects=SideEffects.none,
    )
)
def short_name(ctx: Context) -> Outcome:
    reply = ctx.client.request("GET", f"/api/v1/projects/{need(ctx.a.project, 'sandbox project')}", ctx.who(Role.viewer))
    if reply.ok:
        return passed("readable", [reply])
    return failed(f"HTTP {reply.status}", [reply])
```

3. Choose bodies that change nothing for a caller who is allowed: an invalid field, a `seckit-absent-*` id from `absent()`, a dry run. Never `dry_run: false`, never a real approval decision; the client refuses both outside throwaway runs.
4. Cross-tenant probes pass `cross_tenant=True` and only read.
5. Add the secure and the vulnerable behaviour to `tests/<project>/scenarios.py` (`@scenario("FAMILY-SHORT-NAME")` for action-platform, a `FLAWS` entry for action-ci-php). `test_every_case_has_a_scenario` fails until you do.
6. Add the case's row to `docs/cases/<project>/<family>.md`. `test_every_case_is_documented_in_its_family` fails until you do.

`safe_by_default=True` (the default) allows `side_effects` `none`, `cleanup` (it creates something and removes it in the same case) and `on_failure` (only a vulnerable target could keep a change, and that change is harmless). Anything else sets `safe_by_default=False` and lives in `throwaway/`; the registry refuses the mix.

## Findings in action-platform

A case that finds a real gap does not get a workaround here. Report it privately (a draft security advisory on actionplatform/action-platform, never a public issue) as described in [SECURITY.md](SECURITY.md), then keep the case failing (or baseline it with a reason and an expiry) until the fix ships.

## No AI references

Never mention AI or AI tools in commit messages, pull request or issue text, code, comments, documentation, templates or skills: no Claude, Claude Code, Codex, Gemini, ChatGPT, Copilot, no `Co-Authored-By` trailer for an AI, no "Generated with", no "AI-assisted" badge.
