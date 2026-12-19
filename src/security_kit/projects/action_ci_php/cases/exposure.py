"""Files that sit next to the application: none of them is reachable over HTTP."""

from __future__ import annotations

from security_kit.core.http import ANONYMOUS
from security_kit.core.models import CaseMeta, Category, Outcome, SecClass, Severity
from security_kit.projects.action_ci_php.fixtures.context import Context, case
from security_kit.projects.action_ci_php.fixtures.probe import failed, passed

PATHS = (
    "/.env",
    "/.git/HEAD",
    "/composer.json",
    "/composer.lock",
    "/app/config.yml",
    "/runtime/php-censor.sqlite",
    "/bootstrap.php",
    "/.php-censor.yml",
    "/vendor/autoload.php",
    "/docker-compose.yml",
    "/.git/config",
    "/phpinfo.php",
    "/info.php",
    "/adminer.php",
    "/vendor/composer/installed.json",
    "/runtime/logs/error.log",
    "/Makefile",
)


@case(
    CaseMeta(
        id="CIPHP-SECRETS-FILES",
        title="Configuration, database and source files are not served",
        category=Category.secrets,
        severity=Severity.critical,
        sec=SecClass.secrets,
        secure_when="none of the well-known configuration, database and dependency paths answers 200",
        references=("WSTG-CONF-04", "WSTG-CONF-03", "OWASP CS: Docker Security"),
    )
)
def files(ctx: Context) -> Outcome:
    replies = [ctx.client.request("GET", path, ANONYMOUS, retry=False) for path in PATHS]
    served = [r for r in replies if r.status == 200]
    if served:
        return failed("served over HTTP: " + ", ".join(r.exchange.url for r in served), served)
    return passed(f"{len(PATHS)} paths are not served", replies)
