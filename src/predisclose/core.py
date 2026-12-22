"""Run the checks for one finding and build a Report."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime

from predisclose import __version__
from predisclose.checks import activity, discussion, fixes, known, route
from predisclose.http import Http, NetworkError, RateLimited
from predisclose.models import CheckResult, Finding, Report
from predisclose.sources import github, osv, registry

ALL_CHECKS = ("known", "fixes", "discussion", "activity", "route")
CHECK_NAMES = {
    "known": known.NAME,
    "fixes": fixes.NAME,
    "discussion": discussion.NAME,
    "activity": activity.NAME,
    "route": route.NAME,
}


def _guard(name: str, fn) -> CheckResult:
    try:
        return fn()
    except RateLimited as exc:
        return CheckResult(name, "error", "none", str(exc))
    except NetworkError as exc:
        return CheckResult(name, "error", "none", f"Network error: {exc}")
    except Exception as exc:  # one strange public record must not stop the other checks
        return CheckResult(name, "error", "none", f"Unexpected data ({type(exc).__name__}): {exc}")


def repo_from_advisories(finding: Finding, advisories: list) -> tuple[str | None, str | None]:
    """
    Guess the repository from advisory source links. Returns (repo, note).
    Only a clear answer is used: a hint naming the package, or one that most advisories agree on.
    """
    pkg = (finding.package or "").lower()
    if finding.ecosystem == "Go" and pkg.startswith("golang.org/x/"):
        return "golang/" + pkg.split("/")[2], None
    hints = [a.repo_hint for a in advisories if a.repo_hint]
    if not hints:
        return None, None
    short = re.split(r"[/:]", pkg)[-1] if pkg else ""
    named = [h for h in hints if short and h.lower().split("/", 1)[1] == short]
    if named:
        return Counter(named).most_common(1)[0][0], None
    top, count = Counter(hints).most_common(1)[0]
    if count == len(hints) or (count * 2 > len(hints) and count >= 2):
        return top, None
    return None, "Advisories point to different repositories; pass --repo to check fixes and the reporting channel."


def run_check(
    http: Http, finding: Finding, checks: Iterable[str] = ALL_CHECKS, docs_repo: str | None = None
) -> Report:
    wanted = [c for c in ALL_CHECKS if c in set(checks)]
    results: list[CheckResult] = []
    repo_note = None
    package_problem = None  # set when the registry says the package does not exist
    repo_problem = None  # set when GitHub says the repository does not exist

    # Map a package to its source repository when the user did not give one, and catch typos:
    # a misspelled package name would otherwise look like "no public record".
    if finding.package and finding.ecosystem:
        try:
            inferred, exists = registry.lookup(http, finding.ecosystem, finding.package)
        except Exception:
            inferred, exists = None, None
        registry_missing = exists is False and not http.dry_run
        if not finding.repo and inferred and not registry_missing:
            finding.repo = inferred
            repo_note = f"Repository {inferred} taken from {finding.ecosystem} metadata."
    else:
        registry_missing = False

    advisories, gather_notes = [], []
    gather_failed = False
    if "known" in wanted or not finding.repo or registry_missing:
        try:
            advisories, gather_notes = known.gather(http, finding)
        except Exception as exc:
            gather_failed = True
            message = str(exc) if isinstance(exc, (RateLimited, NetworkError)) else (
                f"Unexpected data ({type(exc).__name__}): {exc}"
            )
            if "known" in wanted:
                results.append(CheckResult(known.NAME, "error", "none", message))
            wanted = [c for c in wanted if c != "known"]

    # A registry "not found" usually means a typo, but some packages live elsewhere (Jenkins and
    # Google Maven artifacts, Go package paths inside a module). Only call it a typo when the
    # advisory databases know nothing about the name either.
    if registry_missing and not advisories and not gather_failed and finding.version:
        # The tested version may simply be unaffected; ask once more for the package as a whole.
        try:
            registry_missing = not osv.query_package(http, finding.ecosystem, finding.package)
        except Exception:
            registry_missing = False  # can't tell; don't call it a typo
        if not registry_missing:
            gather_notes.insert(
                0,
                f"The {finding.ecosystem} registry does not list {finding.package!r}, but OSV has "
                "advisories for other versions of it, so the name is real.",
            )
    if registry_missing and not advisories and not gather_failed:
        package_problem = (
            f"{finding.ecosystem} has no package named {finding.package!r}, and no advisory names it. "
            "Check the spelling: results for a wrong name say nothing about your finding."
        )
    elif registry_missing and advisories:
        gather_notes.insert(
            0,
            f"The {finding.ecosystem} registry does not list {finding.package!r} (it may be hosted "
            "elsewhere or be part of a larger module); the advisories come from OSV and GitHub.",
        )

    if finding.repo and not http.dry_run and not package_problem:
        try:
            if github.repo_info(http, finding.repo) is None:
                repo_problem = f"Repository {finding.repo} not found or not public. Check the name."
        except Exception:
            pass

    if not finding.repo:
        hint, why = repo_from_advisories(finding, advisories)
        if hint:
            finding.repo = hint
            repo_note = f"Repository {hint} taken from advisory data; pass --repo if it is wrong."
        elif why:
            repo_note = why

    def blocked(name: str, needs_repo: bool) -> CheckResult | None:
        if package_problem:
            return CheckResult(name, "error", "none", package_problem)
        if repo_problem and (needs_repo or not finding.package):
            return CheckResult(name, "error", "none", repo_problem)
        return None

    if "known" in wanted:
        result = blocked(known.NAME, needs_repo=False) or _guard(
            known.NAME, lambda: known.check(http, finding, advisories, gather_notes)
        )
        if repo_note and result.status != "error":
            result.notes.append(repo_note)
        results.append(result)
    if "fixes" in wanted:
        results.append(
            blocked(fixes.NAME, needs_repo=True)
            or _guard(fixes.NAME, lambda: fixes.check(http, finding, advisories))
        )
    if "discussion" in wanted:
        results.append(
            blocked(discussion.NAME, needs_repo=True)
            or _guard(discussion.NAME, lambda: discussion.check(http, finding, docs_repo))
        )
    if "activity" in wanted:
        results.append(
            blocked(activity.NAME, needs_repo=False)
            or _guard(activity.NAME, lambda: activity.check(http, finding))
        )
    if "route" in wanted:
        results.append(
            blocked(route.NAME, needs_repo=True) or _guard(route.NAME, lambda: route.check(http, finding.repo))
        )

    return Report(
        tool_version=__version__,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        finding=finding,
        results=results,
        queries=list(http.queries),
    )
