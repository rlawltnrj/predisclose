"""
Live measurement of the public-discussion check on published advisories.

Sample: recent reviewed GitHub advisories that link the pull request which fixed them.
For each one the check gets only what an independent finder would have: the repository, one source
file, and up to three identifiers from the advisory text. It never gets the pull request number.

  * recall:  is that pull request listed at level >= medium, and at which position?
  * control: the same repository with a file the pull request did not touch and the identifiers of
             another project's advisory. Anything strong or medium here is noise.

Usage:  GITHUB_TOKEN=... python scripts/eval_discussion.py [per_ecosystem] [start]

`start` skips that many projects in each ecosystem, so a sample nobody has looked at stays available
for measuring after the check was changed.

Slow on purpose (about half a minute per case): GitHub limits server time per minute.
Prints one line per case and a summary. It has no pass mark; the numbers belong in the docs.
"""

from __future__ import annotations

import re
import sys
from collections import Counter

from predisclose.checks import discussion
from predisclose.http import Http, NetworkError, RateLimited, github_token_from_env
from predisclose.models import LEVELS, Finding
from predisclose.sources import github
from predisclose.text import one_line

API = github.API
SOURCE = re.compile(r"\.(?:py|js|ts|tsx|jsx|go|rs|java|kt|rb|php|c|cc|cpp|h|cs|ex|exs|scala|vue)$")
SKIP = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|testdata|docs?|examples?|vendor)/|[._-](?:test|spec)\.", re.IGNORECASE
)
WORD = re.compile(r"`([A-Za-z_][\w.\-]{3,30})`")


def keywords(advisory: dict, path: str) -> list[str]:
    text = advisory.get("description") or ""
    stem = path.rsplit("/", 1)[-1].split(".")[0].lower()
    words = [w.strip(".-") for w in WORD.findall(text)]
    found = Counter(w for w in words if stem not in w.lower() and not re.search(r"\d+\.\d", w))
    return [w for w, _ in found.most_common(3)]


def sample(http: Http, per: int, start: int) -> list[dict]:
    cases: list[dict] = []
    repos: set[str] = set()
    url, params = f"{API}/advisories", {"type": "reviewed", "per_page": 100, "sort": "published"}
    for ecosystem in ("npm", "pip", "go", "composer", "rust", "rubygems", "maven"):
        status, data = http.get_json(url, params={**params, "ecosystem": ecosystem})
        if status != 200 or not isinstance(data, list):
            continue
        taken = 0
        for adv in data:
            refs = " ".join(str(r) for r in adv.get("references") or [])
            m = re.search(r"https://github\.com/([\w.-]+/[\w.-]+)/pull/(\d+)", refs)
            if not m or m.group(1) in repos or adv.get("withdrawn_at"):
                continue
            repo, number = m.group(1), int(m.group(2))
            status, files = http.get_json(f"{API}/repos/{repo}/pulls/{number}/files", params={"per_page": 100})
            if status != 200 or not isinstance(files, list):
                continue
            touched = [f["filename"] for f in files]
            source = [f for f in files if SOURCE.search(f["filename"]) and not SKIP.search(f["filename"])]
            if not source:
                continue
            path = max(source, key=lambda f: f.get("changes", 0))["filename"]
            words = keywords(adv, path)
            if not words:
                continue
            taken += 1
            repos.add(repo)
            if taken <= start:
                continue
            cases.append(
                {"id": adv["ghsa_id"], "repo": repo, "number": number, "file": path, "words": words, "touched": touched}
            )
            if taken >= start + per:
                break
    return cases


def say(text: str) -> None:
    print(one_line(text), flush=True)  # file names and errors come from strangers


def main() -> int:
    per = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    start = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    token = github_token_from_env()
    if not token:
        print("GITHUB_TOKEN is required")
        return 2
    http = Http(token=token)
    cases = sample(http, per, start)
    ranks: list[int | None] = []
    noise: list[tuple[int, int]] = []
    errors = 0
    for i, case in enumerate(cases):
        target = f"#{case['number']}"
        try:
            result = discussion.check(http, Finding(repo=case["repo"], files=[case["file"]], keywords=case["words"]))
            if result.status == "error":
                raise NetworkError(result.summary)
            useful = [e for e in result.evidence if LEVELS.index(e.level) >= LEVELS.index("medium")]
            rank = next((n for n, e in enumerate(useful, 1) if e.id == target), None)
            below = next((e.level for e in result.evidence if e.id == target), "absent")
            ranks.append(rank)
            say(
                f"{case['id']} {case['repo']} {target} {case['file'].rsplit('/', 1)[-1]} {case['words']}: "
                + (f"rank {rank} of {len(useful)}" if rank else f"MISS ({below}; {len(useful)} listed)")
            )
            listing = github.tree_paths(http, case["repo"], "HEAD")
            others = [p for p in (listing[0] if listing else []) if SOURCE.search(p) and not SKIP.search(p)]
            others = [p for p in others if p not in case["touched"]]
            if others and len(cases) > 1:
                control = Finding(
                    repo=case["repo"], files=[others[len(others) // 2]], keywords=cases[(i + 1) % len(cases)]["words"]
                )
                levels = [e.level for e in discussion.check(http, control).evidence]
                noise.append((levels.count("strong"), levels.count("medium")))
                say(f"-- control {control.files[0]}: {noise[-1][0]} strong, {noise[-1][1]} medium")
        except (NetworkError, RateLimited) as exc:
            errors += 1
            say(f"{case['id']} {case['repo']}: not measured ({exc})")
    hits = [r for r in ranks if r]
    print(f"\nrecall {len(hits)}/{len(ranks)}; in the top 5: {sum(r <= 5 for r in hits)}; not measured: {errors}")
    if noise:
        print(
            f"controls {len(noise)}: with a strong match {sum(s > 0 for s, _ in noise)}, "
            f"medium matches on average {sum(m for _, m in noise) / len(noise):.1f}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
