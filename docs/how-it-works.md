# How predisclose works

`predisclose check` runs five independent checks. Each one reads public data, explains every
match, and never raises because a source is missing: a check that cannot run says why and the
others continue.

## 0. Finding the repository

If you give a package, predisclose first asks its registry whether it exists (PyPI, npm,
crates.io, RubyGems, Packagist, Maven Central, NuGet, pub.dev, Hex, and the Go module proxy). When
the registry doesn't know the name and no advisory names it, for the tested version or any other,
that is reported as a likely typo instead of "no public advisory". When advisories do name it
(Jenkins or Google Maven artifacts, for example), they are shown with a note. A Go package path
inside a module (`github.com/gin-gonic/gin/binding`) is found through its module. Without a repository it reads the registry's
source link (PyPI, npm, crates.io, RubyGems, Packagist, pub.dev, Hex; Go paths on github.com)
and, failing that, the `source_code_location` of matching GitHub advisories. Advisories that cover packages of
different projects are ignored for this (several artifacts of one Maven group, npm scope or module
owner are fine), and a guess is used only when it names the package or all
advisories agree (most of them, when there are three or more); otherwise predisclose asks for
`--repo`. Go modules under `golang.org/x/` map to `golang/<name>`, and their reporting channel is
read from `golang/go`, since those repositories are mirrors. The note under *Public record*
says where the repository came from.

## 1. Public record

Sources: [OSV](https://osv.dev) (`POST /v1/query`) and the
[GitHub Advisory Database](https://github.com/advisories) (`GET /advisories?affects=`).

- With a package and a version, both sources return only advisories that affect that version.
  A range or a word (`4.x`, `2.10.*`, `latest`) is not sent: the package's advisories are listed
  unfiltered, with a note, because OSV would otherwise answer with most of them as "affected".
- If OSV or GitHub fails to answer, the other source's advisories are shown with a note that the
  list is incomplete; if neither gives an answer, the check is an error, never "no public advisory". GitHub
  lists at most 100 advisories per query; a note says so when that limit is reached.
- With only a repository and a version, the version is resolved to a commit and OSV is queried by
  commit. Published repository advisories are added too, but they are not filtered by version, so
  their score is capped at *medium*.
- Records that share an id or alias (for example `PYSEC-…`, `GHSA-…`, `CVE-…`) are merged.

Every advisory is scored against your hints:

| Level | Rule |
|---|---|
| strong | same CWE and (same file or same function), or same file and same function |
| medium | same CWE, or same file, or same function, or a keyword match |
| weak | affects the version, nothing else in common |

A file matches when the advisory text contains the path you gave, or its file name if that name is
specific (it has an extension and is at least five characters). A function matches when the
advisory's structured data lists it (GitHub `vulnerable_functions`, Go vulndb symbols) or the text
mentions it.

## 2. Public fix

The version is turned into a commit and a date by trying the tag names projects commonly use
(`1.2.3`, `v1.2.3`, `name-1.2.3`, `name@1.2.3`, `release-1.2.3`) or by using a commit sha directly.
A Go pseudo-version (`v0.0.0-20210226172049-e18ecbb05110`) uses its commit.

- With `--file`, the file name is resolved to real paths at the tested version and on the default
  branch, so files that moved are followed. Every commit on the default branch that changed those
  paths since the tested version is listed. Commits whose message uses security words, or that an
  advisory names as its fix, are marked *medium*.
- Fix commits named by similar advisories are listed even when they sit on a release branch,
  because the same change often has a different commit id on each branch.
- Without `--file`, release notes published after the tested version are searched for security
  words.

## 3. Public discussion

An advisory is not the only way a behaviour becomes public. A maintainer may write "this does not
cover symlinks" in the description of a fix, a reviewer may describe the bypass in a comment, a
draft may write the behaviour down as a rule. This check reads those texts:

- Pull requests. All open ones (up to 1,500, drafts included) and the 400 newest merged or closed
  ones are listed with their description and changed paths. Those that change the affected file, or
  name it, or name two of your hints, are read in full: comments, reviews, review comments, and the
  lines they add to the affected file or to documents about security, permissions or
  specifications. Pull requests GitHub links to the latest commits of the affected file are read as
  well. The others are judged by their description alone.
- Up to 15 documents of the repository about security, permissions, trust or specifications, and up
  to 40 of `--docs-repo owner/name` when the documentation lives elsewhere. They are chosen by name
  only, never by your hints.
- Comments in the affected file.

A passage is listed when it contains a telling phrase near one of your hints. A hint is a keyword, a
function, or the place: the passage names the affected file, or belongs to it (a comment inside it, a
pull request that changes it):

| Level | Rule |
|---|---|
| strong | words such as *by design*, *out of scope*, *does not cover*, *bypass*, *can still*, with a keyword, function or file name in the same passage and a second hint in it or next to it |
| medium | such words with one keyword, function or file name (the place alone is enough only if you gave nothing else); security words with two hints; or a pull request that changes the affected file and has security words in its title, names a GHSA or CVE id, or names one of your hints without saying "security" (a quiet fix) |
| info | anything looser, such as a pull request that names only one of several hints; at most 20 are kept |

"This is *not* intended" counts as an admitted gap, not as intended behaviour. The wording is
matched, not understood, so read every match in context.

Limits and failures are shown, not hidden:

- When there are more related pull requests than the check reads (75 open, 60 merged or closed, the
  added lines of 40), those that change the affected file come first and a note gives the numbers.
- Private repositories are not read, even when your token could open them.
- If something could not be read, the summary says what. With no match, or
  only loose ones, the result is then an error, not "none". What was found before a failure is kept.
- Keywords found in more than 15% of the listed pull requests (when at least 30 are listed), and the
  project's own name, are left out, with a note.
- Without a token only the descriptions of 100 open pull requests are read.

The check needs `--file`, `--function` or `--keyword`; keywords help most (feature, role and option
names).

## 4. Recent activity

All advisories for the package (and published advisories of the repository) from the last 365
days are listed. Those that resemble your finding are marked *medium*: areas with recent similar
advisories tend to receive parallel reports from other researchers.

## 5. Where to report

1. `SECURITY.md` in the repository (`/`, `.github/`, `docs/`), else in the owner's `.github`
   repository, as GitHub itself does.
2. GitHub private vulnerability reporting status
   (`GET /repos/{owner}/{repo}/private-vulnerability-reporting`).
3. `/.well-known/security.txt` on the project homepage.

Channels found in `SECURITY.md` are ranked. A channel the policy calls *preferred* wins. After that
the kind of channel and its place in the text decide: channels in a "Reporting" section and links
whose text says *report* or *disclosure* rank higher, contacts meant for escalation rank lower,
and lines about copyright or licensing are ignored. Headings name a topic, not a channel, and a
mention such as "do not use GitHub security advisories" does not count for GitHub (a heading
still counts when it names a concrete channel, such as an address or "use GitHub private
vulnerability reporting"). Only the first
200,000 characters of a policy, and 2,000 per line, are read. If the homepage's `security.txt`
cannot be read, that is a note; the other sources still answer. The other channels are listed as "also
mentioned".

## Requests and caching

Every request is recorded and shown with `--show-queries`, including each redirect hop.
`--dry-run` shows the first requests and sends nothing. Redirects are followed only to the same
host over https on the default port. Answers with status 200 are cached for six hours and "not found" answers for 30
minutes in `~/.cache/predisclose/http.sqlite`. A GitHub token, if set, is sent only to
`api.github.com` and never appears in the request log or the cache key; answers fetched with and
without a token are cached apart. The cache and the ledger are readable only by you.

## Untrusted text

Advisory titles, commit messages, release notes and security policies are written by other
people. Before anything is shown, control characters (including terminal escape sequences) are
removed (and bidirectional overrides that could reorder a line), Rich markup is escaped, and
Markdown output escapes table and link syntax. Links are only rendered for `http(s)` URLs, with
brackets, quotes and backslashes percent-encoded. The request log is cleaned the same way.
