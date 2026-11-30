# Contributing

The most useful report is an answer that reputation reads differently from
what the list's operator documents. Please include:

- the query name and the full answer, as `dig +noall +comments +answer
  +authority <name> A` prints it, and the resolver you used;
- what reputation returned (`json.Marshal` of the report) and what you
  expected, with a link to the operator's documentation for the code.

Use your own sending IPs and domains or the documented test entries, not
third parties' addresses.

## Scope

reputation queries DNS-based lists and interprets their answers. Scoring,
alerting, delisting, caching and storage belong to the systems that use
it. A new built-in provider needs public documentation of its zone, codes,
test entries and usage terms, and terms that allow the queries a library
user would send. A new or changed code needs the operator's page as its
source. New public API needs a concrete use case in the pull request.

## Development

Requirements: Go 1.26 or later and [just](https://github.com/casey/just).

```
just           # list recipes
just check     # gofmt, go vet, staticcheck, race tests, govulncheck
just check-ci  # check plus go mod tidy and a fuzz pass, as CI runs it
just fuzz      # fuzz the response interpretation (default 60s)
just golden    # regenerate the providers and reasons reference pages
just docs      # serve the documentation site at http://localhost:1313/reputation/
```

Tests never query real lists. To check the built-in lists by hand, through
your own resolver and within their terms:

```
go run ./examples/check -resolver 127.0.0.1 192.0.2.10
```

The documentation site lives in `docs/`, built on
[hugo-template](https://afluem.github.io/hugo-template/). Pages are
Markdown under `docs/content/`, and merging to `main` publishes them to
GitHub Pages. `docs/content/docs/reference/providers.md` and `reasons.md`
are generated, and a test fails when they drift.

Coding agents: see [AGENTS.md](../AGENTS.md).

## Pull requests

- One change per pull request.
- A title in [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
  form, for example `fix: report 127.255.255.252 as provider_error`.
- A test that fails without the change.
- The README, the docs or the godoc updated in the same pull request when
  behavior changes.

## Releases

Releases are automated with [release-please](https://github.com/googleapis/release-please).
Every push to `main` updates a release pull request that holds the next
version and its `CHANGELOG.md` section, both computed from the commit
titles since the last release:

- `feat` raises the minor version, `fix` and `perf` the patch version;
- before 1.0, a breaking change (`!` after the type) raises the minor
  version and is listed under Breaking changes;
- `docs`, `build`, `ci`, `chore`, `refactor` and `test` release nothing and
  stay out of the changelog.

Merging the release pull request tags the version and publishes its GitHub
release. The tag is the release: reputation is a library and ships no
binaries. A tagged version cannot be changed afterwards, because the Go
module proxy keeps it; a mistake is fixed by a new version, and a broken
one is marked with a `retract` directive in `go.mod`.

Until v1.0, a minor version may change the API.
