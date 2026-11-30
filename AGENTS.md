# AGENTS.md

Instructions for coding agents working on this repository.

## Commands

- `just check`: gofmt, go vet, staticcheck, race tests, govulncheck. Run it
  before and after a change; a change is done when it passes.
- `just check-ci`: what CI runs (adds `go mod tidy -diff` and a 10s fuzz
  pass per target).
- `just golden`: regenerate `docs/content/docs/reference/providers.md`
  from the built-in providers and `docs/content/docs/reference/reasons.md`
  from `reasonDocs` in `docs_test.go`.
- `just docs`: serve the documentation site; `just docs-build` builds it.
- `just fuzz <target> <time>`, `just bench`.

## Layout

- `reputation.go`: package doc, `Config`, `Checker`, `New`, `CheckIP`,
  `CheckDomain`, and the interpretation of responses and test entries.
- `report.go`: `Report`, `Result`, `Status`, `Reason`, `Lookup`, `Answer`
  and their JSON encoding.
- `provider.go`: `Provider`, `Code`, `TestEntries`, their validation and
  query names.
- `providers.go`: the built-in providers, with the operator's wording for
  each code.
- `target.go`: `ErrInvalidTarget`, the IANA special-purpose address table
  and domain normalization.
- `dns.go`: `Resolver`, `Response`, `RCode`, `ExtendedError`,
  `Nameservers` (the DNS client on `golang.org/x/net/dns/dnsmessage`) and
  the `/etc/resolv.conf` reader.
- `testdata/iana/`: the IANA special-purpose registries the address table
  is tested against.
- `examples/check`: a small program that checks one target against the
  built-in lists, for manual verification against the real lists.
- `docs/`: the documentation site, published to GitHub Pages by
  `.github/workflows/docs.yml`. It is a Hugo module with its own `go.mod`
  that imports `github.com/afluem/hugo-template`, which brings Hextra, the
  Afluem design system, the shortcodes, the favicons, `llms.txt` and a
  Markdown version of every page. The site holds only `hugo.yaml` and
  `content/`. `params.llms` in `hugo.yaml` holds the text agents read first
  in `llms.txt`. Update the template with
  `go run github.com/gohugoio/hugo@v0.170.1 mod get -u` in `docs/`.
- `release-please-config.json`, `.release-please-manifest.json` and
  `CHANGELOG.md` (written by the first release): the release state.
  `.github/workflows/release.yml` runs release-please on every push to
  `main`; merging its pull request tags the version.
- `research/`: local research notes and the design record, git-ignored.

## Rules

- Commit titles are Conventional Commits (`<type>(<scope>): <summary>`,
  lowercase summary, at most 80 characters) and choose the next release
  version through release-please; CI runs `just commit-check` and
  `just title-check`. A breaking change carries `!`. Never edit
  `CHANGELOG.md` or `.release-please-manifest.json` by hand.
- The only dependency is `golang.org/x/net` (`dns/dnsmessage`, `idna`).
  Add no other.
- Tests never touch the network: engine tests use `fakeResolver`, client
  tests the local server in `dns_test.go`. Never query a real list from a
  test or from CI.
- A timeout, DNS failure, refusal code or undocumented code must never
  produce `StatusListed` or `StatusNotListed`. Every definitive status
  requires the confirming test entry. `FuzzInterpret` and
  `TestCheckIPOutcomes` enforce it; a new case goes into
  `TestCheckIPOutcomes` with its source.
- A provider code needs the operator's documentation as its source
  (`Provider.Documentation`), and its `Meaning` uses the operator's
  wording. No code from third-party pages, forums or observation alone.
  Change `providers.go`, then `just golden`.
- A new reason is a constant in `report.go` and an entry in `reasonDocs`;
  `TestReasonDocsCoverEveryReason` fails otherwise.
- The package sends only the configured DNS queries: two names per
  provider per check (the target and one test entry, sent to the
  nameserver that answered the target), each sent again only when no reply
  arrives (`TestNameserversNoRepeatAfterAResponse`), and reads no file
  except `/etc/resolv.conf`. Keys never appear in returned names, messages,
  responses or JSON (`TestKeyRedaction`, `TestKeyInEvidence`).
- Test fixtures use reserved names and addresses (`example.com`,
  `192.0.2.0/24`, `203.0.113.0/24`, `2001:db8::/32`).
- Doc comments on exported identifiers; no other code comments.
