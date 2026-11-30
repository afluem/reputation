<img alt="Afluem" src="https://raw.githubusercontent.com/afluem/design-system/main/packages/brand/assets/mark.svg" width="48" height="48">

# reputation

Understand your email reputation signals without guessing what DNS responses mean.

reputation is a Go library that checks an IP address or a domain against
DNS-based reputation lists and returns one result per list, confirmed by
the list's own test entries.

[Documentation](https://afluem.github.io/reputation/) |
[Quickstart](https://afluem.github.io/reputation/docs/quickstart/) |
[Go API](https://pkg.go.dev/github.com/afluem/reputation)

## Install

```
go get github.com/afluem/reputation
```

Go 1.26 or later.

## Use

```go
checker, err := reputation.New(reputation.Config{
	Providers: []reputation.Provider{reputation.SpamhausZEN(), reputation.SpamCop()},
	Resolver:  reputation.Nameservers{"127.0.0.1"}, // your own recursive resolver
})
if err != nil {
	return err
}

report, err := checker.CheckIP(ctx, netip.MustParseAddr("192.0.2.10"))
if err != nil {
	return err // invalid target, or ctx ended
}
for _, res := range report.Results {
	fmt.Println(res.Provider, res.Status) // listed, not_listed, unknown, error or unsupported
}
```

No list is enabled by default: each has usage terms, and Spamhaus refuses
public resolvers.

## Learn more

- [Reading a report](https://afluem.github.io/reputation/docs/concepts/reading-a-report/):
  what each status and reason means.
- [Choosing a resolver](https://afluem.github.io/reputation/docs/guides/choosing-a-resolver/):
  why public resolvers give `unknown` or `error`.
- [Providers](https://afluem.github.io/reputation/docs/reference/providers/):
  the built-in lists, their codes and their terms.
- [Privacy and limits](https://afluem.github.io/reputation/docs/concepts/privacy-and-limits/).

## License

Apache-2.0.
