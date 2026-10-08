# takeovercheck

Detect dangling DNS records vulnerable to subdomain takeover. Written in Go.

## Features

- resolves the CNAME chain and matches known service fingerprints
- confirms with an HTTP body fingerprint before flagging
- built-in signatures for GitHub Pages, S3, Heroku, Shopify, Azure, Netlify and more
- exits non-zero when any host looks claimable (CI-friendly)

## Build

```
go build -o takeovercheck .
```

## Usage

```
./takeovercheck sub.example.com
cat hosts.txt | ./takeovercheck -only-vulnerable
./takeovercheck -list-fingerprints
```

## Requirements

Go 1.21+.

## Tests

```
go test ./...
```

CI runs `go vet`, `go build` and `go test` on every push and pull request.

## Scope / ethics

A security tool — only use it against systems you own or are explicitly authorised to test.

## Credits & license

Reworked from [pwnesia/dnstake](https://github.com/pwnesia/dnstake) by pwnesia / nullt3r,
used under the MIT License (kept in `LICENSE`). This version is a substantial
rewrite — restructured into multiple files/packages with new features — and significant
new code is Copyright (c) 2026, released under the same MIT License.
