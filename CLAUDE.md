# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

`github.com/shouni/netarmor` is a zero-CLI Go library (no `main` package) with a single package, `securenet` — SSRF / DNS-rebinding defense for outbound calls. It has **no external dependencies**: `go.mod` carries no `require` and `go.sum` is empty. `retry` belongs to `go-http-kit` (moved out in v1.4.0); do not bring it back — keeping it out is what keeps this go.mod empty.

**This library has a wide blast radius.** Most sibling repos under `~/GolandProjects` reach netarmor
through `go-http-kit`, which re-exports its behavior, so a change here can break repos that never import
netarmor directly. **Before removing or changing any exported symbol, grep the siblings for it — including
`_test.go`**: a symbol used only by tests still breaks those repos.

    grep -rl "shouni/netarmor" ~/GolandProjects/*/go.mod

Do not write the dependants (or their count) into this file: a count goes stale quickly, and some of
those repos are private, so their names do not belong in a published file.

## Commands

```bash
go build ./...
go vet ./...
go test -race ./...            # CI runs the race detector
test -z "$(gofmt -l .)"        # CI fails on unformatted files

# Single test / subtest (spaces in subtest names become underscores)
go test ./securenet -run TestValidateURL
go test ./securenet -run 'TestNewSafeHTTPClient/BlockLoopbackConnection'

# Fuzzing (CI runs each target listed in ci.yml's `fuzz-targets` for 60s)
go test ./securenet -run '^$' -fuzz FuzzValidateURL -fuzztime 30s
go test ./securenet -run '^$' -fuzz FuzzIsSecureServiceURL -fuzztime 30s
go test ./securenet -run '^$' -fuzz FuzzZonedLiteral -fuzztime 30s

# Lint — golangci-lint v2 (`.golangci.yml` is config schema version "2")
golangci-lint run
govulncheck ./...
```

CI (`.github/workflows/ci.yml`) only calls the shared `shouni/workflows` reusable workflow (`go-ci.yml@v1`): build, vet, the gofmt check, `go test -shuffle=on -race` with coverage (uploaded as an artifact), golangci-lint at the version pinned there, `govulncheck`, and a fuzz smoke job. A new fuzz target must be added to `fuzz-targets` in `ci.yml`, or CI never runs it. Go version comes from `go.mod` (currently 1.27 — `errors.AsType`, `slices`, and `net/netip` are all fair game).

## Architecture

### `securenet` — layered SSRF defense

Four files: `securenet.go` (public entry points + validation core), `options.go` (`Resolver`, `policy`, all `With*` options), `errors.go` (typed errors), `redact.go` (URL redaction for error messages).

Two distinct layers that are meant to be used together; do not collapse them:

1. **Static validation** (`ValidateURL`) — parses the URL, allows `http`/`https` only after resolving the hostname and rejecting any restricted IP; every other scheme, cloud-storage URIs (`gs://`, `s3://`) included, is `ErrDisallowedScheme`: a validator that passes URIs it never connects to makes "passed validation" guarantee nothing. Takes no internal timeout; the caller's `ctx` governs.
2. **Connect-time validation** (`NewSafeHTTPClient` / `NewSafeTransport`) — the real TOCTOU defense. `options.dialContext` resolves the host itself, rejects if *any* returned IP is restricted, then dials the **already-resolved IP** rather than the hostname, so a rebinding DNS answer between check and connect cannot be exploited. Re-dialing by hostname would reintroduce the hole.

`IsSecureServiceURL` is a separate, weaker policy check (no DNS): HTTPS always OK, HTTP only for hostnames in `localdevHostnames`, empty host rejected. It answers "is this service URL configured sensibly", not "is it safe to fetch".

Key invariants to preserve:

- **`transport.Proxy` defaults to `nil`** so `HTTP_PROXY`/`HTTPS_PROXY` cannot route around the IP check. Only `WithProxy`/`WithProxyFromEnvironment` may set it. Note the trap documented on `WithProxy`: once a proxy is set, `DialContext` sees the *proxy's* address, so a private-IP proxy is itself blocked unless allowed via `WithAllowedCIDRs`.
- **`newTransport` nils out `DialTLSContext` / `DialTLS` / `Dial` after cloning the base transport.** `net/http` prefers `DialTLSContext` over `DialContext` for HTTPS, so a base transport carrying one would bypass IP validation entirely. `cloneBaseTransport` also type-asserts `http.DefaultTransport` with comma-ok — instrumentation libraries replace it globally, and a bare assertion panics.
- **The dial timeout bounds the whole `DialContext` call, and is then split across the resolved addresses.** `net.Dialer.Timeout` applies per `DialContext` invocation, and the loop calls it once per resolved IP, so without the wrapping `context.WithTimeout` a 4-address host could take 4× the timeout (`NewSafeTransport` users have no `http.Client.Timeout` to catch that). Within that bound, `partialDeadline` gives each attempt `remaining / addrsRemaining` (2s minimum, borrowed from the tail), the same rule as `net.Dialer` — without it a black-holed first address ate the whole budget and a reachable second address was never tried.
- **`policy.isRestricted` normalises with `Unmap().WithZone("")` first.** Without `Unmap`, `::ffff:127.0.0.1` bypasses the IPv4 predicates; without dropping the zone, `netip.Prefix.Contains` is always false for a zoned address, so `[64:ff9b::a9fe:a9fe%25eth0]` would slip past the blocked ranges (`FuzzZonedLiteral` covers this). Evaluation order is allowlist → stdlib predicates → blocked prefixes; the allowlist wins over everything.
- **fail-closed on multi-address hosts**: one restricted IP rejects the whole connection. Never "pick the safe IP" — resolution order is attacker-influenced.
- **`defaultOptions` wraps the shared prefix slice in `slices.Clip`** so `WithBlockedCIDRs`' `append` can't mutate the package-level backing array.
- **IPv4-embedding transition ranges (NAT64 `64:ff9b::/96` + `64:ff9b:1::/48`, 6to4 `2002::/16` + `192.88.99.0/24`, Teredo `2001::/32`) are blocked wholesale**, not by extracting and checking the embedded IPv4 — extraction would interact badly with allowlist semantics and add parsing surface. NAT64 users opt in via `WithAllowedCIDRs` (documented on `defaultBlockedPrefixes`).
- **A URL that goes into an error goes through `redact.go` first.** Errors end up in logs verbatim, and a query can carry a signed-URL signature or an `?key=` API key, while `url.URL.Redacted` hides only the password. Query and fragment values are dropped (`?REDACTED` keeps the fact one was there); an unparseable input also loses its whole userinfo. `URLError.Err` is a redacted *copy* of the `*url.Error`, which otherwise repeats the raw input. `TestErrorsRedactSecrets` checks that the secret is absent from the message — the one deliberate exception to "don't assert on message text", since the message is exactly what leaks.

## Conventions

- **Comments, doc comments, error strings, log/panic messages and test assertion messages are English** (do not mix Japanese back in). Error strings are lowercase, with no trailing punctuation and a `package: detail` prefix, following Go convention for a published library. Consumers classify with `errors.Is`/`errors.As`, and tests must not assert on message substrings.
- **Test subtest names are English too.** Go reports spaces as underscores, and `-run` matches that form (`-run TestRedactURLString/no_query`).
- **`README.md` is English and `README.ja.md` is its Japanese version; update them together.** `SECURITY.md` is English only.
- The test package is **external** (`securenet_test`) — black-box only. If something needs internal access, prefer exposing it properly over switching the package.
- **`securenet` tests are hermetic**: every path that resolves a name injects `WithResolver(...)`. IP-literal hosts skip the resolver entirely (`resolveAndCheck` parses them directly), which is why the `httptest` cases work without one. Never add a test that hits real DNS.
- **No assertion library — plain `testing` only, and `go.mod` must stay empty.** netarmor is a base dependency of many sibling modules, and even a test-only requirement lands in every consumer's `go.sum` (verified: testify pulled `go.yaml.in/yaml/v3` in with it). An empty `go.sum` is itself the thing being protected — the same bar `go-utils` holds.
- Examples in `example_test.go` carry `// Output:` comments, so they run as tests. Keep them deterministic — inject a fixed resolver, never touch real DNS.
