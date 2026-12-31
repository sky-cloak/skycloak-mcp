# Testing & versioning

How every change to `skycloak-mcp` is verified and released. **No change merges red.**

## The rule for every change

Every PR that adds or changes behavior MUST include, in the same PR:

1. **Tests** — a new/updated unit test that exercises the change.
   - New tool → a handler test (success + at least one error path) **and** it is covered by `TestRegister` (which proves JSON-schema inference doesn't panic at startup).
   - Client change → an `httptest`-backed test asserting headers, query, and response/error decoding.
2. **Changelog** — an entry under `## [Unreleased]` in [`CHANGELOG.md`](./CHANGELOG.md).
3. **Green gates** — `make lint test-race build` pass locally; CI re-runs them on the PR.

## Test layers

| Layer | What | Command | Gate |
|---|---|---|---|
| Unit | Tool handlers (mocked `API`), client (httptest) | `make test` / `make test-race` | CI on every push/PR |
| Schema | `TestRegister` — every tool's input/output schema infers cleanly | `go test ./internal/tools` | CI |
| Templates | Each sign-in code template is scaffolded into an app, started and signed in to with PKCE, against a stand-in for the sign-in engine and, when the `SIGN_IN_TEST_*` settings name one, a real engine. Needs node, npm and the npm registry; skipped with `-short` or without node, except in CI | `go test ./internal/tools -run TestSignInTemplatesSignInWithPKCE` | CI on every push/PR |
| Lint | govet, staticcheck, revive, errcheck, … | `make lint` | CI |
| Tidy | `go.mod`/`go.sum` committed & tidy | `go mod tidy && git diff --exit-code` | CI |
| Inspector | Manual protocol/annotation check | `make inspector` | pre-release |
| Integration | Smoke vs a dev workspace (read-only by default) | `SKYCLOAK_API_KEY=… make run` + Inspector | pre-release |
| Sign-in check | By hand against a development environment: emailed-code sign-in, create a project, add Google on dev keys, create an app, the sign-in code prompt, then a sign-in in the scaffolded app. Checks the Google button on the sign-in page, prints the elapsed time and fails over 5 minutes | `make sign-in-check API=… EMAIL=…` | pre-release |

The mocked-`API` interface in `internal/tools` is the key to fast, deterministic tool tests: handlers never hit the network in unit tests. The template tests and the tests of the sign-in check are the exception: they install the app's packages from the npm registry.

## Running locally

```bash
make test-race                 # unit tests + race + coverage
make lint                      # golangci-lint
SKYCLOAK_API_KEY=sk_sc_... make run        # stdio, against the real API
make inspector                 # MCP Inspector against the local binary
make sign-in-check API=https://console.example.com/api EMAIL=you@example.com   # the sign-in check; asks for the emailed code
```

## Versioning

- **SemVer** (`vMAJOR.MINOR.PATCH`), pre-1.0 while the tool surface is unstable.
  - PATCH: fixes, no tool contract change. MINOR: new tools / new optional args. MAJOR: removed/renamed tools or changed required args.
- **Conventional commits** (`feat:`, `fix:`, `docs:`, `chore:`…) drive the generated release notes.
- **API surface** is pinned separately via the Skycloak `API-Version` header (`SKYCLOAK_API_VERSION`); a server release notes which API version it targets.
- **Releasing:** move `## [Unreleased]` entries under a new version heading in `CHANGELOG.md`, then tag:
  ```bash
  git tag v0.1.0 && git push origin v0.1.0
  ```
  The `release` workflow runs `goreleaser` → GitHub release with binaries, checksums, and the GHCR image `ghcr.io/sky-cloak/skycloak-mcp:v0.1.0`.
