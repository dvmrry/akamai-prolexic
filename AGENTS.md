# akamai-prolexic

`prolexic` is a Go CLI for Akamai Prolexic over the Akamai APIs (EdgeGrid auth). It does two things:

- It manages Network Cloud Firewall alias entries as reviewed desired state.
- It gives read-only visibility across the Prolexic APIs.

Dave owns the design. `docs/design.md` explains the model and the decisions behind it; read it before changing behaviour.

This file is for every coding agent (Claude Code reads it through `CLAUDE.md`).

## Commands

- `make check`: gofmt, `go vet`, `go mod verify`, `go mod tidy -diff`, `go test`, gitleaks. Run it before every commit.
- `make fuzz`: fuzzes the entry parser, the desired file, the entry-set hash and the plan diff for `FUZZTIME` each (default 30s). `make check` replays only their seeds; run this after touching parsing or the diff.
- `make race`, `make dist` (the release archives, SBOMs and checksums for every platform; `make cross` only compiles them), `make vuln` (govulncheck; needs the network), `make lint` (golangci-lint, settings in `.golangci.yml`), `make deadcode` (a function nothing reaches), `make licenses` (dependencies under a licence the release can ship) and `make actionlint`: CI runs these after `make check` (`.github/workflows/check.yml`), on every pull request, on pushes to main and weekly. CI also runs the tests on Windows, audits the workflows with zizmor, and scans each pull request's commits for secrets (`make secret-scan-commits`). Branch protection requires the `required` job, so add a new job to its `needs`, and `verify` (`release-notes.yml`).
- Other workflows: `fuzz.yml` (weekly), and the advisory scanners `codeql.yml`, `gosec.yml`, `osv.yml` and `scorecard.yml`, whose findings go to the Security tab of the public repo and don't block a merge. Renovate (`renovate.json`) proposes dependency, action and Makefile tool updates after two weeks' age; a tool pinned in the Makefile needs its `# renovate:` comment.
- `make schemas`: regenerates `schemas/` after a document type changes. `TestSchemas` fails if a type and its schema drift.
- `make docs`: regenerates `docs/cli/` (the Markdown CLI reference) from the Cobra tree after a command or flag changes. `TestDocsCurrent` fails when it is stale.
- `make build`: builds `bin/prolexic`, with the version injected through ldflags.
- `make install`: the same, into `~/go/bin`. Dave's shell abbreviates it as `plx` (dotfiles).
- Hooks: run `prek install --hook-type pre-commit --hook-type pre-push` once per clone. That gives gitleaks, gofmt and vet on commit, and tests on push. A local guard may also chain onto these hooks. Never bypass hooks (`--no-verify`, `commit -n`, `core.hooksPath`).
- Toolchain: `direnv allow` loads the flake's devShell (go, gopls, gofumpt, golangci-lint, gitleaks, prek, zizmor).

## Rules

- **Credentials:** EdgeGrid credentials live in `~/.edgerc` or the environment, never in the repo, tests or fixtures. Use synthetic low-entropy `akab-` values in tests (e.g. `akab-xxxxxxxxxxxxxxxx-xxxxxxxxxxxxxxxx`); `.gitleaks.toml` flags realistic ones.
- **No account data in the repo.**
  - Fixtures are synthetic: documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), documentation ASNs (64496–64511), and names like `example-a` or `A-EXAMPLE`. The checks refuse documentation ranges and ASNs as entries, so tests drop them from `ncf.Bogons` and `ncf.ReservedASNs` (`DocumentationRanges`, `DocumentationASNs`).
  - `internal/hygiene` fails on globally routable addresses in tracked files.
- **No invisible characters.** `internal/hygiene` fails on bidi overrides, zero-width and tag characters, variation selectors, a BOM or a CR in any tracked file, and on a non-ASCII Go identifier (a look-alike letter). In Go, write such a character as an escape or a code point, never raw. Retype pasted text rather than trust it.
- **Login-only API specs** (NCF v2) go in `spec/`, which is gitignored except its README. Never commit them, and never paste their text into tracked files, including code comments, docs and fixtures. Specs from github.com/akamai/akamai-apis (Apache-2.0) are vendored under `api/akamai-apis/` with their licence.
- **Captured API responses** go in `/scratch/` (gitignored) until they're scrubbed into fixtures.
- **The live API wins over the spec.** Decode responses leniently. `docs/design.md` lists the known differences.
- **Languages:** Go only. Tooling and scripts are in Go or bash, never Python.
- **Commits:** short conventional messages (`feat:`, `fix:`, `docs:`). No attribution of any kind: no `Co-Authored-By`, no other trailer, no agent as committer.
- **No compatibility shims.** Nothing consumes the file formats or output yet, so change them and their tests directly. That changes at the first tag (`v0.1.0`).
- **Releases:** a pull request to main either adds one `docs/releases/vX.Y.Z.md`, the next patch, minor or major after the newest tag, or carries the `no-release` label; the `verify` check blocks anything else, and `make release-version` shows what a branch would release. Merging the notes file tags `vX.Y.Z` and publishes the signed archives and SBOMs with that file as the notes (`.github/workflows/release.yml`); nothing else tags. Released notes are never edited. Renovate's pull requests carry `no-release`, so their updates ride along to the next release. Stay on 0.x: 1.0 is Dave's call.

## Layout

| package | owns |
| --- | --- |
| `internal/apperr` | the shared error model: error kinds and upstream detail (the CLI maps kinds to exit codes in `internal/cli/exit.go`) |
| `internal/textsafe` | which characters count as invisible (controls, bidi and other format characters, fillers, variation selectors): output escapes them, the desired file and the repo refuse them |
| `internal/output` | the document contract: one Document per command, JSON by default (text on request), `schema` field |
| `internal/jsonschema` | schemas derived from Go types |
| `internal/edgegrid` | credentials and request signing |
| `internal/akamai` | the HTTP transport: retries for reads only, ambiguity marking for writes, error classification |
| `internal/analytics` | Prolexic Analytics client; `ForCustomers` runs a query once per customer name (commands use it, not `FanOut` directly) |
| `internal/networkhealth` | Network Health client |
| `internal/ncf` | the desired-state core: entries, desired file, checks, changes to the file (`AddEntries`, `RemoveEntries`, `RemoveExpired`, `Export`), role derivation, plan, apply, the `Store` port |
| `internal/ncf/ncfapi` | `Store` and reads over NCF v2, and what a rule's ranges mean (`Protocols`, `SourcePorts`: missing ends, every protocol, unrestricted ports) |
| `internal/ncf/ncfanalytics` | `LiveOwnSpace` over Prolexic Analytics: protected prefixes and own AS numbers for the own-space checks |
| `internal/ncf/ncftest` | in-memory versioned `Store` with fault injection |
| `internal/ops` | the operations: one per command, typed input to a Document (`Runtime` carries the clients, clock and progress); every front calls them |
| `internal/cli` | commands and wiring; one file per command family |
| `internal/mcpfront` | the MCP front: the operations as MCP tools over stdio (`prolexic mcp`), read-only towards the API, no apply, file paths confined to a root |

The packages form three layers (SDK, operations, fronts); `docs/design.md` (Layers) has the rules for errors and input validation. Dependencies point down only: SDK packages never import `cli`, `output`, `jsonschema` or Cobra, and `internal/hygiene` tests it. Reusable logic goes in the SDK packages, not in `internal/cli`.

New read commands follow `internal/ops/targets.go` with `internal/cli/targets.go` (and `attacks.go` for customer names and a time window). The operation and its document go in `internal/ops`: a `Runtime` method taking a typed input, whose messages name fields, never flags. It never substitutes a default for a value a front could give explicitly (an empty `--source` is an error, not `both`): defaults belong to the front, which takes them from exported constants (`ops.MetricsDefaultSamples`). Only an absent time window takes the operation's default window. The document embeds `output.Header`, has a constant `SchemaID()` (`prolexic.<name>.v1`), is registered in `documents()`, and renders sorted, stable output. The Cobra command in `internal/cli` binds flags to the input and calls `output.Doc(a.ops().Name(ctx, in))`. The MCP tool goes in `internal/mcpfront/tools.go`, following `attacksTool` (customer names, a window) or `routedCheckTool` (defaults as pointers, durations as strings).

## Write-path invariants

`apply` is the only command that writes to the API, and only the CLI offers it: the MCP front refuses write credentials and has no apply tool, so production changes go through version control. Every change to `internal/ncf` must keep these invariants, and each one has tests:

1. **Apply writes only the reviewed plan.** If the fresh plan has changes, its digest must equal the reviewed one. Apply needs the reviewed plan itself (`ApplyOptions.Reviewed`, `apply --plan`); a digest alone can't bind the file. `ncf.Apply` first refuses a plan made from another or changed desired file (`fileDigest`), for another account, or with other settings, before any request: another file could match live and succeed with the reviewed change never applied. With no changes, apply writes nothing and only waits for production.
2. **A version-creating request is never re-sent.** An ambiguous create is resolved from the version list, matched on this apply's comment and source version. An alias create is never re-sent either: an ambiguous one is resolved by name (names are unique in an account), then by its entries.
3. **Activation is all or nothing.** Nothing stays activated unless every changed alias verified and activated. Failures roll back what this apply made live, but never another writer's activation. The token is re-read right before each activation. An alias the file gives no id is created active (the API has no inactive create), so apply creates aliases only after every SOURCE and DIPA version verified, and before any BIG upload (live on arrival) or activation. No rule can use a new alias, so it carries no traffic: a failure leaves it in place, says so, and the next plan adopts it.
4. **An entry set that already exists as a version is reactivated, never created again.** NCF refuses a version whose entries match an existing one's (409 `DUPLICATE_ALIAS_VERSION`). The plan names the matching inactive version (`reuse`), whoever created it: a revert, or a retry after a failed apply. Apply re-reads it and checks its entries before activating it, and after a refused create it looks again. `reuse` is how the change is made, not what it is, so the digest leaves it out.
5. **Own space is never blocked.**
   - A deny-side source entry must not cover own space: static prefixes, own-space DIPA aliases, Analytics protected prefixes, and our own ASNs.
   - The side comes from the deployed ACL rules. Only a verified derivation can relax the checks; an unrecognised form or action is checked as deny.
   - A plan needs a live own-space source (`LiveOwnSpace`, from `ncfanalytics`) or an explicit `SkipLiveOwnSpace`, which it reports. No front can leave it out by accident.
6. **The production wait is accurate.** Every targeted alias must reach production with a healthy, settled deployment. Otherwise apply exits 5 with a message that says what is actually lagging.

## Working practice

- Keep the core in `internal/ncf`. Commands wire it up; they don't reimplement checks.
- Pin behaviour with tests against `ncftest` or the CLI fake API. A bug fix starts with a failing test.
- Reproduce a review finding before fixing it.
