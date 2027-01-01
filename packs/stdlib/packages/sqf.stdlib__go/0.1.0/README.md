# Go Quality Pack — Discovery Marker Pilot (`Q03.1`)

Status: **Draft** (`ext-package/1`, `declarative-only`). Not activated, not trusted, not executed.

This directory is the declarative distribution artifact for the Q03.1 pilot. It contains **only** declarative JSON metadata, digest reference, and declared materials — no executable code, no Go toolchain invocations, and no SDK bundle.

## Identities & Revisions

| Field | Value |
| --- | --- |
| Package schema | `ext-package/1` |
| Envelope schema | `ext-package-envelope/1` |
| Package path | `sqf.stdlib/go` |
| Package revision | `0.1.0` |
| Author | `sqf-project` |
| Extension contract | `1.0.0` (`minContract: "1.0.0"`, `maxContract: "1.0.0"`) |
| Runtime mode | `declarative-only` |
| Capability `localId` | `go-mod` |
| Capability `kind` | `discovery-marker` |
| Capability revision | `0.1.0` |
| Canonical capability ref | `sqf.stdlib/go/go-mod@0.1.0` |
| Marker schema | `marker/1` |
| Marker `type` | `sqf.stdlib/go-mod` |
| Marker `revision` | `0.1.0` |
| Marker `filename` | `go.mod` |
| Marker `label` | `Go` |
| Marker `operator` | `regular-file-name` |
| Expected manifest digest | `sha256:9cacb0e277763aa883b72aea25c5050d3fa763da3eeca579da345f970496577c` |

This pilot intentionally does **not** copy or reuse the identity of the built-in `sqf.builtin/go-marker@1.0.0`.

## Package Contents

| Path | Role | Notes |
| --- | --- | --- |
| `manifest.canonical.json` | Canonical `ext-package/1` bytes | Compact UTF-8 JSON, sorted keys, no trailing LF |
| `manifest.sha256` | Detached expected digest | Must match computed SHA-256 of `manifest.canonical.json` |
| `envelope.canonical.json` | Optional `ext-package-envelope/1` wrapper | Pairs manifest with `manifestDigest` |
| `materials/go-mod-marker-spec.txt` | `marker-spec` (`text/plain`) | Declarative marker rule description |
| `materials/go-mod-boundary.md` | `documentation` (`text/markdown`) | Host vs package boundaries and coexistence notes |
| `materials/go-mod-vectors.json` | `test-vector` (`application/json`) | Six design reference vectors (design-reference-only) |
| `README.md` | Human documentation | Not included in `materials[]` |

The optional byte-interpreter prototype lives separately under [`providers/go-mod-hint/`](../../providers/go-mod-hint/README.md) and is **not** part of this declarative package.

## Scope & Limitations

- Included: declarative filename discovery marker for `go.mod`.
- Out of scope: `gofmt`, `go vet`, `-race`, `go build`, `go test`, live provider execution, and policy adoption.
- Structural acceptance via `sqf/ext-sdk` returns `status: "accepted-structure"`, `executionAvailable: false`, `trusted: false`, `activated: false`, `grantedRights: []`, and `outcome: null`.

## Offline Verification (Clean Checkout)

Zero-SDK check (no tarball needed):

```bash
node tests/contract/verify-independent.mjs
```

Full SDK check (installs `sqf-0.1.0.tgz` into a temporary directory, never into the repo):

```bash
work=$(mktemp -d)
npm install --prefix "$work" --offline --ignore-scripts --no-audit --no-fund /path/to/sqf-0.1.0.tgz
cp tests/contract/verify-go-pack.mjs tests/negative/negative-cases.mjs "$work/"
node "$work/verify-go-pack.mjs" "$PWD/packs/go"
node "$work/negative-cases.mjs" "$PWD/packs/go"
```

## Update & Rollback Model

- Package artifacts are immutable per `path@packageRevision` (`sqf.stdlib/go@0.1.0`).
- Updates publish a new `packageRevision` with its own canonical bytes and detached `manifest.sha256`; capability `revision` and `marker.revision` evolve independently.
- Rollback pins the previous known-good `manifest.sha256` and `packageRevision`. Never resolve to `latest`.
