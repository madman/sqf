# SQF Public Extension Contract & Minimal SDK (`ext-sdk/1`)

Status: local patch specification for **B-EXT-07.5.5.5** on base `f66a38715e0e1705663dc482dc68ab1c26b51e4dc4053fdcd9185761161ec070` (post-PR #34).
Language-independent format. TypeScript is **not** required for package authors.

## 1. Purpose and Scope

This contract defines the first narrow, public, language-independent package and message format enabling external authors (such as `quality-packs`) to build and validate declarative extension packages without importing internal SQF modules.

Implemented in `ext-sdk/1`:
- Declarative package manifest (`ext-package/1`) and outer transport envelope (`ext-package-envelope/1`).
- First supported capability kind: `discovery-marker`, reusing existing `marker/1` fields (`regular-file-name` operator).
- Pure zero-I/O canonical JSON serialization, strict UTF-8/JSON parsing, SHA-256 digest verification, material byte verification, identity/ambiguity checks, and authority-field rejection.
- Narrow public TypeScript/JavaScript entrypoint: `sqf/ext-sdk` (via `package.json#exports`).

**Explicitly unavailable in `ext-sdk/1`:**
- Interpreter execution (external discovery/parsing code is **not** executed).
- Live provider execution, transport, or parallel activation mechanism.
- Profile registry or policy adoption/activation.
- Normative assessment (`Pass` / `Fail` / `Gate` / `Decision`).
- Full Q03 `go.mod` parser/interpreter execution.

## 2. Canonical JSON & Digest Rules (E-03 Compatible)

Any language (Go, Python, Rust, JS, etc.) can produce byte-identical output without using the SDK:

1. **Encoding**: UTF-8 without BOM (`EF BB BF` is rejected). Object keys and string values use printable ASCII (U+0020 through U+007E) after JSON decoding. Invalid UTF-8 is rejected.
2. **Formatting**: Compact JSON with zero insignificant whitespace and no trailing newline (`\n`).
3. **Key ordering**: Object keys sorted recursively in ascending ASCII code-unit (byte) order.
4. **Numbers**: Integers from 0 through 9007199254740991 only (no negative numbers, fractions, or exponents).
5. **Strict parsing**: Duplicate object keys, trailing tokens, control characters, depth > 32, and payloads > 1,048,576 bytes are rejected.
6. **Digest format**: `sha256:<64 lowercase hex characters>` computed over the exact UTF-8 canonical bytes.
7. **No self-reference**: `ext-package/1` deliberately contains **no** `manifestDigest` field inside itself. The digest is computed externally over the canonical bytes of `ext-package/1` and optionally carried in `ext-package-envelope/1.manifestDigest`.

## 3. Identity & Separate Revisions

| Field | Meaning | Format |
| --- | --- | --- |
| `path` | Canonical package namespace path | `PATH_ID_RE` (e.g. `org.example/demo-pack`, `sqf.stdlib/go`) |
| `packageRevision` | Distributable package artifact revision | SemVer (`X.Y.Z`) |
| `contract` | Extension contract version | `"1.0.0"` |
| `capabilities[].localId` | Local capability ID within the package | `SIMPLE_ID_RE` |
| `capabilities[].revision` | Independent capability definition revision | SemVer (`X.Y.Z`) |
| `capabilities[].marker.revision` | Independent `marker/1` rule revision | SemVer (`X.Y.Z`) |
| Full canonical capability identity | Globally unique ref | `<path>/<localId>@<revision>` |

Rules:
- Two different `path` values sharing the same `localId` are distinct and accepted together.
- Duplicate `path@packageRevision` with identical digest fails with `duplicate-identity`.
- Duplicate `path@packageRevision` with different digest fails with `ambiguous-identity`.
- Duplicate `<path>/<localId>@<revision>` fails with `duplicate-identity`.
- No author-name branching exists anywhere in the SDK.

## 4. Wire Format

### 4.1 `ext-package/1` (Manifest payload)

Closed object (no extra keys allowed):

```json
{
  "author": "example-author",
  "capabilities": [
    {
      "contract": "1.0.0",
      "kind": "discovery-marker",
      "localId": "demo-marker",
      "marker": {
        "filename": "demo.marker",
        "label": "DemoMarker",
        "operator": "regular-file-name",
        "revision": "1.0.0",
        "schema": "marker/1",
        "type": "org.example/demo-marker"
      },
      "revision": "1.0.0"
    }
  ],
  "compatibility": {
    "maxContract": "1.0.0",
    "minContract": "1.0.0",
    "platforms": ["linux/amd64"],
    "runtime": "declarative-only"
  },
  "contract": "1.0.0",
  "materials": [
    {
      "digest": "sha256:...",
      "id": "marker-doc",
      "mediaType": "text/plain",
      "path": "docs/marker.txt",
      "role": "documentation",
      "size": 12
    }
  ],
  "packageRevision": "0.1.0",
  "path": "org.example/demo-pack",
  "schema": "ext-package/1"
}
```

### 4.2 `ext-package-envelope/1` (Optional transport wrapper)

Pairs `manifest` with externally computed `manifestDigest`:

```json
{
  "manifest": { "...": "ext-package/1 object" },
  "manifestDigest": "sha256:<64 hex of canonical manifest bytes>",
  "schema": "ext-package-envelope/1"
}
```

### 4.3 Forbidden Authority Fields

Any occurrence of authority, lock, policy, activation, or outcome fields inside an extension manifest, capability, marker, material, or compatibility object is rejected with `authority-field-forbidden`:

`trusted`, `selfTrusted`, `trustAnchor`, `authorized`, `authorizedBy`, `authorization`, `authorizationRef`, `lock`, `lockDigest`, `policy`, `policyDigest`, `activate`, `activated`, `activation`, `adoption`, `grantedRights`, `permissions`, `outcome`, `decision`, `verdict`, `pass`, `fail`, `gate`, `assessmentStatus`, `executionStatus`, `manifestDigest` (inside manifest payload).

## 5. Offline Verification Semantics

Validation and offline verification return:
- `status: "accepted-structure"` (structural acceptance only)
- `executionAvailable: false`
- `authority: { trusted: false, executable: false, activated: false, grantedRights: [], assessmentStatus: "not-assessed", outcome: null }`
- `limitations: ["declarative-marker-only", "no-interpreter-execution", "no-policy-activation", "no-trust-grant"]`

Acceptance of structure never grants permission to read subject files, execute code, modify locks, activate policies, or emit `Pass`.

## 6. Reproducible Rejection Reasons

| Reason | Trigger |
| --- | --- |
| `size` | Payload exceeds 1,048,576 bytes |
| `invalid-utf8` | Non-UTF-8 byte sequence |
| `invalid-json` | Malformed JSON, BOM, negative/fractional number, trailing data |
| `duplicate-key` | Duplicate JSON object key |
| `depth-or-encoding-exceeded` | Nesting depth > 32 or non-ASCII string/key |
| `unsupported-schema` | Unknown `schema` value |
| `unsupported-contract` | Unsupported `contract`, `minContract`, or `maxContract` |
| `unsupported-runtime` | Unsupported `runtime` or capability `kind` |
| `authority-field-forbidden` | Attempt to declare trust/lock/policy/rights/outcome/self-digest |
| `schema-invalid` | Missing required field, unknown key, invalid type/format |
| `invalid-path` | Invalid canonical `path`, `marker.type`, or unsafe material `path` |
| `invalid-id` | Invalid `localId`, `author`, `label`, or material `id` |
| `invalid-revision` | Invalid SemVer revision |
| `invalid-digest` | Digest is not `sha256:<64-lowercase-hex>` |
| `duplicate-capability-id` | Repeated `localId` within one package |
| `duplicate-material` | Repeated material `id` or `path` within one package |
| `duplicate-identity` | Repeated full canonical identity across collection |
| `ambiguous-identity` | Same `path@packageRevision` with different digest |
| `manifest-digest-mismatch` | Envelope or caller-expected digest mismatch |
| `missing-material` | Declared material path missing from provided bytes map |
| `material-size-mismatch` | Provided material byte length differs from `size` |
| `material-digest-mismatch` | Provided material SHA-256 differs from `digest` |

## 7. Q03 Design Sketch: `go.mod` Descriptive Hint Contract

Current implementation (`src/standard-library/go/module.ts`) reads `go.mod` directly via `lstatSync` and `readRegularFileStable`. In the future Q03 boundary:

- **SQF (trusted host) owns**: allowed paths, symlink rejection (`O_NOFOLLOW`), regular-file check, byte size limit (`maxBytes`), before/after `fstat` stability (`dev`, `ino`, `size`, `mode`, `mtimeNs`, `ctimeNs`), and SHA-256 digest calculation.
- **External interpreter (future Q03) receives**: verified raw bytes (only when SQF succeeds) + bounded metadata (`path: "go.mod"`, `size`, `sha256`).
- **External interpreter returns**: descriptive hint only (`{ present, path, readable, module, sha256, reason? }`), with provenance. It confers **no** authority, product identity trust, lock approval, or normative outcome.

### Reference cases (stopped by SQF vs passed to interpreter)

| Case | Handled by | Result |
| --- | --- | --- |
| Valid `go.mod` (`module example.com/app`) | SQF passes bytes; interpreter parses | `present: true, readable: true, module: "example.com/app", sha256: "sha256:..."` |
| Missing `go.mod` (`ENOENT`) | SQF stops before interpreter | `present: false, readable: false, module: null, sha256: null` |
| Invalid UTF-8 bytes | SQF passes bytes; interpreter fails fatal UTF-8 decode | `present: true, readable: true, module: null, sha256: "sha256:..."` |
| Size limit exceeded | SQF stops before interpreter | `present: true, readable: false, module: null, sha256: null, reason: "size_limit_exceeded"` |
| Symlink `go.mod` | SQF stops before interpreter | `present: true, readable: false, module: null, sha256: null, reason: "symlink_not_followed"` |
| File changed during read | SQF stops before interpreter | `present: true, readable: false, module: null, sha256: null, reason: "changed_during_read"` |

## 8. Future Linkage to Methods, Providers & Adapters (Post-PR #34)

Future phases (outside `ext-sdk/1`) will reference the existing verified internal contracts without creating parallel activation mechanisms or new transports:

1. **Methods** (`src/verification-method/types.ts` -> `MethodRevision`): identified by `libraryPath/localId@revision` with explicit `FactContract` (`inputType`, `inputVersion`, `factType`, `factVersion`, `unit`). Selected via `selectMethodAndProvider`.
2. **Providers** (`ProviderImplementation` + independently authorized `ProviderBinding`): self-declared capabilities/rights are never sufficient; `selectMethodAndProvider` checks `lockDigest`, `policyDigest`, `authorizationRef`, `expectedArtifactDigest`, and revocation.
3. **Adapters** (`src/standard-library/go/verification-adapter.ts` -> `runGoBuildThroughNeutralApi`): translates legacy `build-success` deliveries while preserving contradictions (`bindingContradictions`) and integrity errors (`integrityErrors`) without copying expected fields onto received deliveries (F01–F06).
4. **Core evaluation**: `verifyAndReconcileResponses` always emits `normativeOutcome: null` and `coreDecisionRequired: true`.

Path for Q03: introduce an opt-in, host-mediated pure byte-interpreter interface (`(input: { path, bytes, sha256, maxBytes }) => DescriptiveHint`) where SQF performs all filesystem/symlink/size/stability checks first and treats the returned hint as untrusted metadata with provenance.
