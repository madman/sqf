# Go Discovery Marker Boundary (Q03.1)

This document defines the boundary for the declarative `sqf.stdlib/go` pilot package (`packageRevision: 0.1.0`, `marker/1` type `sqf.stdlib/go-mod@0.1.0`).

## Scope

- Included: declarative discovery marker matching a regular file whose exact case-sensitive basename is `go.mod`.
- Excluded: Go formatting (`gofmt`), static analysis (`go vet`), race detection, build/test execution, and live interpreter execution.

## Host vs Package Responsibilities

| Responsibility | Owner |
| --- | --- |
| Allowed paths and exclusion of `.sqf/`, `.git/` | SQF host |
| Symlink rejection (`lstatSync` / `O_NOFOLLOW`) | SQF host |
| Regular-file check (`isFile()`) | SQF host |
| Size limit (`maxBytes`) and before/after stability | SQF host |
| SHA-256 digest computation over raw bytes | SQF host |
| Basename match (`go.mod` exact, case-sensitive) | SQF host evaluating `marker/1` |
| Declarative rule identity and documentation | `sqf.stdlib/go` package |

## Edge Cases

- Similar filenames (`go.mod.bak`, `go.mod2`, `Go.mod`, `mygo.mod`, `go.sum`): must NOT match.
- Directory named `go.mod/`: must NOT match (`regular-file-name`).
- Symlink named `go.mod`: must NOT be followed or matched as a regular file; host records omission `symlink_not_followed`.
- Nested module (`sub/pkg/go.mod`): matched as a regular file with component `sub/pkg` and locator `sub/pkg/go.mod`.
- Presence of `go.mod` does NOT confirm product identity, module validity, buildability, or criterion conformity.

## Coexistence with `sqf.builtin/go-marker`

`sqf.stdlib/go-mod@0.1.0` intentionally uses a distinct canonical `type` from `sqf.builtin/go-marker@1.0.0`. Both must never be enabled silently for the same observation target without explicit deduplication by `(component, filename, source)` or mutually exclusive catalog selection.
