# Herbarium

**Herbarium** (`herbariumd`) is the Ed25519-signed Common Lisp generation registry server for **LILAC OS** ([cl-LILAC/lilac-os](https://github.com/cl-LILAC/lilac-os)).

It stores content-addressed `.tar.zst` generation bundles alongside a pure-data, OpenSSH Ed25519-signed channel index (`index.sexp` + `index.sexp.sig`) keyed by `<slot>/<arch>` (e.g. `desktop/x86_64`, `desktop/aarch64`).

## Design Principles
- **Pure SBCL, zero external dependencies:** Uses only `sb-bsd-sockets`, `sb-posix`, `sb-thread`, `sha256sum`, and `ssh-keygen -Y` (`lilac-generation-registry` namespace). No database, no Quicklisp runtime stack.
- **100% wire-compatible with `lilac-os` (`cl-lblm`):** Serves the exact same `blobs/<sha256>.tar.zst`, `index.sexp`, and `index.sexp.sig` layout used by `:local-dir`, `:ssh`, and `:http` registry providers.
- **Fail-closed pure-data S-expressions:** Parses all config and API payloads with `*read-eval* nil`, locked-down readtables, and ephemeral scratch packages.
- **Pluggable CLOS protocols:** `herbarium-store` (`fs-herbarium-store`) and `herbarium-auth-provider` (`sexp-token-auth` with SHA-256-hashed bearer tokens, role scopes, and channel glob ACLs).

## HTTP/1.1 API
| Method & Path | Auth Role | Purpose |
|---|---|---|
| `GET /v1/health` | public | Pure-data S-exp health & storage stats |
| `GET /v1/channels` | `:read` (or `:public-read t`) | Compact channel summary (latest IDs, counts, sizes) |
| `GET /index.sexp` | `:read` (or `:public-read t`) | Current signed channel index |
| `GET /index.sexp.sig` | `:read` (or `:public-read t`) | OpenSSH Ed25519 signature over `index.sexp` |
| `GET` / `HEAD /blobs/<sha256>.tar.zst` | `:read` (or `:public-read t`) | Streaming bundle download (`ETag` + immutable cache header) |
| `PUT /v1/blobs/<sha256>.tar.zst` | `:publish` | Streaming upload to disk; verifies SHA-256 before atomic commit |
| `POST /v1/publish` | `:publish` + channel ACL | Registers generation entry, updates `index.sexp`, re-signs `.sig` |
| `POST /v1/promote` | `:promote` + target channel ACL | Promotes an entry across channels without re-uploading |
| `POST /v1/gc` | `:gc` | Mark-and-sweep unreferenced blobs + optional channel retention |

## Quickstart
```sh
make test
make build

./build/herbariumd init --root /srv/herbarium --bind 0.0.0.0 --port 8740
./build/herbariumd serve --config /srv/herbarium/herbarium.sexp

# Native stdio JSON-RPC 2.0 MCP server (local store or remote HTTPS):
./build/herbariumd mcp --url https://herb.watson.lan --ca-cert ~/.config/lilac/watson-lan-caddy-ca.crt
```
