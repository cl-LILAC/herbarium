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
| `POST /v1/publish` | `:publish` + channel ACL | Registers generation entry (supports `:lease-id` fencing), updates `index.sexp`, re-signs `.sig` |
| `POST /v1/packages/publish` | `:publish` + `pkg/*` ACL | Registers Tier 2 live package entry (supports `:lease-id` fencing) in `packages-index.sexp` |
| `POST /v1/promote` | `:promote` + target channel ACL | Promotes an entry across channels without re-uploading |
| `POST /v1/gc` | `:gc` | Mark-and-sweep unreferenced blobs + optional channel retention (protects active train artifacts) |
| `GET /v1/leases` | `:read` (or `:public-read t`) | Lists active channel/resource publish leases |
| `POST /v1/leases/acquire` | `:publish` + resource ACL | Acquires a TTL lease (with optional `:claim-id` pre-check against published IDs) |
| `POST /v1/leases/renew` | `:publish` | Renews an active channel lease or `:building` train lease |
| `POST /v1/leases/release` | `:publish` (`:admin` for `:force t`) | Releases a held channel lease |
| `GET /v1/train` | `:read` (or `:public-read t`) | Inspects Tier 1 release accumulator batches, next server-minted ID, and active releases |
| `POST /v1/train/stage` | `:publish` + `<slot>/train` ACL | Stages a merged repo commit + summary into the open batch (idempotent) |
| `POST /v1/train/claim` | `:publish` + `<slot>/train` ACL | Claims open batch, mints next monotonic ID (`gen-NNN`/`host-NNN`), opens fresh batch |
| `POST /v1/train/ready` | `:publish` + `<slot>/train` ACL | Marks active release `:awaiting-approval` and registers artifacts protected from GC |
| `POST /v1/train/complete` | `:publish` + `<slot>/train` ACL | Finalizes active release into history after publish |
| `POST /v1/train/cancel` | `:publish` (`:admin` for `:force t`) | Cancels/supersedes active release and optionally requeues changes into open batch |

## Saved desktop generations

LILAC's Save World can publish a child to an explicit channel such as
`local/lab`. Use a publish token scoped to that channel. The registry signs the
index as usual. The signature authenticates the registry's assertion about the
bytes. It gives a local build no extra release or review status.

The v1 entry keeps its own SHA-256 digest and an optional `:world` property
on the `"generix"` row in `:git`. The row records the parent ID and digest.
When available it also records the OS snapshot name, its 32-character
uppercase hexadecimal restore ID and the SBCL version. Older entries without
ancestry remain valid. The registry rejects self-parenting, malformed or
duplicate ancestry, and attempts to change the bytes or ancestry of an
existing world ID in a channel. Choose a fresh ID for a new build.

The bundle can include edited source, an ordered Lisp journal, assets and
compiler paths. Review the complete archive before publishing. Keep credentials
and personal data outside the editable tree. A parent reference is historical
metadata. Keep any parent needed for rollback installed or retained separately.

## Quickstart
```sh
make test
make build

./build/herbariumd init --root /srv/herbarium --bind 0.0.0.0 --port 8740
./build/herbariumd serve --config /srv/herbarium/herbarium.sexp

# Native stdio JSON-RPC 2.0 MCP server (local store or remote HTTPS):
./build/herbariumd mcp --url https://herb.watson.lan --ca-cert ~/.config/lilac/watson-lan-caddy-ca.crt
```
