(defpackage #:herbarium
  (:use #:cl)
  (:export
   ;; Conditions & constants
   #:*herbarium-version*
   #:*signature-namespace*
   #:*allowed-arches*
   #:*package-allowed-arches*
   #:herbarium-error
   #:herbarium-error-status
   #:herbarium-error-code
   #:herbarium-error-message
   ;; Pure-data S-expression reader/writer & schema validators
   #:read-pure-sexp-string
   #:read-pure-sexp-file
   #:render-pure-sexp
   #:valid-sha256-p
   #:valid-slug-p
   #:valid-channel-p
   #:empty-registry-index
   #:validate-registry-index
   #:index-find-channel
   #:index-find-entry
   #:index-upsert-entry
   #:validate-server-config
   #:read-server-config-string
   #:read-server-config
   ;; Cryptography (pure-CL SHA-256, constant-time compare, OpenSSH Ed25519)
   #:sha256-octets-hex
   #:sha256-string-hex
   #:compute-file-sha256
   #:constant-time-string=
   #:generate-random-token
   #:hash-bearer-token
   #:sign-index-file
   #:verify-index-signature
   ;; Pluggable Auth protocol
   #:herbarium-auth-provider
   #:auth-public-read-p
   #:authorize-request
   #:channel-glob-match-p
   #:sexp-token-auth
   #:make-sexp-token-auth
   ;; Pluggable Storage protocol
   #:herbarium-store
   #:store-registry-name
   #:store-read-index
   #:store-read-signature
   #:store-read-packages-index
   #:store-read-packages-signature
   #:store-blob-path
   #:store-blob-exists-p
   #:store-blob-size
   #:store-put-blob-from-file
   #:store-publish-entry
   #:store-publish-package-entry
   #:store-promote-entry
   #:store-gc-blobs
   #:store-list-channels
   #:store-list-package-channels
   #:store-stats
   ;; Coordination: channel leases & release train accumulator
   #:store-list-leases
   #:store-acquire-lease
   #:store-renew-lease
   #:store-release-lease
   #:store-train-status
   #:store-train-stage
   #:store-train-claim
   #:store-train-ready
   #:store-train-complete
   #:store-train-cancel
   #:fs-herbarium-store
   #:store-root-dir
   #:store-signing-key-path
   #:make-fs-herbarium-store
   ;; HTTP/1.1 Server
   #:herbarium-server
   #:server-host
   #:server-port
   #:server-store
   #:server-auth
   #:server-running-p
   #:make-herbarium-server
   #:start-herbarium-server
   #:stop-herbarium-server
   #:run-herbarium-server
   ;; Stdio MCP Server
   #:json-encode-string
   #:json-parse-string
   #:mcp-handle-json-line
   #:run-mcp-stdio-server
   ;; CLI
   #:parse-cli-args
   #:herbariumd-cli-main))
