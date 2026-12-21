(asdf:defsystem "herbarium"
  :description "Ed25519-signed Common Lisp generation registry server for LILAC OS"
  :version "0.3.0"
  :depends-on ("sb-bsd-sockets" "sb-posix")
  :serial t
  :components
  ((:module "lisp"
    :serial t
    :components
    ((:file "package")
     (:file "sexp")
     (:file "crypto")
     (:file "auth")
     (:file "store")
     (:file "train")
     (:file "http")
     (:file "mcp")
     (:file "cli")))))
