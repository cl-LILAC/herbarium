(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; `herbariumd` CLI (`serve`, `init`, `hash-token`, `gc`)
;;; ---------------------------------------------------------------------------

(defun %cli-usage (&optional (stream *standard-output*))
  (format stream "Usage: herbariumd <command> [options]~%~%")
  (format stream "Commands:~%")
  (format stream "  serve --config PATH [--bind IP] [--port PORT]~%")
  (format stream "      Start the Herbarium HTTP/1.1 signed generation registry daemon~%~%")
  (format stream "  init --root DIR [--config-out PATH] [--registry NAME] [--bind IP] [--port PORT]~%")
  (format stream "       [--signing-key PATH] [--private]~%")
  (format stream "      Initialize a registry directory, Ed25519 signing key, admin token, and config.sexp~%~%")
  (format stream "  hash-token [TOKEN]~%")
  (format stream "      Hash TOKEN (or generate a fresh 256-bit token) into a SHA-256 hex digest~%~%")
  (format stream "  gc --config PATH [--keep N] [--grace SECONDS] [--dry-run]~%")
  (format stream "      Run mark-and-sweep garbage collection over unreferenced blobs~%~%")
  (format stream "  mcp (--config PATH | --url URL [--ca-cert PATH] [--token-file PATH])~%")
  (format stream "      Run stdio JSON-RPC 2.0 MCP server exposing Herbarium tools~%~%")
  (format stream "  -h, --help      Show this help message~%")
  (format stream "  --version       Show version information~%")
  (finish-output stream))

(defun parse-cli-args (argv)
  (when (null argv)
    (return-from parse-cli-args (list :command :help)))
  (let ((cmd (first argv))
        (tail (rest argv)))
    (cond
      ((or (string= cmd "-h") (string= cmd "--help"))
       (list :command :help))
      ((string= cmd "--version")
       (list :command :version))
      ((string= cmd "hash-token")
       (if (> (length tail) 1)
           (list :command :error :error "Usage: herbariumd hash-token [TOKEN]")
           (list :command :hash-token :token (first tail))))
      ((string= cmd "serve")
       (let ((cfg nil) (bind nil) (port nil))
         (flet ((need (f)
                  (unless tail (return-from parse-cli-args
                                 (list :command :error :error (format nil "Missing value after ~A" f))))
                  (pop tail)))
           (loop while tail do
             (let ((tok (pop tail)))
               (cond
                 ((or (string= tok "-h") (string= tok "--help"))
                  (return-from parse-cli-args (list :command :help)))
                 ((or (string= tok "-c") (string= tok "--config")) (setf cfg (need tok)))
                 ((string= tok "--bind") (setf bind (need tok)))
                 ((string= tok "--port")
                  (let ((raw (need tok)))
                    (handler-case (setf port (parse-integer raw :junk-allowed nil))
                      (error () (return-from parse-cli-args
                                  (list :command :error :error (format nil "Invalid --port ~S" raw)))))))
                 (t (return-from parse-cli-args
                      (list :command :error :error (format nil "Unknown serve option ~S" tok))))))))
         (unless cfg
           (return-from parse-cli-args (list :command :error :error "serve requires --config PATH")))
         (list :command :serve :config cfg :bind bind :port port)))
      ((string= cmd "init")
       (let ((root nil) (cfg-out nil) (registry "lan") (bind "0.0.0.0")
             (port 8740) (signing-key nil) (public-read t))
         (flet ((need (f)
                  (unless tail (return-from parse-cli-args
                                 (list :command :error :error (format nil "Missing value after ~A" f))))
                  (pop tail)))
           (loop while tail do
             (let ((tok (pop tail)))
               (cond
                 ((or (string= tok "-h") (string= tok "--help"))
                  (return-from parse-cli-args (list :command :help)))
                 ((string= tok "--root") (setf root (need tok)))
                 ((string= tok "--config-out") (setf cfg-out (need tok)))
                 ((string= tok "--registry") (setf registry (need tok)))
                 ((string= tok "--bind") (setf bind (need tok)))
                 ((string= tok "--port")
                  (let ((raw (need tok)))
                    (handler-case (setf port (parse-integer raw :junk-allowed nil))
                      (error () (return-from parse-cli-args
                                  (list :command :error :error (format nil "Invalid --port ~S" raw)))))))
                 ((string= tok "--signing-key") (setf signing-key (need tok)))
                 ((string= tok "--private") (setf public-read nil))
                 (t (return-from parse-cli-args
                      (list :command :error :error (format nil "Unknown init option ~S" tok))))))))
         (unless root
           (return-from parse-cli-args (list :command :error :error "init requires --root DIR")))
         (list :command :init
               :root (string-right-trim "/" root)
               :config-out (or cfg-out (format nil "~A/herbarium.sexp" (string-right-trim "/" root)))
               :registry registry
               :bind bind
               :port port
               :signing-key signing-key
               :public-read public-read)))
      ((string= cmd "gc")
       (let ((cfg nil) (keep nil) (grace 300) (dry-run nil))
         (flet ((need (f)
                  (unless tail (return-from parse-cli-args
                                 (list :command :error :error (format nil "Missing value after ~A" f))))
                  (pop tail)))
           (loop while tail do
             (let ((tok (pop tail)))
               (cond
                 ((or (string= tok "-h") (string= tok "--help"))
                  (return-from parse-cli-args (list :command :help)))
                 ((or (string= tok "-c") (string= tok "--config")) (setf cfg (need tok)))
                 ((string= tok "--keep")
                  (let ((raw (need tok)))
                    (handler-case (setf keep (parse-integer raw :junk-allowed nil))
                      (error () (return-from parse-cli-args
                                  (list :command :error :error (format nil "Invalid --keep ~S" raw)))))))
                 ((string= tok "--grace")
                  (let ((raw (need tok)))
                    (handler-case (setf grace (parse-integer raw :junk-allowed nil))
                      (error () (return-from parse-cli-args
                                  (list :command :error :error (format nil "Invalid --grace ~S" raw)))))))
                 ((string= tok "--dry-run") (setf dry-run t))
                 (t (return-from parse-cli-args
                      (list :command :error :error (format nil "Unknown gc option ~S" tok))))))))
         (unless cfg
           (return-from parse-cli-args (list :command :error :error "gc requires --config PATH")))
         (list :command :gc :config cfg :keep keep :grace grace :dry-run dry-run)))
      ((string= cmd "mcp")
       (let ((cfg nil) (url nil) (ca nil) (tok nil))
         (flet ((need (f)
                  (unless tail (return-from parse-cli-args
                                 (list :command :error :error (format nil "Missing value after ~A" f))))
                  (pop tail)))
           (loop while tail do
             (let ((tok-arg (pop tail)))
               (cond
                 ((or (string= tok-arg "-h") (string= tok-arg "--help"))
                  (return-from parse-cli-args (list :command :help)))
                 ((or (string= tok-arg "-c") (string= tok-arg "--config")) (setf cfg (need tok-arg)))
                 ((string= tok-arg "--url") (setf url (need tok-arg)))
                 ((string= tok-arg "--ca-cert") (setf ca (need tok-arg)))
                 ((string= tok-arg "--token-file") (setf tok (need tok-arg)))
                 (t (return-from parse-cli-args
                      (list :command :error :error (format nil "Unknown mcp option ~S" tok-arg))))))))
         (unless (or cfg url)
           (return-from parse-cli-args
             (list :command :error :error "mcp requires --config PATH or --url URL")))
         (list :command :mcp :config cfg :url url :ca-cert ca :token-file tok)))
      (t
       (list :command :error :error (format nil "Unknown command ~S" cmd))))))

(defun %server-from-config (cfg &key bind-override port-override)
  (let* ((store (make-fs-herbarium-store
                 :registry-name (getf cfg :registry)
                 :root-dir (getf cfg :root-dir)
                 :signing-key-path (getf cfg :signing-key)))
         (auth (make-sexp-token-auth
                :public-read-p (getf cfg :public-read)
                :tokens (getf cfg :tokens))))
    (make-herbarium-server
     :host (or bind-override (getf cfg :bind))
     :port (or port-override (getf cfg :port))
     :store store
     :auth auth
     :max-blob-bytes (getf cfg :max-blob-bytes))))

(defun %run-init-command (opts)
  (let* ((root (getf opts :root))
         (cfg-out (getf opts :config-out))
         (key-path (or (getf opts :signing-key) (format nil "~A/signing_ed25519" root)))
         (pub-path (format nil "~A.pub" key-path))
         (raw-token (generate-random-token :bytes 32))
         (token-hash (hash-bearer-token raw-token)))
    (%ensure-dir root #o755)
    (%ensure-dir (format nil "~A/blobs" root) #o755)
    (unless (%file-p key-path)
      (%run-program "ssh-keygen"
                    (list "-q" "-t" "ed25519" "-N" ""
                          "-C" (format nil "herbarium@~A" (getf opts :registry))
                          "-f" key-path)
                    :check t)
      (sb-posix:chmod key-path #o600))
    (let ((cfg (validate-server-config
                (list :version 1
                      :registry (getf opts :registry)
                      :bind (getf opts :bind)
                      :port (getf opts :port)
                      :root-dir root
                      :signing-key key-path
                      :public-read (getf opts :public-read)
                      :tokens (list (list :name "admin"
                                          :sha256 token-hash
                                          :roles '(:admin)
                                          :channels '("*")
                                          :enabled t))))))
      (%write-text-atomic cfg-out (render-pure-sexp cfg :pretty t) :mode #o600)
      (format t "Initialized Herbarium registry at ~A~%" root)
      (format t "  Config:      ~A (0600)~%" cfg-out)
      (format t "  Signing key: ~A~%" key-path)
      (when (%file-p pub-path)
        (format t "  Public key:  ~A~%" (%trim (%read-text-file pub-path))))
      (format t "  Admin token: ~A  (save this — only its SHA-256 hash is stored!)~%" raw-token)
      (finish-output))))

(defun herbariumd-cli-main ()
  "Executable toplevel for build/herbariumd."
  (sb-ext:disable-debugger)
  (let* ((opts (parse-cli-args (rest sb-ext:*posix-argv*)))
         (cmd (getf opts :command)))
    (handler-case
        (case cmd
          (:help
           (%cli-usage *standard-output*)
           (sb-ext:exit :code 0))
          (:version
           (format t "herbariumd ~A (SBCL ~A)~%" *herbarium-version* (lisp-implementation-version))
           (finish-output)
           (sb-ext:exit :code 0))
          (:error
           (format *error-output* "herbariumd: ~A~%Run 'herbariumd --help' for usage.~%"
                   (getf opts :error))
           (finish-output *error-output*)
           (sb-ext:exit :code 2))
          (:hash-token
           (let* ((tok (or (getf opts :token) (generate-random-token :bytes 32)))
                  (digest (hash-bearer-token tok)))
             (unless (getf opts :token)
               (format t "token:  ~A~%" tok))
             (format t "sha256: ~A~%" digest)
             (finish-output)
             (sb-ext:exit :code 0)))
          (:init
           (%run-init-command opts)
           (sb-ext:exit :code 0))
          (:gc
           (let* ((cfg (read-server-config (getf opts :config)))
                  (store (make-fs-herbarium-store
                          :registry-name (getf cfg :registry)
                          :root-dir (getf cfg :root-dir)
                          :signing-key-path (getf cfg :signing-key)))
                  (res (store-gc-blobs store
                                       :keep-per-channel (getf opts :keep)
                                       :grace-seconds (getf opts :grace)
                                       :dry-run (getf opts :dry-run))))
             (write-string (render-pure-sexp res :pretty t))
             (finish-output)
             (sb-ext:exit :code 0)))
          (:mcp
           (let ((backend
                   (if (getf opts :config)
                       (let ((cfg (read-server-config (getf opts :config))))
                         (list :store (make-fs-herbarium-store
                                       :registry-name (getf cfg :registry)
                                       :root-dir (getf cfg :root-dir)
                                       :signing-key-path (getf cfg :signing-key))))
                       (list :url (getf opts :url)
                             :ca-cert (getf opts :ca-cert)
                             :token-file (getf opts :token-file)))))
             (run-mcp-stdio-server backend)
             (sb-ext:exit :code 0)))
          (:serve
           (let* ((cfg (read-server-config (getf opts :config)))
                  (server (%server-from-config cfg
                                               :bind-override (getf opts :bind)
                                               :port-override (getf opts :port))))
             (run-herbarium-server server)
             (sb-ext:exit :code 0))))
      (error (e)
        (format *error-output* "herbariumd: ~A~%" e)
        (finish-output *error-output*)
        (sb-ext:exit :code 1)))))
