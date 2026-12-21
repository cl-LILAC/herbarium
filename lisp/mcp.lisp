(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Native Stdio MCP Server (JSON-RPC 2.0, zero external dependencies)
;;;
;;; Satisfies the services-mcp convention: exposes Herbarium health, channel
;;; listing, generation browsing, promotion, and dry-run/live GC over stdio
;;; MCP either directly against a local store (`--config`) or remotely over
;;; HTTP(S) (`--url`, `--ca-cert`, `--token-file`).
;;; ---------------------------------------------------------------------------

;;; --- Minimal strict JSON encoder & parser (pure Common Lisp) ---

(defun %json-escape-string (s stream)
  (write-char #\" stream)
  (loop for ch across s do
    (case ch
      (#\" (write-string "\\\"" stream))
      (#\\ (write-string "\\\\" stream))
      (#\Backspace (write-string "\\b" stream))
      (#\Page (write-string "\\f" stream))
      (#\Newline (write-string "\\n" stream))
      (#\Return (write-string "\\r" stream))
      (#\Tab (write-string "\\t" stream))
      (otherwise
       (let ((code (char-code ch)))
         (if (< code 32)
             (format stream "\\u~4,'0x" code)
             (write-char ch stream))))))
  (write-char #\" stream))

(defun %json-encode-to-stream (obj stream)
  (cond
    ((eq obj :null) (write-string "null" stream))
    ((eq obj :false) (write-string "false" stream))
    ((eq obj t) (write-string "true" stream))
    ((null obj) (write-string "[]" stream))
    ((stringp obj) (%json-escape-string obj stream))
    ((integerp obj) (princ obj stream))
    ((floatp obj) (format stream "~F" obj))
    ((keywordp obj) (%json-escape-string (string-downcase (symbol-name obj)) stream))
    ((symbolp obj) (%json-escape-string (string-downcase (symbol-name obj)) stream))
    ((hash-table-p obj)
     (write-char #\{ stream)
     (let ((first t))
       (maphash (lambda (k v)
                  (unless first (write-char #\, stream))
                  (setf first nil)
                  (%json-escape-string (if (stringp k) k (string-downcase (symbol-name k))) stream)
                  (write-char #\: stream)
                  (%json-encode-to-stream v stream))
                obj))
     (write-char #\} stream))
    ((and (consp obj) (eq (car obj) :obj))
     (write-char #\{ stream)
     (let ((first t))
       (loop for (k v) on (cdr obj) by #'cddr do
         (unless first (write-char #\, stream))
         (setf first nil)
         (%json-escape-string (if (stringp k) k (string-downcase (symbol-name k))) stream)
         (write-char #\: stream)
         (%json-encode-to-stream v stream)))
     (write-char #\} stream))
    ((and (consp obj) (eq (car obj) :arr))
     (write-char #\[ stream)
     (let ((first t))
       (dolist (el (cdr obj))
         (unless first (write-char #\, stream))
         (setf first nil)
         (%json-encode-to-stream el stream)))
     (write-char #\] stream))
    ((vectorp obj)
     (write-char #\[ stream)
     (loop for i from 0 below (length obj) do
       (when (plusp i) (write-char #\, stream))
       (%json-encode-to-stream (aref obj i) stream))
     (write-char #\] stream))
    ((consp obj)
     (write-char #\[ stream)
     (let ((first t))
       (dolist (el obj)
         (unless first (write-char #\, stream))
         (setf first nil)
         (%json-encode-to-stream el stream)))
     (write-char #\] stream))
    (t (%json-escape-string (princ-to-string obj) stream))))

(defun json-encode-string (obj)
  (with-output-to-string (s)
    (%json-encode-to-stream obj s)))

(defun %json-ws-p (ch)
  (or (char= ch #\Space) (char= ch #\Tab) (char= ch #\Newline) (char= ch #\Return)))

(defun json-parse-string (text)
  "Parse a JSON value into CL objects (objects -> string-keyed hash-tables, arrays -> lists,
booleans -> T / :FALSE, null -> :NULL)."
  (let ((len (length text))
        (pos 0))
    (labels ((skip-ws ()
               (loop while (and (< pos len) (%json-ws-p (char text pos)))
                     do (incf pos)))
             (peek () (when (< pos len) (char text pos)))
             (next () (prog1 (char text pos) (incf pos)))
             (expect (ch)
               (unless (and (< pos len) (char= (char text pos) ch))
                 (%herr 400 :invalid-json "Expected ~S at position ~D" ch pos))
               (incf pos))
             (parse-str ()
               (expect #\")
               (with-output-to-string (out)
                 (loop
                   (when (>= pos len) (%herr 400 :invalid-json "Unterminated JSON string"))
                   (let ((ch (next)))
                     (cond
                       ((char= ch #\") (return))
                       ((char= ch #\\)
                        (when (>= pos len) (%herr 400 :invalid-json "Unterminated escape"))
                        (let ((esc (next)))
                          (case esc
                            (#\" (write-char #\" out))
                            (#\\ (write-char #\\ out))
                            (#\/ (write-char #\/ out))
                            (#\b (write-char #\Backspace out))
                            (#\f (write-char #\Page out))
                            (#\n (write-char #\Newline out))
                            (#\r (write-char #\Return out))
                            (#\t (write-char #\Tab out))
                            (#\u
                             (when (> (+ pos 4) len) (%herr 400 :invalid-json "Short \\u escape"))
                             (let ((code (parse-integer (subseq text pos (+ pos 4)) :radix 16)))
                               (incf pos 4)
                               (write-char (code-char code) out)))
                            (otherwise (%herr 400 :invalid-json "Unknown escape \\~C" esc)))))
                       (t (write-char ch out)))))))
             (parse-num ()
               (let ((start pos))
                 (when (and (< pos len) (char= (char text pos) #\-)) (incf pos))
                 (loop while (and (< pos len) (digit-char-p (char text pos))) do (incf pos))
                 (let ((is-float nil))
                   (when (and (< pos len) (char= (char text pos) #\.))
                     (setf is-float t)
                     (incf pos)
                     (loop while (and (< pos len) (digit-char-p (char text pos))) do (incf pos)))
                   (when (and (< pos len) (find (char text pos) "eE"))
                     (setf is-float t)
                     (incf pos)
                     (when (and (< pos len) (find (char text pos) "+-")) (incf pos))
                     (loop while (and (< pos len) (digit-char-p (char text pos))) do (incf pos)))
                   (let ((raw (subseq text start pos)))
                     (if is-float
                         (let ((*read-eval* nil)) (read-from-string raw))
                         (parse-integer raw))))))
             (parse-arr ()
               (expect #\[)
               (skip-ws)
               (if (eql (peek) #\])
                   (progn (incf pos) nil)
                   (let ((items nil))
                     (loop
                       (push (parse-val) items)
                       (skip-ws)
                       (let ((ch (peek)))
                         (cond
                           ((eql ch #\,) (incf pos) (skip-ws))
                           ((eql ch #\]) (incf pos) (return (nreverse items)))
                           (t (%herr 400 :invalid-json "Expected ',' or ']' at ~D" pos))))))))
             (parse-obj ()
               (expect #\{)
               (skip-ws)
               (let ((ht (make-hash-table :test #'equal)))
                 (if (eql (peek) #\})
                     (progn (incf pos) ht)
                     (loop
                       (skip-ws)
                       (let ((k (parse-str)))
                         (skip-ws)
                         (expect #\:)
                         (setf (gethash k ht) (parse-val))
                         (skip-ws)
                         (let ((ch (peek)))
                           (cond
                             ((eql ch #\,) (incf pos))
                             ((eql ch #\}) (incf pos) (return ht))
                             (t (%herr 400 :invalid-json "Expected ',' or '}' at ~D" pos)))))))))
             (parse-val ()
               (skip-ws)
               (let ((ch (peek)))
                 (cond
                   ((null ch) (%herr 400 :invalid-json "Unexpected EOF"))
                   ((char= ch #\{) (parse-obj))
                   ((char= ch #\[) (parse-arr))
                   ((char= ch #\") (parse-str))
                   ((or (char= ch #\-) (digit-char-p ch)) (parse-num))
                   ((and (<= (+ pos 4) len) (string= text "true" :start1 pos :end1 (+ pos 4)))
                    (incf pos 4) t)
                   ((and (<= (+ pos 5) len) (string= text "false" :start1 pos :end1 (+ pos 5)))
                    (incf pos 5) :false)
                   ((and (<= (+ pos 4) len) (string= text "null" :start1 pos :end1 (+ pos 4)))
                    (incf pos 4) :null)
                   (t (%herr 400 :invalid-json "Unexpected char ~S at ~D" ch pos))))))
      (let ((val (parse-val)))
        (skip-ws)
        (unless (= pos len)
          (%herr 400 :invalid-json "Trailing garbage after JSON at ~D" pos))
        val))))

;;; --- Remote HTTP(S) helper for MCP remote mode ---

(defun %mcp-remote-curl (url &key method body ca-cert token-file)
  (let* ((tmp-dir (%make-temp-dir "herbarium-mcp"))
         (cfg-file (format nil "~A/curl.cfg" tmp-dir))
         (body-file (format nil "~A/body.sexp" tmp-dir))
         (extra nil))
    (unwind-protect
         (progn
           (when ca-cert
             (setf extra (append extra (list "--cacert" ca-cert))))
           (when (and token-file (%file-p token-file))
             (let ((tok (%trim (%read-text-file token-file))))
               (when (plusp (length tok))
                 (%write-text-atomic cfg-file
                                     (format nil "header = \"Authorization: Bearer ~A\"~%" tok)
                                     :mode #o600)
                 (setf extra (append extra (list "-K" cfg-file))))))
           (when method
             (setf extra (append extra (list "-X" method))))
           (when body
             (%write-text-atomic body-file body :mode #o600)
             (setf extra (append extra (list "-H" "Content-Type: application/x-sexp"
                                             "--data-binary" (format nil "@~A" body-file)))))
           (multiple-value-bind (rc out err)
               (%run-program "curl"
                             (append extra (list "-sSL" "-w" "\\n__HTTP_STATUS__%{http_code}" "--" url))
                             :check nil)
             (unless (zerop rc)
               (%herr 502 :remote-error "Remote Herbarium request failed (~A): ~A" url (%trim err)))
             (let* ((marker (search "__HTTP_STATUS__" out :from-end t))
                    (status (if marker
                                (ignore-errors
                                  (parse-integer (%trim (subseq out (+ marker 15)))))
                                0))
                    (resp-body (if marker
                                   (subseq out 0 (max 0 (1- marker)))
                                   out)))
               (when (or (null status) (< status 200) (>= status 300))
                 (let* ((parsed (ignore-errors (read-pure-sexp-string resp-body)))
                        (err-info (and (listp parsed) (getf parsed :error)))
                        (err-code (or (and (listp err-info) (getf err-info :code)) :remote-error))
                        (err-msg (or (and (listp err-info) (getf err-info :message))
                                     (%trim resp-body))))
                   (%herr (or status 502) err-code "~A" err-msg)))
               resp-body)))
      (%remove-tree tmp-dir))))

(defun %mcp-json-obj->plist (obj)
  "Convert a JSON hash-table (from json-parse-string) into a keyword plist for pure-data S-exp payloads."
  (when (hash-table-p obj)
    (let ((plist nil))
      (maphash (lambda (k v)
                 (let ((kw (intern (string-upcase (substitute #\- #\_ k)) :keyword))
                       (val (cond
                              ((eq v :false) nil)
                              ((eq v :null) nil)
                              ((hash-table-p v) (%mcp-json-obj->plist v))
                              ((listp v)
                               (mapcar (lambda (el)
                                         (if (hash-table-p el) (%mcp-json-obj->plist el) el))
                                       v))
                              (t v))))
                   (setf plist (append plist (list kw val)))))
               obj)
      plist)))

;;; --- MCP Tool Schema & Dispatch ---

(defun %mcp-tools-list ()
  (list
   (list :obj
         "name" "herbarium_health"
         "description" "Return Herbarium registry health, channel count, blob count, and total storage bytes."
         "inputSchema" (list :obj "type" "object" "properties" (list :obj) "additionalProperties" :false))
   (list :obj
         "name" "herbarium_list_channels"
         "description" "List all generation channels in Herbarium with slot, architecture, latest ID, and entry counts."
         "inputSchema" (list :obj "type" "object" "properties" (list :obj) "additionalProperties" :false))
   (list :obj
         "name" "herbarium_list_generations"
         "description" "List published generations in Herbarium, optionally filtered by channel, slot, or arch."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "channel" (list :obj "type" "string" "description" "Filter by channel name (e.g. desktop/x86_64)")
                                                "slot" (list :obj "type" "string" "description" "Filter by slot (e.g. desktop)")
                                                "arch" (list :obj "type" "string" "description" "Filter by arch (x86_64, aarch64, i686)"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_promote"
         "description" "Promote a generation entry from one channel to another (e.g. staging to stable) and re-sign index.sexp."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "from_channel" "to_channel")
                             "properties" (list :obj
                                                "from_channel" (list :obj "type" "string")
                                                "to_channel" (list :obj "type" "string")
                                                "id" (list :obj "type" "string" "description" "Generation ID (defaults to source channel latest)")
                                                "set_latest" (list :obj "type" "boolean" "default" t))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_gc"
         "description" "Run mark-and-sweep garbage collection over unreferenced blobs (defaults to dry_run: true)."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "keep_per_channel" (list :obj "type" "integer")
                                                "grace_seconds" (list :obj "type" "integer" "default" 300)
                                                "dry_run" (list :obj "type" "boolean" "default" t))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_list_packages"
         "description" "List published Tier 2 live packages in packages-index.sexp, optionally filtered by channel (e.g. pkg/epoch)."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "channel" (list :obj "type" "string" "description" "Optional package channel filter (e.g. pkg/epoch)"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_lease_list"
         "description" "List active channel/resource publish leases in Herbarium."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "resource" (list :obj "type" "string" "description" "Optional channel/resource filter (e.g. pkg/epoch)"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_lease_acquire"
         "description" "Acquire a TTL publish lease on a channel/resource (e.g. pkg/epoch). Optionally pre-validates claim_id against published versions and fences publishes."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "resource" "holder")
                             "properties" (list :obj
                                                "resource" (list :obj "type" "string" "description" "Channel or resource to lock (e.g. pkg/epoch, desktop/x86_64)")
                                                "holder" (list :obj "type" "string" "description" "Agent or operator identifier")
                                                "scope" (list :obj "type" "string" "description" "Short reason for holding the lease")
                                                "ttl_seconds" (list :obj "type" "integer" "default" 900)
                                                "claim_id" (list :obj "type" "string" "description" "Optional version/id to reserve (fails 409 if already published)"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_lease_renew"
         "description" "Renew an active channel lease or :building release train lease by lease_id."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "lease_id")
                             "properties" (list :obj
                                                "lease_id" (list :obj "type" "string")
                                                "ttl_seconds" (list :obj "type" "integer"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_lease_release"
         "description" "Release an active channel lease by lease_id (or by resource with admin force: true)."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "lease_id" (list :obj "type" "string")
                                                "resource" (list :obj "type" "string")
                                                "force" (list :obj "type" "boolean" "default" :false))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_train_status"
         "description" "Inspect the Tier 1 release train accumulator: open staged changes, next authoritative generation ID, active building/awaiting-approval release, and recent history."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "slot" (list :obj "type" "string" "description" "Optional slot filter (desktop, host)"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_train_stage"
         "description" "Stage a merged repo commit into the open Tier 1 release accumulator batch instead of immediately spawning a competing lilac-release build."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "repo" "commit" "summary")
                             "properties" (list :obj
                                                "slot" (list :obj "type" "string" "default" "desktop")
                                                "repo" (list :obj "type" "string" "description" "Repository slug (e.g. generix, lilac-os, generix-handbook)")
                                                "commit" (list :obj "type" "string" "description" "Merged git commit SHA")
                                                "summary" (list :obj "type" "string" "description" "Concise changelog line")
                                                "agent" (list :obj "type" "string" "description" "Agent or operator staging the change")
                                                "handbook_commit" (list :obj "type" "string" "description" "Optional paired generix-handbook commit SHA")
                                                "requires_host_p" (list :obj "type" "boolean" "default" :false)
                                                "retires_apps" (list :obj "type" "array" "items" (list :obj "type" "string")))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_train_claim"
         "description" "Atomically claim the open Tier 1 batch, mint the authoritative next generation ID (e.g. gen-017), acquire the builder fencing lease, and open a fresh batch for incoming merges."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "holder")
                             "properties" (list :obj
                                                "slot" (list :obj "type" "string" "default" "desktop")
                                                "holder" (list :obj "type" "string" "description" "Release builder agent or operator identifier")
                                                "ttl_seconds" (list :obj "type" "integer" "default" 1800)
                                                "pins" (list :obj "type" "object" "description" "Optional map of pinned repo SHAs")
                                                "allow_empty" (list :obj "type" "boolean" "default" :false)
                                                "id_prefix" (list :obj "type" "string" "description" "Optional ID prefix override (default gen/host)"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_train_ready"
         "description" "Transition a claimed release from :building to :awaiting-approval with built artifact SHA-256s (protected from GC) and verification notes."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "lease_id")
                             "properties" (list :obj
                                                "slot" (list :obj "type" "string" "default" "desktop")
                                                "lease_id" (list :obj "type" "string")
                                                "pins" (list :obj "type" "object")
                                                "artifacts" (list :obj "type" "array" "items" (list :obj "type" "object"))
                                                "notes" (list :obj "type" "string"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_train_complete"
         "description" "Mark the active release as :published after publishing to Herbarium, freeing the train slot for the next batch."
         "inputSchema" (list :obj
                             "type" "object"
                             "required" (list "lease_id")
                             "properties" (list :obj
                                                "slot" (list :obj "type" "string" "default" "desktop")
                                                "lease_id" (list :obj "type" "string")
                                                "notes" (list :obj "type" "string"))
                             "additionalProperties" :false))
   (list :obj
         "name" "herbarium_train_cancel"
         "description" "Cancel or supersede an active release, optionally requeuing its staged changes back into the open batch (default requeue: true)."
         "inputSchema" (list :obj
                             "type" "object"
                             "properties" (list :obj
                                                "slot" (list :obj "type" "string" "default" "desktop")
                                                "lease_id" (list :obj "type" "string")
                                                "requeue" (list :obj "type" "boolean" "default" t)
                                                "force" (list :obj "type" "boolean" "default" :false)
                                                "reason" (list :obj "type" "string"))
                             "additionalProperties" :false))))

(defun %mcp-arg (args key &optional default)
  (if (hash-table-p args)
      (multiple-value-bind (val found) (gethash key args)
        (if (and found (not (eq val :null))) val default))
      default))

(defun %mcp-bool-arg (args key default)
  (let ((v (%mcp-arg args key :%unset%)))
    (cond
      ((eq v :%unset%) default)
      ((eq v :false) nil)
      ((eq v t) t)
      (t default))))

(defun %mcp-call-tool (backend name args)
  "Execute MCP tool NAME against BACKEND (:store local-store OR :url remote-url).
Returns pure-data S-exp result."
  (let ((store (getf backend :store))
        (base-url (when (getf backend :url) (string-right-trim "/" (getf backend :url))))
        (ca-cert (getf backend :ca-cert))
        (token-file (getf backend :token-file)))
    (cond
      ((string= name "herbarium_health")
       (if store
           (store-stats store)
           (read-pure-sexp-string
            (%mcp-remote-curl (format nil "~A/v1/health" base-url)
                              :ca-cert ca-cert :token-file token-file))))

      ((string= name "herbarium_list_channels")
       (if store
           (store-list-channels store)
           (read-pure-sexp-string
            (%mcp-remote-curl (format nil "~A/v1/channels" base-url)
                              :ca-cert ca-cert :token-file token-file))))

      ((string= name "herbarium_list_generations")
       (let* ((idx-text (if store
                            (store-read-index store)
                            (%mcp-remote-curl (format nil "~A/index.sexp" base-url)
                                              :ca-cert ca-cert :token-file token-file)))
              (index (if idx-text (validate-registry-index (read-pure-sexp-string idx-text)) nil))
              (f-ch (%mcp-arg args "channel"))
              (f-slot (when (%mcp-arg args "slot")
                        (intern (string-upcase (%mcp-arg args "slot")) :keyword)))
              (f-arch (when (%mcp-arg args "arch")
                        (intern (string-upcase (%mcp-arg args "arch")) :keyword)))
              (rows nil))
         (when index
           (dolist (ch (getf index :channels))
             (when (and (or (null f-ch) (string= f-ch (getf ch :name)))
                        (or (null f-slot) (eq f-slot (getf ch :slot)))
                        (or (null f-arch) (eq f-arch (getf ch :arch))))
               (dolist (e (getf ch :entries))
                 (push (list :channel (getf ch :name)
                             :slot (getf ch :slot)
                             :arch (getf ch :arch)
                             :id (getf e :id)
                             :latest-p (and (getf ch :latest) (string= (getf ch :latest) (getf e :id)))
                             :size-bytes (getf e :size-bytes)
                             :sha256 (getf e :sha256)
                             :description (getf e :description)
                             :abi-requires (getf e :abi-requires)
                             :world (%entry-world e)
                             :git (getf e :git))
                       rows)))))
         (list :ok t :count (length rows) :generations (nreverse rows))))

      ((string= name "herbarium_promote")
       (let ((from-ch (%mcp-arg args "from_channel"))
             (to-ch (%mcp-arg args "to_channel"))
             (gen-id (%mcp-arg args "id"))
             (set-latest (%mcp-bool-arg args "set_latest" t)))
         (unless (and (stringp from-ch) (stringp to-ch))
           (%herr 400 :invalid-args "herbarium_promote requires from_channel and to_channel"))
         (if store
             (store-promote-entry store :from-channel from-ch :to-channel to-ch
                                        :id gen-id :set-latest set-latest)
             (read-pure-sexp-string
              (%mcp-remote-curl (format nil "~A/v1/promote" base-url)
                                :method "POST"
                                :body (render-pure-sexp
                                       (append (list :from-channel from-ch
                                                     :to-channel to-ch
                                                     :set-latest set-latest)
                                               (when gen-id (list :id gen-id)))
                                       :pretty nil)
                                :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_gc")
       (let ((keep (%mcp-arg args "keep_per_channel"))
             (grace (%mcp-arg args "grace_seconds" 300))
             (dry-run (%mcp-bool-arg args "dry_run" t)))
         (if store
             (store-gc-blobs store :keep-per-channel keep :grace-seconds grace :dry-run dry-run)
             (read-pure-sexp-string
              (%mcp-remote-curl (format nil "~A/v1/gc" base-url)
                                :method "POST"
                                :body (render-pure-sexp
                                       (append (list :grace-seconds grace :dry-run dry-run)
                                               (when keep (list :keep-per-channel keep)))
                                       :pretty nil)
                                :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_list_packages")
       (let* ((idx-text (if store
                            (store-read-packages-index store)
                            (handler-case
                                (%mcp-remote-curl (format nil "~A/v1/packages/index.sexp" base-url)
                                                  :ca-cert ca-cert :token-file token-file)
                              (herbarium-error (e)
                                (if (= (herbarium-error-status e) 404) nil (error e))))))
              (index (if idx-text
                         (validate-registry-index (read-pure-sexp-string idx-text)
                                                  :allowed-arches *package-allowed-arches*)
                         nil))
              (f-ch (%mcp-arg args "channel"))
              (rows nil))
         (when index
           (dolist (ch (getf index :channels))
             (when (or (null f-ch) (string= f-ch (getf ch :name)))
               (dolist (e (getf ch :entries))
                 (push (list :channel (getf ch :name)
                             :slot (getf ch :slot)
                             :arch (getf ch :arch)
                             :id (getf e :id)
                             :latest-p (and (getf ch :latest) (string= (getf ch :latest) (getf e :id)))
                             :size-bytes (getf e :size-bytes)
                             :sha256 (getf e :sha256)
                             :description (getf e :description)
                             :git (getf e :git))
                       rows)))))
         (list :ok t :count (length rows) :packages (nreverse rows))))

      ((string= name "herbarium_lease_list")
       (let ((res-filter (%mcp-arg args "resource")))
         (if store
             (store-list-leases store :resource res-filter)
             (let* ((all (read-pure-sexp-string
                          (%mcp-remote-curl (format nil "~A/v1/leases" base-url)
                                            :ca-cert ca-cert :token-file token-file)))
                    (leases (if res-filter
                                (remove-if-not (lambda (l) (string= res-filter (getf l :resource)))
                                               (getf all :leases))
                                (getf all :leases))))
               (list :ok t :registry (getf all :registry) :now (getf all :now)
                     :count (length leases) :leases leases)))))

      ((string= name "herbarium_lease_acquire")
       (let ((resource (%mcp-arg args "resource"))
             (holder (%mcp-arg args "holder"))
             (scope (%mcp-arg args "scope" ""))
             (ttl (%mcp-arg args "ttl_seconds"))
             (claim-id (%mcp-arg args "claim_id")))
         (unless (and (stringp resource) (stringp holder))
           (%herr 400 :invalid-args "herbarium_lease_acquire requires resource and holder"))
         (if store
             (store-acquire-lease store :resource resource :holder holder :scope scope
                                        :ttl-seconds ttl :claim-id claim-id)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/leases/acquire" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (list :resource resource :holder holder :scope scope)
                              (when ttl (list :ttl-seconds ttl))
                              (when claim-id (list :claim-id claim-id)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_lease_renew")
       (let ((lease-id (%mcp-arg args "lease_id"))
             (ttl (%mcp-arg args "ttl_seconds")))
         (unless (stringp lease-id)
           (%herr 400 :invalid-args "herbarium_lease_renew requires lease_id"))
         (if store
             (store-renew-lease store :lease-id lease-id :ttl-seconds ttl)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/leases/renew" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (list :lease-id lease-id)
                              (when ttl (list :ttl-seconds ttl)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_lease_release")
       (let ((lease-id (%mcp-arg args "lease_id"))
             (resource (%mcp-arg args "resource"))
             (force (%mcp-bool-arg args "force" nil)))
         (if store
             (store-release-lease store :lease-id lease-id :resource resource :force force)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/leases/release" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (when lease-id (list :lease-id lease-id))
                              (when resource (list :resource resource))
                              (when force (list :force t)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_train_status")
       (let ((slot (when (%mcp-arg args "slot") (%normalize-slot (%mcp-arg args "slot")))))
         (if store
             (store-train-status store :slot slot)
             (let* ((all (read-pure-sexp-string
                          (%mcp-remote-curl (format nil "~A/v1/train" base-url)
                                            :ca-cert ca-cert :token-file token-file)))
                    (trains (if slot
                                (remove-if-not (lambda (tr) (eq slot (getf tr :slot)))
                                               (getf all :trains))
                                (getf all :trains))))
               (list :ok t :registry (getf all :registry) :now (getf all :now) :trains trains)))))

      ((string= name "herbarium_train_stage")
       (let ((slot (%normalize-slot (%mcp-arg args "slot" "desktop")))
             (repo (%mcp-arg args "repo"))
             (commit (%mcp-arg args "commit"))
             (summary (%mcp-arg args "summary"))
             (agent (%mcp-arg args "agent" ""))
             (handbook-commit (%mcp-arg args "handbook_commit"))
             (requires-host-p (%mcp-bool-arg args "requires_host_p" nil))
             (retires-apps (%mcp-arg args "retires_apps")))
         (unless (and (stringp repo) (stringp commit) (stringp summary))
           (%herr 400 :invalid-args "herbarium_train_stage requires repo, commit, and summary"))
         (if store
             (store-train-stage store
                                :slot slot :repo repo :commit commit :summary summary
                                :agent agent :handbook-commit handbook-commit
                                :requires-host-p requires-host-p :retires-apps retires-apps)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/train/stage" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (list :slot slot :repo repo :commit commit :summary summary :agent agent)
                              (when handbook-commit (list :handbook-commit handbook-commit))
                              (when requires-host-p (list :requires-host-p t))
                              (when retires-apps (list :retires-apps retires-apps)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_train_claim")
       (let ((slot (%normalize-slot (%mcp-arg args "slot" "desktop")))
             (holder (%mcp-arg args "holder"))
             (ttl (%mcp-arg args "ttl_seconds"))
             (pins (%mcp-json-obj->plist (%mcp-arg args "pins")))
             (allow-empty (%mcp-bool-arg args "allow_empty" nil))
             (id-prefix (%mcp-arg args "id_prefix")))
         (unless (stringp holder)
           (%herr 400 :invalid-args "herbarium_train_claim requires holder"))
         (if store
             (store-train-claim store
                                :slot slot :holder holder :ttl-seconds ttl :pins pins
                                :allow-empty allow-empty :id-prefix id-prefix)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/train/claim" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (list :slot slot :holder holder)
                              (when ttl (list :ttl-seconds ttl))
                              (when pins (list :pins pins))
                              (when allow-empty (list :allow-empty t))
                              (when id-prefix (list :id-prefix id-prefix)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_train_ready")
       (let* ((slot (%normalize-slot (%mcp-arg args "slot" "desktop")))
              (lease-id (%mcp-arg args "lease_id"))
              (pins (%mcp-json-obj->plist (%mcp-arg args "pins")))
              (raw-arts (%mcp-arg args "artifacts"))
              (artifacts (when (listp raw-arts)
                           (mapcar (lambda (a)
                                     (if (hash-table-p a) (%mcp-json-obj->plist a) a))
                                   raw-arts)))
              (notes (%mcp-arg args "notes" "")))
         (unless (stringp lease-id)
           (%herr 400 :invalid-args "herbarium_train_ready requires lease_id"))
         (if store
             (store-train-ready store :slot slot :lease-id lease-id :pins pins
                                      :artifacts artifacts :notes notes)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/train/ready" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (list :slot slot :lease-id lease-id :notes notes)
                              (when pins (list :pins pins))
                              (when artifacts (list :artifacts artifacts)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_train_complete")
       (let ((slot (%normalize-slot (%mcp-arg args "slot" "desktop")))
             (lease-id (%mcp-arg args "lease_id"))
             (notes (%mcp-arg args "notes" "")))
         (unless (stringp lease-id)
           (%herr 400 :invalid-args "herbarium_train_complete requires lease_id"))
         (if store
             (store-train-complete store :slot slot :lease-id lease-id :notes notes)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/train/complete" base-url)
               :method "POST"
               :body (render-pure-sexp (list :slot slot :lease-id lease-id :notes notes) :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      ((string= name "herbarium_train_cancel")
       (let ((slot (%normalize-slot (%mcp-arg args "slot" "desktop")))
             (lease-id (%mcp-arg args "lease_id"))
             (requeue (%mcp-bool-arg args "requeue" t))
             (force (%mcp-bool-arg args "force" nil))
             (reason (%mcp-arg args "reason" "")))
         (if store
             (store-train-cancel store :slot slot :lease-id lease-id
                                       :requeue requeue :force force :reason reason)
             (read-pure-sexp-string
              (%mcp-remote-curl
               (format nil "~A/v1/train/cancel" base-url)
               :method "POST"
               :body (render-pure-sexp
                      (append (list :slot slot :requeue requeue :reason reason)
                              (when lease-id (list :lease-id lease-id))
                              (when force (list :force t)))
                      :pretty nil)
               :ca-cert ca-cert :token-file token-file)))))

      (t (%herr 404 :unknown-tool "Unknown MCP tool: ~A" name)))))

(defun mcp-handle-json-line (backend line)
  "Process one JSON-RPC 2.0 request line and return response JSON string, or NIL for notifications."
  (let* ((req (json-parse-string line))
         (id (and (hash-table-p req) (multiple-value-bind (v ok) (gethash "id" req) (if ok v :%none%))))
         (method (and (hash-table-p req) (gethash "method" req)))
         (params (and (hash-table-p req) (gethash "params" req))))
    (flet ((ok-resp (result)
             (unless (eq id :%none%)
               (json-encode-string (list :obj "jsonrpc" "2.0" "id" id "result" result))))
           (err-resp (code msg)
             (unless (eq id :%none%)
               (json-encode-string
                (list :obj "jsonrpc" "2.0" "id" id
                      "error" (list :obj "code" code "message" msg))))))
      (handler-case
          (cond
            ((not (stringp method))
             (err-resp -32600 "Invalid JSON-RPC request: missing method"))
            ((string= method "initialize")
             (ok-resp
              (list :obj
                    "protocolVersion" "2024-11-05"
                    "capabilities" (list :obj "tools" (list :obj))
                    "serverInfo" (list :obj "name" "herbarium" "version" *herbarium-version*))))
            ((or (string= method "notifications/initialized")
                 (string= method "notifications/cancelled"))
             nil)
            ((string= method "ping")
             (ok-resp (list :obj)))
            ((string= method "tools/list")
             (ok-resp (list :obj "tools" (cons :arr (%mcp-tools-list)))))
            ((string= method "tools/call")
             (let* ((tname (and (hash-table-p params) (gethash "name" params)))
                    (targs (and (hash-table-p params) (gethash "arguments" params)))
                    (res (%mcp-call-tool backend tname targs))
                    (text (render-pure-sexp res :pretty t)))
               (ok-resp
                (list :obj
                      "content" (list :arr (list :obj "type" "text" "text" text))
                      "isError" :false))))
            (t
             (err-resp -32601 (format nil "Method not found: ~A" method))))
        (herbarium-error (e)
          (if (string= method "tools/call")
              (ok-resp
               (list :obj
                     "content" (list :arr (list :obj "type" "text"
                                                "text" (princ-to-string e)))
                     "isError" t))
              (err-resp -32000 (princ-to-string e))))
        (error (e)
          (err-resp -32603 (princ-to-string e)))))))

(defun run-mcp-stdio-server (backend &key (input *standard-input*) (output *standard-output*))
  "Run newline-delimited JSON-RPC 2.0 MCP stdio loop until EOF."
  (loop for line = (read-line input nil nil)
        while line
        for trimmed = (%trim line)
        when (plusp (length trimmed)) do
          (let ((resp (handler-case
                          (mcp-handle-json-line backend trimmed)
                        (error (e)
                          (json-encode-string
                           (list :obj "jsonrpc" "2.0" "id" :null
                                 "error" (list :obj "code" -32700 "message" (princ-to-string e))))))))
            (when resp
              (write-string resp output)
              (terpri output)
              (finish-output output)))))
