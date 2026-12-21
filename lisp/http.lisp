(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Pure-SBCL HTTP/1.1 Server (`herbarium-server`)
;;;
;;; Endpoints:
;;;   GET  /v1/health
;;;   GET  /index.sexp
;;;   GET  /index.sexp.sig
;;;   GET  /blobs/<sha256>.tar.zst   (also HEAD; ETag + immutable Cache-Control)
;;;   PUT  /v1/blobs/<sha256>.tar.zst (streams directly to disk, verifies SHA-256)
;;;   POST /v1/publish               (pure-data S-exp body; optional :lease-id)
;;;   POST /v1/packages/publish      (pure-data S-exp body; optional :lease-id)
;;;   POST /v1/promote               (pure-data S-exp body)
;;;   POST /v1/gc                    (pure-data S-exp body)
;;;   GET  /v1/leases                (active channel/resource leases)
;;;   POST /v1/leases/acquire        (acquire TTL lease + optional :claim-id)
;;;   POST /v1/leases/renew          (renew channel or train release lease)
;;;   POST /v1/leases/release        (release lease)
;;;   GET  /v1/train                 (release train accumulator + active releases)
;;;   POST /v1/train/stage           (stage merged repo commit into open batch)
;;;   POST /v1/train/claim           (claim batch + mint authoritative next ID)
;;;   POST /v1/train/ready           (mark active release :awaiting-approval)
;;;   POST /v1/train/complete        (mark active release :published)
;;;   POST /v1/train/cancel          (cancel/supersede active release)
;;; ---------------------------------------------------------------------------

(defparameter *max-header-bytes* 16384)
(defparameter *max-sexp-body-bytes* (* 1024 1024))

(defclass herbarium-server ()
  ((host           :initarg :host           :reader server-host           :initform "127.0.0.1")
   (port           :initarg :port           :accessor server-port         :initform 8740)
   (store          :initarg :store          :reader server-store)
   (auth           :initarg :auth           :reader server-auth)
   (max-blob-bytes :initarg :max-blob-bytes :reader server-max-blob-bytes :initform (* 2 1024 1024 1024))
   (socket         :initform nil            :accessor %server-socket)
   (running-p      :initform nil            :accessor server-running-p)
   (accept-thread  :initform nil            :accessor %server-accept-thread)
   (log-stream     :initarg :log-stream     :reader %server-log-stream    :initform *error-output*)))

(defun make-herbarium-server (&key (host "127.0.0.1") (port 8740) store auth
                                   (max-blob-bytes (* 2 1024 1024 1024))
                                   (log-stream *error-output*))
  (unless store (%herr 500 :invalid-server "make-herbarium-server requires :store"))
  (unless auth (%herr 500 :invalid-server "make-herbarium-server requires :auth"))
  (make-instance 'herbarium-server
                 :host host
                 :port port
                 :store store
                 :auth auth
                 :max-blob-bytes max-blob-bytes
                 :log-stream log-stream))

(defun %parse-ipv4 (host)
  (handler-case
      (sb-bsd-sockets:make-inet-address host)
    (error ()
      (%herr 500 :invalid-bind "Invalid IPv4 bind address: ~S" host))))

(defun %status-reason (code)
  (case code
    (200 "OK")
    (201 "Created")
    (400 "Bad Request")
    (401 "Unauthorized")
    (403 "Forbidden")
    (404 "Not Found")
    (405 "Method Not Allowed")
    (409 "Conflict")
    (411 "Length Required")
    (413 "Payload Too Large")
    (500 "Internal Server Error")
    (t "Error")))

(defun %write-ascii (stream str)
  (let ((bytes (sb-ext:string-to-octets str :external-format :utf-8)))
    (write-sequence bytes stream)))

(defun %send-response (stream status content-type body-octets &key extra-headers (send-body t))
  (let ((len (if body-octets (length body-octets) 0)))
    (%write-ascii stream (format nil "HTTP/1.1 ~D ~A~C~C" status (%status-reason status) #\Return #\Newline))
    (%write-ascii stream (format nil "Content-Type: ~A~C~C" content-type #\Return #\Newline))
    (%write-ascii stream (format nil "Content-Length: ~D~C~C" len #\Return #\Newline))
    (%write-ascii stream (format nil "Connection: close~C~C" #\Return #\Newline))
    (dolist (hdr extra-headers)
      (%write-ascii stream (format nil "~A: ~A~C~C" (car hdr) (cdr hdr) #\Return #\Newline)))
    (%write-ascii stream (format nil "~C~C" #\Return #\Newline))
    (when (and send-body body-octets (plusp len))
      (write-sequence body-octets stream))
    (finish-output stream)))

(defun %send-sexp (stream status form &key extra-headers)
  (let ((octets (sb-ext:string-to-octets (render-pure-sexp form :pretty nil) :external-format :utf-8)))
    (%send-response stream status "application/x-sexp; charset=utf-8" octets
                    :extra-headers extra-headers)))

(defun %send-error (stream status code message)
  (%send-sexp stream status (list :ok nil :error (list :code code :message message))))

(defun %read-http-headers (stream)
  "Read HTTP request line and headers up to CRLFCRLF. Returns (values method path version headers-alist) or NIL on EOF."
  (let ((buf (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
        (seen 0))
    (loop
      (let ((b (read-byte stream nil nil)))
        (when (null b)
          (if (zerop seen)
              (return-from %read-http-headers nil)
              (%herr 400 :bad-request "Truncated HTTP request headers")))
        (incf seen)
        (when (> seen *max-header-bytes*)
          (%herr 413 :headers-too-large "HTTP headers exceed ~D bytes" *max-header-bytes*))
        (vector-push-extend b buf)
        (when (and (>= seen 4)
                   (= (aref buf (- seen 4)) 13)
                   (= (aref buf (- seen 3)) 10)
                   (= (aref buf (- seen 2)) 13)
                   (= (aref buf (- seen 1)) 10))
          (return))))
    (let* ((text (sb-ext:octets-to-string buf :external-format :latin-1))
           (lines nil)
           (pos 0)
           (len (length text)))
      (loop while (< pos len) do
        (let ((crlf (search (coerce '(#\Return #\Newline) 'string) text :start2 pos)))
          (if crlf
              (progn
                (push (subseq text pos crlf) lines)
                (setf pos (+ crlf 2)))
              (progn
                (push (subseq text pos) lines)
                (setf pos len)))))
      (setf lines (nreverse lines))
      (let* ((req-line (first lines))
             (sp1 (and req-line (position #\Space req-line)))
             (sp2 (and sp1 (position #\Space req-line :start (1+ sp1)))))
        (unless (and sp1 sp2)
          (%herr 400 :bad-request "Malformed HTTP request line"))
        (let ((method (subseq req-line 0 sp1))
              (raw-path (subseq req-line (1+ sp1) sp2))
              (version (subseq req-line (1+ sp2)))
              (headers nil))
          ;; Strip query string if present
          (let ((q (position #\? raw-path)))
            (when q (setf raw-path (subseq raw-path 0 q))))
          (dolist (line (rest lines))
            (when (plusp (length line))
              (let ((colon (position #\: line)))
                (unless colon
                  (%herr 400 :bad-request "Malformed HTTP header"))
                (let ((k (string-downcase (%trim (subseq line 0 colon))))
                      (v (%trim (subseq line (1+ colon)))))
                  (push (cons k v) headers)))))
          (values method raw-path version (nreverse headers)))))))

(defun %header-value (headers key)
  (cdr (assoc key headers :test #'string=)))

(defun %extract-bearer-token (headers)
  (let ((val (%header-value headers "authorization")))
    (when (and (stringp val)
               (> (length val) 7)
               (string-equal val "bearer " :end1 7))
      (%trim (subseq val 7)))))

(defun %parse-content-length (headers &key (required nil))
  (let ((raw (%header-value headers "content-length")))
    (cond
      ((null raw)
       (if required
           (%herr 411 :length-required "Content-Length header is required")
           0))
      (t
       (handler-case
           (let ((n (parse-integer raw :junk-allowed nil)))
             (when (minusp n)
               (%herr 400 :invalid-length "Negative Content-Length"))
             n)
         (error ()
           (%herr 400 :invalid-length "Invalid Content-Length: ~S" raw)))))))

(defun %read-exact-octets (stream n)
  (let ((buf (make-array n :element-type '(unsigned-byte 8)))
        (off 0))
    (loop while (< off n) do
      (let ((got (read-sequence buf stream :start off :end n)))
        (when (= got off)
          (%herr 400 :truncated-body "Unexpected EOF reading request body"))
        (setf off got)))
    buf))

(defun %stream-body-to-file (stream n dest-path)
  (let ((buf (make-array 65536 :element-type '(unsigned-byte 8)))
        (remaining n))
    (with-open-file (out (sb-ext:parse-native-namestring dest-path)
                         :direction :output
                         :if-exists :supersede
                         :element-type '(unsigned-byte 8))
      (loop while (plusp remaining) do
        (let* ((want (min remaining (length buf)))
               (got (read-sequence buf stream :start 0 :end want)))
          (when (zerop got)
            (%herr 400 :truncated-body "Unexpected EOF streaming blob upload"))
          (write-sequence buf out :start 0 :end got)
          (decf remaining got))))
    dest-path))

(defun %stream-file-response (stream file-path content-type &key extra-headers (send-body t))
  (let ((size (or (%file-size file-path) 0))
        (buf (make-array 65536 :element-type '(unsigned-byte 8))))
    (%write-ascii stream (format nil "HTTP/1.1 200 OK~C~C" #\Return #\Newline))
    (%write-ascii stream (format nil "Content-Type: ~A~C~C" content-type #\Return #\Newline))
    (%write-ascii stream (format nil "Content-Length: ~D~C~C" size #\Return #\Newline))
    (%write-ascii stream (format nil "Connection: close~C~C" #\Return #\Newline))
    (dolist (hdr extra-headers)
      (%write-ascii stream (format nil "~A: ~A~C~C" (car hdr) (cdr hdr) #\Return #\Newline)))
    (%write-ascii stream (format nil "~C~C" #\Return #\Newline))
    (when send-body
      (with-open-file (in (sb-ext:parse-native-namestring file-path)
                          :direction :input :element-type '(unsigned-byte 8))
        (loop for n = (read-sequence buf in)
              while (plusp n)
              do (write-sequence buf stream :start 0 :end n))))
    (finish-output stream)))

(defun %extract-blob-sha256 (path prefix)
  (let ((plen (length prefix))
        (suffix ".tar.zst"))
    (when (and (> (length path) (+ plen (length suffix)))
               (string= path prefix :end1 plen)
               (string= path suffix :start1 (- (length path) (length suffix))))
      (let ((sha (subseq path plen (- (length path) (length suffix)))))
        (when (valid-sha256-p sha)
          sha)))))

(defun %require-auth (server headers action &key channel)
  (multiple-value-bind (ok principal reason status)
      (authorize-request (server-auth server) (%extract-bearer-token headers) action :channel channel)
    (unless ok
      (%herr status (if (= status 401) :unauthorized :forbidden) "~A" reason))
    principal))

(defun %maybe-send-100-continue (stream headers)
  (let ((exp (%header-value headers "expect")))
    (when (and exp (string-equal exp "100-continue"))
      (%write-ascii stream (format nil "HTTP/1.1 100 Continue~C~C~C~C"
                                   #\Return #\Newline #\Return #\Newline))
      (finish-output stream))))

(defun %read-sexp-request-body (stream headers &key (required t))
  (let ((len (%parse-content-length headers :required required)))
    (when (> len *max-sexp-body-bytes*)
      (%herr 413 :body-too-large "Request body too large"))
    (%maybe-send-100-continue stream headers)
    (if (plusp len)
        (read-pure-sexp-string
         (sb-ext:octets-to-string (%read-exact-octets stream len) :external-format :utf-8))
        nil)))

(defun %train-acl-channel (slot)
  (format nil "~(~A~)/train" (%normalize-slot (or slot :desktop))))

(defun %handle-http-request (server stream)
  (handler-case
      (multiple-value-bind (method path version headers)
          (%read-http-headers stream)
        (declare (ignore version))
        (unless method
          (return-from %handle-http-request nil))
        (let ((store (server-store server)))
          (cond
            ;; GET /v1/health
            ((and (string= method "GET") (string= path "/v1/health"))
             (%send-sexp stream 200 (store-stats store)))

            ;; GET /v1/channels
            ((and (string= method "GET") (string= path "/v1/channels"))
             (%require-auth server headers :read)
             (%send-sexp stream 200 (store-list-channels store)))

            ;; GET /v1/packages/channels
            ((and (string= method "GET") (string= path "/v1/packages/channels"))
             (%require-auth server headers :read)
             (%send-sexp stream 200 (store-list-package-channels store)))

            ;; GET /v1/packages/index.sexp
            ((and (or (string= method "GET") (string= method "HEAD"))
                  (string= path "/v1/packages/index.sexp"))
             (%require-auth server headers :read)
             (let ((text (store-read-packages-index store)))
               (if text
                   (%send-response stream 200 "application/x-sexp; charset=utf-8"
                                   (sb-ext:string-to-octets text :external-format :utf-8)
                                   :send-body (string= method "GET"))
                   (%send-error stream 404 :not-found "Package index not initialized yet"))))

            ;; GET /v1/packages/index.sexp.sig
            ((and (or (string= method "GET") (string= method "HEAD"))
                  (string= path "/v1/packages/index.sexp.sig"))
             (%require-auth server headers :read)
             (let ((text (store-read-packages-signature store)))
               (if text
                   (%send-response stream 200 "text/plain; charset=utf-8"
                                   (sb-ext:string-to-octets text :external-format :utf-8)
                                   :send-body (string= method "GET"))
                   (%send-error stream 404 :not-found "Package index signature not found"))))

            ;; POST /v1/packages/publish
            ((and (string= method "POST") (string= path "/v1/packages/publish"))
             (let ((len (%parse-content-length headers :required t)))
               (when (> len *max-sexp-body-bytes*)
                 (%herr 413 :body-too-large "Request body too large"))
               (%maybe-send-100-continue stream headers)
               (let* ((octets (%read-exact-octets stream len))
                      (body (read-pure-sexp-string
                             (sb-ext:octets-to-string octets :external-format :utf-8))))
                 (%check-known-keys body
                                    '(:channel :slot :arch :id :sha256 :description
                                      :abi-requires :git :set-latest :lease-id :release-lease)
                                    "package publish payload")
                 (let ((channel (getf body :channel)))
                   (%require-auth server headers :publish :channel channel)
                   (let ((res (store-publish-package-entry
                               store
                               :channel channel
                               :slot (or (getf body :slot) :pkg)
                               :arch (or (getf body :arch) :any)
                               :id (getf body :id)
                               :sha256 (getf body :sha256)
                               :description (or (getf body :description) "")
                               :abi-requires (getf body :abi-requires)
                               :git (getf body :git)
                               :set-latest (if (%plist-has-key-p body :set-latest)
                                               (getf body :set-latest)
                                               t)
                               :lease-id (getf body :lease-id)
                               :release-lease (and (getf body :release-lease) t))))
                     (%send-sexp stream 200 res))))))

            ;; GET /index.sexp
            ((and (or (string= method "GET") (string= method "HEAD"))
                  (string= path "/index.sexp"))
             (%require-auth server headers :read)
             (let ((text (store-read-index store)))
               (if text
                   (%send-response stream 200 "application/x-sexp; charset=utf-8"
                                   (sb-ext:string-to-octets text :external-format :utf-8)
                                   :send-body (string= method "GET"))
                   (%send-error stream 404 :not-found "Registry index not initialized yet"))))

            ;; GET /index.sexp.sig
            ((and (or (string= method "GET") (string= method "HEAD"))
                  (string= path "/index.sexp.sig"))
             (%require-auth server headers :read)
             (let ((text (store-read-signature store)))
               (if text
                   (%send-response stream 200 "text/plain; charset=utf-8"
                                   (sb-ext:string-to-octets text :external-format :utf-8)
                                   :send-body (string= method "GET"))
                   (%send-error stream 404 :not-found "Registry signature not found"))))

            ;; GET/HEAD /blobs/<sha256>.tar.zst
            ((and (or (string= method "GET") (string= method "HEAD"))
                  (%extract-blob-sha256 path "/blobs/"))
             (%require-auth server headers :read)
             (let* ((sha (%extract-blob-sha256 path "/blobs/"))
                    (bpath (store-blob-path store sha)))
               (if (store-blob-exists-p store sha)
                   (%stream-file-response
                    stream bpath "application/zstd"
                    :extra-headers (list (cons "ETag" (format nil "\"~A\"" sha))
                                         (cons "Cache-Control" "public, max-age=31536000, immutable"))
                    :send-body (string= method "GET"))
                   (%send-error stream 404 :not-found "Blob not found"))))

            ;; PUT /v1/blobs/<sha256>.tar.zst
            ((and (string= method "PUT") (%extract-blob-sha256 path "/v1/blobs/"))
             (%require-auth server headers :publish)
             (let* ((sha (%extract-blob-sha256 path "/v1/blobs/"))
                    (len (%parse-content-length headers :required t)))
               (when (> len (server-max-blob-bytes server))
                 (%herr 413 :blob-too-large "Blob size ~D exceeds limit ~D"
                        len (server-max-blob-bytes server)))
               (%maybe-send-100-continue stream headers)
               (let* ((tmp-dir (%make-temp-dir "herbarium-upload" (store-staging-dir store)))
                      (tmp-file (format nil "~A/~A.part" tmp-dir sha)))
                 (unwind-protect
                      (progn
                        (%stream-body-to-file stream len tmp-file)
                        (let ((res (store-put-blob-from-file store sha tmp-file)))
                          (%send-sexp stream (if (getf res :created) 201 200) res)))
                   (%remove-tree tmp-dir)))))

            ;; POST /v1/publish
            ((and (string= method "POST") (string= path "/v1/publish"))
             (let ((len (%parse-content-length headers :required t)))
               (when (> len *max-sexp-body-bytes*)
                 (%herr 413 :body-too-large "Request body too large"))
               (%maybe-send-100-continue stream headers)
               (let* ((octets (%read-exact-octets stream len))
                      (body (read-pure-sexp-string
                             (sb-ext:octets-to-string octets :external-format :utf-8))))
                 (%check-known-keys body
                                    '(:channel :slot :arch :id :sha256 :description
                                      :abi-requires :git :set-latest :lease-id :release-lease)
                                    "publish payload")
                 (let ((channel (getf body :channel)))
                   (%require-auth server headers :publish :channel channel)
                   (let ((res (store-publish-entry
                               store
                               :channel channel
                               :slot (getf body :slot)
                               :arch (getf body :arch)
                               :id (getf body :id)
                               :sha256 (getf body :sha256)
                               :description (or (getf body :description) "")
                               :abi-requires (getf body :abi-requires)
                               :git (getf body :git)
                               :set-latest (if (%plist-has-key-p body :set-latest)
                                               (getf body :set-latest)
                                               t)
                               :lease-id (getf body :lease-id)
                               :release-lease (and (getf body :release-lease) t))))
                     (%send-sexp stream 200 res))))))

            ;; POST /v1/promote
            ((and (string= method "POST") (string= path "/v1/promote"))
             (let ((len (%parse-content-length headers :required t)))
               (when (> len *max-sexp-body-bytes*)
                 (%herr 413 :body-too-large "Request body too large"))
               (%maybe-send-100-continue stream headers)
               (let* ((octets (%read-exact-octets stream len))
                      (body (read-pure-sexp-string
                             (sb-ext:octets-to-string octets :external-format :utf-8))))
                 (%check-known-keys body '(:from-channel :to-channel :id :set-latest) "promote payload")
                 (let ((to-ch (getf body :to-channel)))
                   (%require-auth server headers :promote :channel to-ch)
                   (let ((res (store-promote-entry
                               store
                               :from-channel (getf body :from-channel)
                               :to-channel to-ch
                               :id (getf body :id)
                               :set-latest (if (%plist-has-key-p body :set-latest)
                                               (getf body :set-latest)
                                               t))))
                     (%send-sexp stream 200 res))))))

            ;; POST /v1/gc
            ((and (string= method "POST") (string= path "/v1/gc"))
             (%require-auth server headers :gc)
             (let ((len (%parse-content-length headers :required nil)))
               (when (> len *max-sexp-body-bytes*)
                 (%herr 413 :body-too-large "Request body too large"))
               (%maybe-send-100-continue stream headers)
               (let ((body (if (plusp len)
                               (read-pure-sexp-string
                                (sb-ext:octets-to-string (%read-exact-octets stream len)
                                                         :external-format :utf-8))
                               nil)))
                 (when body
                   (%check-known-keys body '(:keep-per-channel :grace-seconds :dry-run) "gc payload"))
                 (let ((res (store-gc-blobs
                             store
                             :keep-per-channel (getf body :keep-per-channel)
                             :grace-seconds (if (and body (%plist-has-key-p body :grace-seconds))
                                                (getf body :grace-seconds)
                                                300)
                             :dry-run (and (getf body :dry-run) t))))
                   (%send-sexp stream 200 res)))))

            ;; GET /v1/leases
            ((and (string= method "GET") (string= path "/v1/leases"))
             (%require-auth server headers :read)
             (%send-sexp stream 200 (store-list-leases store)))

            ;; POST /v1/leases/acquire
            ((and (string= method "POST") (string= path "/v1/leases/acquire"))
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body '(:resource :holder :scope :ttl-seconds :claim-id)
                                  "lease acquire payload")
               (let* ((res-name (getf body :resource))
                      (principal (%require-auth server headers :publish :channel res-name)))
                 (%send-sexp stream 200
                             (store-acquire-lease
                              store
                              :resource res-name
                              :holder (or (getf body :holder) principal)
                              :scope (or (getf body :scope) "")
                              :ttl-seconds (getf body :ttl-seconds)
                              :claim-id (getf body :claim-id))))))

            ;; POST /v1/leases/renew
            ((and (string= method "POST") (string= path "/v1/leases/renew"))
             (%require-auth server headers :publish)
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body '(:lease-id :ttl-seconds) "lease renew payload")
               (%send-sexp stream 200
                           (store-renew-lease store
                                              :lease-id (getf body :lease-id)
                                              :ttl-seconds (getf body :ttl-seconds)))))

            ;; POST /v1/leases/release
            ((and (string= method "POST") (string= path "/v1/leases/release"))
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body '(:lease-id :resource :force) "lease release payload")
               (let ((force (and (getf body :force) t)))
                 (%require-auth server headers (if force :admin :publish))
                 (%send-sexp stream 200
                             (store-release-lease store
                                                  :lease-id (getf body :lease-id)
                                                  :resource (getf body :resource)
                                                  :force force)))))

            ;; GET /v1/train
            ((and (string= method "GET") (string= path "/v1/train"))
             (%require-auth server headers :read)
             (%send-sexp stream 200 (store-train-status store)))

            ;; POST /v1/train/stage
            ((and (string= method "POST") (string= path "/v1/train/stage"))
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body
                                  '(:slot :repo :commit :summary :agent
                                    :handbook-commit :requires-host-p :retires-apps)
                                  "train stage payload")
               (let* ((slot (or (getf body :slot) :desktop))
                      (principal (%require-auth server headers :publish
                                                :channel (%train-acl-channel slot))))
                 (%send-sexp stream 200
                             (store-train-stage
                              store
                              :slot slot
                              :repo (getf body :repo)
                              :commit (getf body :commit)
                              :summary (getf body :summary)
                              :agent (or (getf body :agent) principal)
                              :handbook-commit (getf body :handbook-commit)
                              :requires-host-p (and (getf body :requires-host-p) t)
                              :retires-apps (getf body :retires-apps))))))

            ;; POST /v1/train/claim
            ((and (string= method "POST") (string= path "/v1/train/claim"))
             (let ((body (%read-sexp-request-body stream headers :required nil)))
               (when body
                 (%check-known-keys body
                                    '(:slot :holder :ttl-seconds :pins :allow-empty :id-prefix)
                                    "train claim payload"))
               (let* ((slot (or (getf body :slot) :desktop))
                      (principal (%require-auth server headers :publish
                                                :channel (%train-acl-channel slot))))
                 (%send-sexp stream 200
                             (store-train-claim
                              store
                              :slot slot
                              :holder (or (getf body :holder) principal)
                              :ttl-seconds (getf body :ttl-seconds)
                              :pins (getf body :pins)
                              :allow-empty (and (getf body :allow-empty) t)
                              :id-prefix (getf body :id-prefix))))))

            ;; POST /v1/train/ready
            ((and (string= method "POST") (string= path "/v1/train/ready"))
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body '(:slot :lease-id :pins :artifacts :notes)
                                  "train ready payload")
               (let ((slot (or (getf body :slot) :desktop)))
                 (%require-auth server headers :publish :channel (%train-acl-channel slot))
                 (%send-sexp stream 200
                             (store-train-ready store
                                                :slot slot
                                                :lease-id (getf body :lease-id)
                                                :pins (getf body :pins)
                                                :artifacts (getf body :artifacts)
                                                :notes (or (getf body :notes) ""))))))

            ;; POST /v1/train/complete
            ((and (string= method "POST") (string= path "/v1/train/complete"))
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body '(:slot :lease-id :notes) "train complete payload")
               (let ((slot (or (getf body :slot) :desktop)))
                 (%require-auth server headers :publish :channel (%train-acl-channel slot))
                 (%send-sexp stream 200
                             (store-train-complete store
                                                   :slot slot
                                                   :lease-id (getf body :lease-id)
                                                   :notes (or (getf body :notes) ""))))))

            ;; POST /v1/train/cancel
            ((and (string= method "POST") (string= path "/v1/train/cancel"))
             (let ((body (%read-sexp-request-body stream headers :required t)))
               (%check-known-keys body '(:slot :lease-id :requeue :force :reason)
                                  "train cancel payload")
               (let ((slot (or (getf body :slot) :desktop))
                     (force (and (getf body :force) t)))
                 (%require-auth server headers (if force :admin :publish)
                                :channel (unless force (%train-acl-channel slot)))
                 (%send-sexp stream 200
                             (store-train-cancel
                              store
                              :slot slot
                              :lease-id (getf body :lease-id)
                              :requeue (if (%plist-has-key-p body :requeue)
                                           (and (getf body :requeue) t)
                                           t)
                              :force force
                              :reason (or (getf body :reason) ""))))))

            (t
             (%send-error stream 404 :not-found (format nil "Unknown route: ~A ~A" method path))))))
    (herbarium-error (e)
      (ignore-errors
        (%send-error stream (herbarium-error-status e)
                     (herbarium-error-code e)
                     (herbarium-error-message e))))
    (error (e)
      (ignore-errors
        (%send-error stream 500 :internal-error (princ-to-string e))))))

(defun %handle-client-socket (server client)
  (unwind-protect
       (let ((stream (sb-bsd-sockets:socket-make-stream
                      client
                      :input t :output t
                      :element-type '(unsigned-byte 8)
                      :buffering :full
                      :timeout 60)))
         (unwind-protect
              (%handle-http-request server stream)
           (ignore-errors (close stream))))
    (ignore-errors (sb-bsd-sockets:socket-close client))))

(defun %accept-clients (server sock)
  (loop while (server-running-p server) do
    (let ((client (handler-case
                      (sb-bsd-sockets:socket-accept sock)
                    (sb-bsd-sockets:interrupted-error () nil)
                    (sb-bsd-sockets:socket-error () nil)
                    (error () nil))))
      (if client
          (progn
            (setf (sb-bsd-sockets:non-blocking-mode client) nil)
            (sb-thread:make-thread
             (lambda () (%handle-client-socket server client))
             :name "herbarium-http-worker"))
          (sleep 0.01)))))

(defun start-herbarium-server (server)
  "Bind the TCP listening socket and launch the background accept loop."
  (when (server-running-p server)
    (return-from start-herbarium-server server))
  (let* ((address (%parse-ipv4 (server-host server)))
         (port (server-port server))
         (sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
         (started nil))
    (unwind-protect
         (progn
           (setf (sb-bsd-sockets:sockopt-reuse-address sock) t)
           (sb-bsd-sockets:socket-bind sock address port)
           (sb-bsd-sockets:socket-listen sock 64)
           (setf (sb-bsd-sockets:non-blocking-mode sock) t
                 (server-port server) (nth-value 1 (sb-bsd-sockets:socket-name sock))
                 (%server-socket server) sock
                 (server-running-p server) t
                 (%server-accept-thread server)
                 (sb-thread:make-thread (lambda () (%accept-clients server sock))
                                        :name "herbarium-accept")
                 started t)
           server)
      (unless started
        (setf (server-running-p server) nil
              (%server-socket server) nil
              (server-port server) port)
        (sb-bsd-sockets:socket-close sock)))))

(defun stop-herbarium-server (server)
  "Stop the accept loop and close the listening socket."
  (setf (server-running-p server) nil)
  (let ((th (%server-accept-thread server)))
    (when (and th (sb-thread:thread-alive-p th))
      (ignore-errors (sb-thread:join-thread th))))
  (let ((sock (%server-socket server)))
    (when sock
      (ignore-errors (sb-bsd-sockets:socket-close sock))
      (setf (%server-socket server) nil)))
  server)

(defun run-herbarium-server (server)
  "Start SERVER and block until interrupted (SIGTERM/SIGINT)."
  (start-herbarium-server server)
  (when (%server-log-stream server)
    (format (%server-log-stream server)
            "herbariumd ~A listening on http://~A:~D (root: ~A, public-read: ~A)~%"
            *herbarium-version*
            (server-host server)
            (server-port server)
            (store-root-dir (server-store server))
            (if (auth-public-read-p (server-auth server)) "yes" "no"))
    (finish-output (%server-log-stream server)))
  (unwind-protect
       (loop while (server-running-p server)
             do (sleep 0.25))
    (stop-herbarium-server server)))
