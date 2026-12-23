;;;; Herbarium v1 test suite:
;;;;   - Pure-CL FIPS 180-4 SHA-256 NIST test vectors + constant-time string=
;;;;   - Pure-data *read-eval* NIL S-exp reader security
;;;;   - Pluggable auth roles, public-read toggle, and channel glob ACLs
;;;;   - Live TCP loopback HTTP/1.1 server end-to-end (health, 401/403, PUT blob,
;;;;     SHA-256 verification, POST publish, real Ed25519 signature verification,
;;;;     GET/HEAD blob streaming + ETag, POST promote, POST gc)

(require :asdf)
(asdf:load-asd (merge-pathnames "../herbarium.asd" *load-truename*))
(asdf:load-system "herbarium")

(defpackage #:herbarium-tests
  (:use #:cl #:herbarium))

(in-package #:herbarium-tests)

(defvar *pass* 0)
(defvar *fail* 0)

(defun check (label cond)
  (if cond
      (progn (incf *pass*) (format t "  [PASS] ~A~%" label))
      (progn (incf *fail*) (format t "  [FAIL] ~A~%" label))))

(defmacro signals-herbarium (expected-code form)
  `(handler-case (progn ,form nil)
     (herbarium-error (e)
       (or (null ,expected-code)
           (eq (herbarium-error-code e) ,expected-code)))))

(defun %curl (args &key input-file)
  "Invoke curl with explicit argv and return (values exit-code stdout stderr)."
  (let ((out "") (err "") (rc 1))
    (with-output-to-string (os)
      (with-output-to-string (es)
        (let ((proc (sb-ext:run-program
                     "/usr/bin/curl" args
                     :input (when input-file (sb-ext:parse-native-namestring input-file))
                     :output os :error es :search nil :wait t)))
          (setf rc (sb-ext:process-exit-code proc)))
        (setf err (get-output-stream-string es)))
      (setf out (get-output-stream-string os)))
    (values rc out err)))

(defun %http-req (method url &key token body-string upload-file output-file head-only)
  "Perform HTTP request via curl and return (values http-status body-or-headers)."
  (let* ((args (append (list "-sS" "-w" "\n__STATUS__%{http_code}")
                       (if head-only (list "-I") (list "-X" method))
                       (when token (list "-H" (format nil "Authorization: Bearer ~A" token)))
                       (when body-string (list "-H" "Content-Type: application/x-sexp" "--data-binary" body-string))
                       (when upload-file (list "-T" upload-file))
                       (when output-file (list "-o" output-file))
                       (list url))))
    (multiple-value-bind (rc out err) (%curl args)
      (declare (ignore rc err))
      (let ((marker (search "__STATUS__" out :from-end t)))
        (if marker
            (values (parse-integer (string-trim '(#\Space #\Tab #\Newline #\Return)
                                                (subseq out (+ marker 10))))
                    (subseq out 0 (max 0 (1- marker))))
            (values 0 out))))))

(defun %write-file (path content)
  (ensure-directories-exist (sb-ext:parse-native-namestring path))
  (with-open-file (out path :direction :output :if-exists :supersede :external-format :utf-8)
    (write-string content out))
  path)

(defun %read-file (path)
  (with-open-file (in path :direction :input :external-format :utf-8)
    (let ((s (make-string-output-stream)))
      (loop for line = (read-line in nil nil)
            while line
            do (write-string line s)
               (write-char #\Newline s))
      (get-output-stream-string s))))

(defun run-all-tests ()
  (format t "~&Running Herbarium v1 test suite...~%")

  ;; 1. Pure-CL SHA-256 NIST vectors & constant-time string=
  (check "SHA-256 empty string matches NIST vector"
         (string= (sha256-string-hex "")
                  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
  (check "SHA-256 \"abc\" matches NIST vector"
         (string= (sha256-string-hex "abc")
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"))
  (check "SHA-256 multi-block message matches NIST vector"
         (string= (sha256-string-hex "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
                  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"))
  (check "constant-time-string= distinguishes equal, mismatched, and different-length strings"
         (and (constant-time-string= "abcdef" "abcdef")
              (not (constant-time-string= "abcdef" "abcdeg"))
              (not (constant-time-string= "abc" "abcd"))))
  (let ((tok (generate-random-token :bytes 32)))
    (check "generate-random-token returns 64-char hex token"
           (valid-sha256-p tok)))

  ;; 2. Pure-data reader security
  (check "reject #. read-eval"
         (signals-herbarium :invalid-sexp (read-pure-sexp-string "(:a #.(+ 1 2))")))
  (check "reject quote macro"
         (signals-herbarium :invalid-sexp (read-pure-sexp-string "(:a 'b)")))
  (check "reject package-qualified symbol"
         (signals-herbarium :invalid-sexp (read-pure-sexp-string "(:a cl:t)")))
  (check "reject bare non-boolean symbol"
         (signals-herbarium :invalid-sexp (read-pure-sexp-string "(:a evil)")))

  ;; Save World extends the signed source row. Old v1 clients can still read it.
  (let* ((digest (make-string 64 :initial-element #\a))
         (world (list :parent "gen-001" :parent-sha256 digest :os-snapshot "os-002"
                      :os-restore-id (make-string 32 :initial-element #\A)
                      :sbcl-version "2.6.11"))
         (entry (list :id "gen-002" :sha256 digest :size-bytes 42 :created-at 10
                      :blob "blobs/g2.tar.zst" :git (list (list :repo "generix" :world world))))
         (index (herbarium::index-upsert-entry
                 (herbarium::empty-registry-index) :channel "personal/dev" :slot :desktop :arch :x86_64
                 :entry entry)))
    (check "world survives channel validation"
           (equal world (herbarium::%entry-world
                         (herbarium::index-find-entry
                          (herbarium::index-find-channel index "personal/dev") "gen-002"))))
    (check "old world metadata with no restore identity is accepted"
           (let ((old (copy-tree entry)))
             (remf (getf (first (getf old :git)) :world) :os-restore-id)
             (herbarium::%validate-index-entry old)))
    (check "a duplicate ancestry key is ambiguous"
           (signals-herbarium :invalid-schema
             (let ((bad (copy-tree entry)))
               (setf (getf (first (getf bad :git)) :world) (list* :parent "gen-004" world))
               (herbarium::%validate-index-entry bad))))
    (check "a restore identity requires a named OS snapshot"
           (signals-herbarium :invalid-schema
             (let ((bad (copy-tree entry)))
               (remf (getf (first (getf bad :git)) :world) :os-snapshot)
               (herbarium::%validate-index-entry bad))))
    (check "malformed OS restore identity is rejected"
           (signals-herbarium :invalid-schema
             (let ((bad (copy-tree entry)))
               (setf (getf (getf (first (getf bad :git)) :world) :os-restore-id) "bad")
               (herbarium::%validate-index-entry bad))))
    (check "a signed world cannot be replaced with different bytes at the same id"
           (signals-herbarium :world-conflict
             (herbarium::index-upsert-entry
              index :channel "personal/dev" :slot :desktop :arch :x86_64
              :entry (let ((copy (copy-tree entry))) (setf (getf copy :sha256) (make-string 64 :initial-element #\b)) copy))))
    (check "world parent cannot be self"
           (signals-herbarium :invalid-schema
             (herbarium::%validate-index-entry
              (list* :id "gen-001" (cddr entry))))))

  ;; 3. Channel glob & token auth ACLs
  (check "channel-glob-match-p handles *, prefix*, and exact matches"
         (and (channel-glob-match-p "*" "desktop/x86_64")
              (channel-glob-match-p "desktop/*" "desktop/x86_64")
              (channel-glob-match-p "desktop/*" "desktop/aarch64/staging")
              (not (channel-glob-match-p "desktop/*" "init/x86_64"))
              (channel-glob-match-p "desktop/x86_64" "desktop/x86_64")))

  (let* ((admin-tok "admin-secret-token-1")
         (desk-tok  "desktop-builder-token-2")
         (auth (make-sexp-token-auth
                :public-read-p t
                :tokens (list (list :name "admin" :sha256 (hash-bearer-token admin-tok)
                                    :roles '(:admin) :channels '("*") :enabled t)
                              (list :name "desktop-ci" :sha256 (hash-bearer-token desk-tok)
                                    :roles '(:publish) :channels '("desktop/*") :enabled t)))))
    (multiple-value-bind (ok) (authorize-request auth nil :read)
      (check "public-read allows anonymous :read" ok))
    (multiple-value-bind (ok _p _r st) (authorize-request auth nil :publish :channel "desktop/x86_64")
      (declare (ignore _p _r))
      (check "anonymous :publish rejected with 401" (and (not ok) (= st 401))))
    (multiple-value-bind (ok p) (authorize-request auth desk-tok :publish :channel "desktop/x86_64")
      (check "scoped desktop token allows :publish on desktop/x86_64"
             (and ok (string= p "desktop-ci"))))
    (multiple-value-bind (ok _p _r st) (authorize-request auth desk-tok :publish :channel "init/x86_64")
      (declare (ignore _p _r))
      (check "scoped desktop token rejected on init/x86_64 with 403"
             (and (not ok) (= st 403))))
    (multiple-value-bind (ok _p _r st) (authorize-request auth desk-tok :gc)
      (declare (ignore _p _r))
      (check "publish-only token rejected on :gc with 403"
             (and (not ok) (= st 403))))
    (multiple-value-bind (ok p) (authorize-request auth admin-tok :gc)
      (check "admin token allows :gc" (and ok (string= p "admin"))))

    ;; 4. Live HTTP/1.1 Server End-to-End Tests
    (let* ((tmp (format nil "/tmp/herbarium-test-~D" (sb-posix:getpid)))
           (root (format nil "~A/store" tmp))
           (key-path (format nil "~A/signing_ed25519" tmp))
           (blob1 (format nil "~A/payload1.tar.zst" tmp))
           (blob2 (format nil "~A/orphan.tar.zst" tmp))
           (dl-blob (format nil "~A/downloaded.tar.zst" tmp))
           (dl-idx (format nil "~A/index.sexp" tmp))
           (dl-sig (format nil "~A/index.sexp.sig" tmp)))
      (unwind-protect
           (progn
             (ensure-directories-exist (sb-ext:parse-native-namestring (format nil "~A/" tmp)))
             (let* ((stats-root (format nil "~A/stats" tmp))
                    (store (make-fs-herbarium-store :root-dir stats-root))
                    (blobs (format nil "~A/blobs" stats-root)))
               (%write-file (format nil "~A/empty" blobs) "")
               (%write-file (format nil "~A/content" blobs) "abc")
               (sb-posix:mkdir (format nil "~A/subdir" blobs) #o700)
               (sb-posix:symlink "missing" (format nil "~A/broken" blobs))
               (let ((stats (store-stats store)))
                 (check "store stats count empty files and bytes, skipping directories and broken links"
                        (and (getf stats :ok)
                             (= 2 (getf stats :blobs))
                             (= 3 (getf stats :blob-bytes))))))
             (sb-ext:run-program "/usr/bin/ssh-keygen"
                                 (list "-q" "-t" "ed25519" "-N" "" "-C" "herbarium@test" "-f" key-path)
                                 :wait t)
             (let* ((pub-key (string-trim '(#\Space #\Tab #\Newline #\Return)
                                          (%read-file (format nil "~A.pub" key-path))))
                    (store (make-fs-herbarium-store :registry-name "lan"
                                                    :root-dir root
                                                    :signing-key-path key-path))
                    (server (make-herbarium-server :host "127.0.0.1" :port 0
                                                   :store store :auth auth
                                                   :log-stream nil)))
               (start-herbarium-server server)
               (unwind-protect
                    (let* ((base (format nil "http://127.0.0.1:~D" (server-port server)))
                           (payload1 "herbarium-live-bundle-payload-001-bytes")
                           (sha1 (sha256-string-hex payload1))
                           (payload2 "herbarium-orphan-blob-for-gc-sweep")
                           (sha2 (sha256-string-hex payload2)))
                      ;; Failed starts should release the listener immediately, even without GC.
                      (let ((other (make-herbarium-server :port (server-port server)
                                                          :store store :auth auth :log-stream nil)))
                        (flet ((fd-count () (length (directory "/proc/self/fd/*" :resolve-symlinks nil))))
                          (let ((before (fd-count)))
                            (dotimes (i 8)
                              (handler-case (start-herbarium-server other)
                                (sb-bsd-sockets:address-in-use-error () nil)))
                            (check "Repeated bind conflicts leave no sockets or running server"
                                   (and (not (server-running-p other)) (= before (fd-count)))))))
                      (%write-file blob1 payload1)
                      (%write-file blob2 payload2)

                      ;; 4a. GET /v1/health
                      (multiple-value-bind (st body) (%http-req "GET" (format nil "~A/v1/health" base))
                        (let ((parsed (read-pure-sexp-string body)))
                          (check "GET /v1/health returns 200 pure-data stats"
                                 (and (= st 200) (getf parsed :ok)
                                      (string= (getf parsed :service) "herbarium")))))

                      ;; 4b. Unauthenticated PUT -> 401
                      (multiple-value-bind (st)
                          (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base sha1)
                                     :upload-file blob1)
                        (check "unauthenticated PUT blob rejected with 401" (= st 401)))

                      ;; 4c. SHA-256 mismatch on PUT -> 400
                      (multiple-value-bind (st)
                          (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base sha2)
                                     :token desk-tok :upload-file blob1)
                        (check "PUT blob with mismatched SHA-256 rejected with 400" (= st 400)))

                      ;; 4d. Valid PUT blob -> 201 Created, repeat -> 200 OK
                      (multiple-value-bind (st1 b1)
                          (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base sha1)
                                     :token desk-tok :upload-file blob1)
                        (let ((r1 (read-pure-sexp-string b1)))
                          (check "PUT valid blob returns 201 Created"
                                 (and (= st1 201) (getf r1 :created) (string= (getf r1 :sha256) sha1)))))
                      (multiple-value-bind (st2 b2)
                          (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base sha1)
                                     :token desk-tok :upload-file blob1)
                        (let ((r2 (read-pure-sexp-string b2)))
                          (check "idempotent repeat PUT returns 200 with :created nil"
                                 (and (= st2 200) (null (getf r2 :created))))))

                      ;; Upload orphan blob2 for later GC test
                      (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base sha2)
                                 :token admin-tok :upload-file blob2)

                      ;; 4e. Channel ACL enforcement on POST /v1/publish
                      (let ((init-pub (render-pure-sexp
                                       (list :channel "init/x86_64" :slot :init :arch :x86_64
                                             :id "gen-001" :sha256 sha1))))
                        (multiple-value-bind (st)
                            (%http-req "POST" (format nil "~A/v1/publish" base)
                                       :token desk-tok :body-string init-pub)
                          (check "POST /v1/publish enforces channel glob ACL (403)" (= st 403))))

                      ;; 4f. Valid POST /v1/publish on desktop/x86_64/staging
                      (let ((pub-body (render-pure-sexp
                                       (list :channel "desktop/x86_64/staging"
                                             :slot :desktop :arch :x86_64
                                             :id "gen-001" :sha256 sha1
                                             :description "First Herbarium bundle"
                                             :abi-requires '(:glibc-min "2.38" :wlroots "0.20")))))
                        (multiple-value-bind (st body)
                            (%http-req "POST" (format nil "~A/v1/publish" base)
                                       :token desk-tok :body-string pub-body)
                          (let ((r (read-pure-sexp-string body)))
                            (check "POST /v1/publish updates & signs index.sexp"
                                   (and (= st 200) (getf r :ok) (getf r :signed-p))))))

                      ;; 4g. GET /index.sexp + GET /index.sexp.sig -> real Ed25519 verify!
                      (multiple-value-bind (st-i)
                          (%http-req "GET" (format nil "~A/index.sexp" base) :output-file dl-idx)
                        (multiple-value-bind (st-s)
                            (%http-req "GET" (format nil "~A/index.sexp.sig" base) :output-file dl-sig)
                          (let ((v (verify-index-signature dl-idx dl-sig (list pub-key))))
                            (check "GET /index.sexp + .sig passes real OpenSSH Ed25519 verification"
                                   (and (= st-i 200) (= st-s 200) (getf v :verified))))))

                      ;; 4h. HEAD + GET /blobs/<sha>.tar.zst
                      (multiple-value-bind (st-h hdrs)
                          (%http-req "HEAD" (format nil "~A/blobs/~A.tar.zst" base sha1) :head-only t)
                        (check "HEAD /blobs/<sha>.tar.zst returns 200 with ETag"
                               (and (= st-h 200) (search sha1 hdrs))))
                      (multiple-value-bind (st-g)
                          (%http-req "GET" (format nil "~A/blobs/~A.tar.zst" base sha1) :output-file dl-blob)
                        (check "GET /blobs/<sha>.tar.zst streams exact SHA-256 verified bytes"
                               (and (= st-g 200)
                                    (string= (compute-file-sha256 dl-blob) sha1))))

                      ;; 4i. POST /v1/promote (staging -> stable)
                      (let ((prom-body (render-pure-sexp
                                        (list :from-channel "desktop/x86_64/staging"
                                              :to-channel "desktop/x86_64"
                                              :id "gen-001"))))
                        (multiple-value-bind (st-d)
                            (%http-req "POST" (format nil "~A/v1/promote" base)
                                       :token desk-tok :body-string prom-body)
                          (check "POST /v1/promote requires :promote role (403 for publish-only)"
                                 (= st-d 403)))
                        (multiple-value-bind (st-a body)
                            (%http-req "POST" (format nil "~A/v1/promote" base)
                                       :token admin-tok :body-string prom-body)
                          (let ((r (read-pure-sexp-string body)))
                            (check "POST /v1/promote copies entry to stable channel and re-signs"
                                   (and (= st-a 200) (getf r :signed-p)
                                        (string= (getf r :to-channel) "desktop/x86_64"))))))

                      ;; 4j. POST /v1/gc (dry-run then real sweep)
                      (multiple-value-bind (st-dry b-dry)
                          (%http-req "POST" (format nil "~A/v1/gc" base)
                                     :token admin-tok
                                     :body-string (render-pure-sexp '(:grace-seconds 0 :dry-run t)))
                        (let ((r (read-pure-sexp-string b-dry)))
                          (check "POST /v1/gc :dry-run identifies orphan blob without deleting"
                                 (and (= st-dry 200)
                                      (= (getf r :deleted-count) 1)
                                      (= (getf r :kept-blobs) 1)
                                      (store-blob-exists-p store sha2)))))
                      (multiple-value-bind (st-gc b-gc)
                          (%http-req "POST" (format nil "~A/v1/gc" base)
                                     :token admin-tok
                                     :body-string (render-pure-sexp '(:grace-seconds 0 :dry-run nil)))
                        (let ((r (read-pure-sexp-string b-gc)))
                          (check "POST /v1/gc deletes orphan blob while preserving referenced blob"
                                 (and (= st-gc 200)
                                      (= (getf r :deleted-count) 1)
                                      (not (store-blob-exists-p store sha2))
                                      (store-blob-exists-p store sha1)))))

                      ;; 4k. GET /v1/channels
                      (multiple-value-bind (st-ch b-ch)
                          (%http-req "GET" (format nil "~A/v1/channels" base))
                        (let ((r (read-pure-sexp-string b-ch)))
                          (check "GET /v1/channels returns summary of both staging and stable channels"
                                 (and (= st-ch 200) (getf r :ok) (= (getf r :count) 2)))))

                      ;; 4k-bis. Tier 2 Live Packages Index (/v1/packages/*)
                      (let* ((pkg-payload "herbarium-calendar-pkg-v0.1.0-payload")
                             (pkg-sha (sha256-string-hex pkg-payload))
                             (pkg-blob (format nil "~A/calendar-v0.1.0.tar.zst" tmp))
                             (dl-pkg-idx (format nil "~A/packages-index.sexp" tmp))
                             (dl-pkg-sig (format nil "~A/packages-index.sexp.sig" tmp))
                             (main-idx-before
                               (progn
                                 (%http-req "GET" (format nil "~A/index.sexp" base) :output-file dl-idx)
                                 (%read-file dl-idx))))
                        (%write-file pkg-blob pkg-payload)
                        (multiple-value-bind (st-up)
                            (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base pkg-sha)
                                       :token admin-tok :upload-file pkg-blob)
                          (check "PUT package blob returns 201 Created" (= st-up 201)))

                        ;; Main /v1/publish MUST still reject :arch :any so legacy clients never break
                        (multiple-value-bind (st-bad-main)
                            (%http-req "POST" (format nil "~A/v1/publish" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "desktop/any"
                                                           :slot :desktop :arch :any
                                                           :id "gen-any" :sha256 pkg-sha)))
                          (check "POST /v1/publish rejects :arch :any (isolates legacy /index.sexp)"
                                 (= st-bad-main 400)))

                        ;; /v1/packages/publish rejects non-pkg/ channel or non-:pkg slot
                        (multiple-value-bind (st-bad-ch)
                            (%http-req "POST" (format nil "~A/v1/packages/publish" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "desktop/x86_64"
                                                           :slot :pkg :arch :any
                                                           :id "calendar-0.1.0" :sha256 pkg-sha)))
                          (check "POST /v1/packages/publish rejects non-pkg/ channel"
                                 (= st-bad-ch 400)))

                        ;; Valid /v1/packages/publish on pkg/calendar with :arch :any
                        (let ((pkg-pub (render-pure-sexp
                                        (list :channel "pkg/calendar"
                                              :slot :pkg :arch :any
                                              :id "calendar-0.1.0" :sha256 pkg-sha
                                              :description "Generix Calendar v0.1.0"
                                              :git (list (list :repo "generix" :tag "pkg/calendar/v0.1.0"
                                                               :sha "0123456789abcdef0123456789abcdef01234567"
                                                               :dirty-p nil))))))
                          (multiple-value-bind (st-pub body-pub)
                              (%http-req "POST" (format nil "~A/v1/packages/publish" base)
                                         :token admin-tok :body-string pkg-pub)
                            (let ((r (read-pure-sexp-string body-pub)))
                              (check "POST /v1/packages/publish accepts :arch :any and signs packages-index.sexp"
                                     (and (= st-pub 200) (getf r :ok) (getf r :signed-p)
                                          (eq (getf r :arch) :any))))))

                        ;; Verify GET /v1/packages/index.sexp + .sig via OpenSSH Ed25519
                        (multiple-value-bind (st-pi)
                            (%http-req "GET" (format nil "~A/v1/packages/index.sexp" base)
                                       :output-file dl-pkg-idx)
                          (multiple-value-bind (st-ps)
                              (%http-req "GET" (format nil "~A/v1/packages/index.sexp.sig" base)
                                         :output-file dl-pkg-sig)
                            (let ((v (verify-index-signature dl-pkg-idx dl-pkg-sig (list pub-key))))
                              (check "GET /v1/packages/index.sexp + .sig passes real OpenSSH Ed25519 verification"
                                     (and (= st-pi 200) (= st-ps 200) (getf v :verified))))))

                        ;; Verify main /index.sexp is completely unchanged
                        (multiple-value-bind (st-mi)
                            (%http-req "GET" (format nil "~A/index.sexp" base) :output-file dl-idx)
                          (check "main /index.sexp remains untouched after /v1/packages/publish"
                                 (and (= st-mi 200) (string= main-idx-before (%read-file dl-idx)))))

                        ;; Verify GET /v1/packages/channels
                        (multiple-value-bind (st-pc b-pc)
                            (%http-req "GET" (format nil "~A/v1/packages/channels" base))
                          (let ((r (read-pure-sexp-string b-pc)))
                            (check "GET /v1/packages/channels returns pkg/calendar summary"
                                   (and (= st-pc 200) (getf r :ok) (= (getf r :count) 1)
                                        (string= (getf (first (getf r :channels)) :name) "pkg/calendar")
                                        (eq (getf (first (getf r :channels)) :arch) :any)))))

                        ;; Verify POST /v1/gc keeps blobs referenced ONLY in packages-index.sexp
                        (multiple-value-bind (st-pgc b-pgc)
                            (%http-req "POST" (format nil "~A/v1/gc" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp '(:grace-seconds 0 :dry-run nil)))
                          (let ((r (read-pure-sexp-string b-pgc)))
                            (check "POST /v1/gc retains blobs referenced only in packages-index.sexp"
                                   (and (= st-pgc 200)
                                        (= (getf r :deleted-count) 0)
                                        (= (getf r :kept-blobs) 2)
                                        (store-blob-exists-p store pkg-sha))))))

                      ;; 4l. Stdio JSON-RPC 2.0 MCP server (initialize, tools/list, tools/call)
                      (let* ((mcp-backend (list :store store))
                             (r-init (json-parse-string
                                      (mcp-handle-json-line
                                       mcp-backend
                                       "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}")))
                             (r-list (json-parse-string
                                      (mcp-handle-json-line
                                       mcp-backend
                                       "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}")))
                             (r-ch (json-parse-string
                                    (mcp-handle-json-line
                                     mcp-backend
                                     "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_list_channels\",\"arguments\":{}}}")))
                             (r-gens (json-parse-string
                                      (mcp-handle-json-line
                                       mcp-backend
                                       "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_list_generations\",\"arguments\":{\"channel\":\"desktop/x86_64\"}}}")))
                             (r-notif (mcp-handle-json-line
                                       mcp-backend
                                       "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")))
                        (check "MCP initialize returns protocolVersion & herbarium serverInfo"
                               (and (string= (gethash "name" (gethash "serverInfo" (gethash "result" r-init))) "herbarium")
                                    (null r-notif)))
                        (check "MCP tools/list exposes all 16 Herbarium tools"
                               (= (length (gethash "tools" (gethash "result" r-list))) 16))
                        (check "MCP herbarium_list_channels returns 2 channels"
                               (let* ((txt (gethash "text" (first (gethash "content" (gethash "result" r-ch)))))
                                      (sexp (read-pure-sexp-string txt)))
                                 (and (getf sexp :ok) (= (getf sexp :count) 2))))
                        (check "MCP herbarium_list_generations filters by channel"
                               (let* ((txt (gethash "text" (first (gethash "content" (gethash "result" r-gens)))))
                                      (sexp (read-pure-sexp-string txt)))
                                 (and (getf sexp :ok) (= (getf sexp :count) 1)
                                      (string= (getf (first (getf sexp :generations)) :id) "gen-001")))))

                      ;; 4m. Channel Publish Leases + Fencing (Tier 2 pkg/calendar)
                      (let* ((pkg2-payload "herbarium-calendar-pkg-v0.1.1-fenced-payload")
                             (pkg2-sha (sha256-string-hex pkg2-payload))
                             (pkg2-blob (format nil "~A/calendar-v0.1.1.tar.zst" tmp))
                             (cal-lease-id nil))
                        (%write-file pkg2-blob pkg2-payload)
                        (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base pkg2-sha)
                                   :token admin-tok :upload-file pkg2-blob)

                        ;; Claiming an already-published package ID fails fast with 409
                        (multiple-value-bind (st-dup b-dup)
                            (%http-req "POST" (format nil "~A/v1/leases/acquire" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     '(:resource "pkg/calendar" :holder "agent-a"
                                                       :scope "test dup" :claim-id "calendar-0.1.0")))
                          (let ((r (read-pure-sexp-string b-dup)))
                            (check "POST /v1/leases/acquire rejects already-published :claim-id with 409"
                                   (and (= st-dup 409)
                                        (eq (getf (getf r :error) :code) :id-already-published)))))

                        ;; Acquire valid lease reserving calendar-0.1.1
                        (multiple-value-bind (st-acq b-acq)
                            (%http-req "POST" (format nil "~A/v1/leases/acquire" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     '(:resource "pkg/calendar" :holder "agent-a"
                                                       :scope "Publish Calendar 0.1.1"
                                                       :ttl-seconds 300 :claim-id "calendar-0.1.1")))
                          (let ((r (read-pure-sexp-string b-acq)))
                            (setf cal-lease-id (getf (getf r :lease) :lease-id))
                            (check "POST /v1/leases/acquire grants TTL lease on pkg/calendar"
                                   (and (= st-acq 200) (getf r :ok) (stringp cal-lease-id)
                                        (string= (getf (getf r :lease) :claim-id) "calendar-0.1.1")))))

                        ;; Second agent trying to acquire same resource gets 409 naming holder
                        (multiple-value-bind (st-conf b-conf)
                            (%http-req "POST" (format nil "~A/v1/leases/acquire" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     '(:resource "pkg/calendar" :holder "agent-b"
                                                       :scope "competing publish")))
                          (let ((r (read-pure-sexp-string b-conf)))
                            (check "Competing POST /v1/leases/acquire returns 409 naming holder"
                                   (and (= st-conf 409)
                                        (eq (getf (getf r :error) :code) :lease-conflict)
                                        (search "agent-a" (getf (getf r :error) :message))))))

                        ;; Unleased publish to pkg/calendar is fenced with 409
                        (multiple-value-bind (st-fenced b-fenced)
                            (%http-req "POST" (format nil "~A/v1/packages/publish" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "pkg/calendar" :slot :pkg :arch :any
                                                           :id "calendar-0.1.1" :sha256 pkg2-sha)))
                          (let ((r (read-pure-sexp-string b-fenced)))
                            (check "Active lease fences unleased POST /v1/packages/publish (409)"
                                   (and (= st-fenced 409)
                                        (eq (getf (getf r :error) :code) :lease-required)))))

                        ;; Mismatched version ID under matching lease is rejected with 409
                        (multiple-value-bind (st-mm)
                            (%http-req "POST" (format nil "~A/v1/packages/publish" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "pkg/calendar" :slot :pkg :arch :any
                                                           :id "calendar-0.1.2" :sha256 pkg2-sha
                                                           :lease-id cal-lease-id)))
                          (check "Lease :claim-id mismatch rejected on publish (409)" (= st-mm 409)))

                        ;; Matching :lease-id + :release-lease t publishes & releases atomically
                        (multiple-value-bind (st-ok b-ok)
                            (%http-req "POST" (format nil "~A/v1/packages/publish" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "pkg/calendar" :slot :pkg :arch :any
                                                           :id "calendar-0.1.1" :sha256 pkg2-sha
                                                           :description "Calendar 0.1.1 fenced"
                                                           :lease-id cal-lease-id :release-lease t)))
                          (let ((r (read-pure-sexp-string b-ok)))
                            (check "Fenced POST /v1/packages/publish succeeds with matching :lease-id"
                                   (and (= st-ok 200) (getf r :ok) (getf r :signed-p)))))
                        (multiple-value-bind (st-ls b-ls)
                            (%http-req "GET" (format nil "~A/v1/leases" base))
                          (let ((r (read-pure-sexp-string b-ls)))
                            (check ":release-lease t cleared the channel lease atomically"
                                   (and (= st-ls 200) (= (getf r :count) 0))))))

                      ;; 4n. Tier 1 Release Train Accumulator (stage -> claim -> ready -> GC protect -> cancel/requeue -> publish -> complete)
                      (let* ((gen3-payload "herbarium-gen-003-accumulated-desktop-bundle")
                             (gen3-sha (sha256-string-hex gen3-payload))
                             (gen3-blob (format nil "~A/gen-003.tar.zst" tmp))
                             (rel2-lease nil)
                             (rel3-lease nil))
                        (%write-file gen3-blob gen3-payload)
                        (%http-req "PUT" (format nil "~A/v1/blobs/~A.tar.zst" base gen3-sha)
                                   :token desk-tok :upload-file gen3-blob)

                        ;; Scoped desktop token can stage desktop changes, rejected on host/train
                        (multiple-value-bind (st-h)
                            (%http-req "POST" (format nil "~A/v1/train/stage" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :host :repo "lilac-os"
                                                       :commit "aaaa1111" :summary "host change")))
                          (check "POST /v1/train/stage enforces <slot>/train channel ACL (403)" (= st-h 403)))

                        ;; Stage two desktop commits (+ idempotent re-stage of commit 1)
                        (multiple-value-bind (st-s1 b-s1)
                            (%http-req "POST" (format nil "~A/v1/train/stage" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :desktop :repo "generix"
                                                       :commit "7bf6146" :summary "worker sync receiver fix"
                                                       :agent "epoch-impl2")))
                          (let ((r (read-pure-sexp-string b-s1)))
                            (check "POST /v1/train/stage accumulates first change and previews gen-002"
                                   (and (= st-s1 200) (= (getf r :staged-count) 1)
                                        (string= (getf r :next-id) "gen-002")))))
                        (multiple-value-bind (st-s1b b-s1b)
                            (%http-req "POST" (format nil "~A/v1/train/stage" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :desktop :repo "generix"
                                                       :commit "7bf6146" :summary "worker sync receiver fix (updated)"
                                                       :agent "epoch-impl2")))
                          (let ((r (read-pure-sexp-string b-s1b)))
                            (check "Re-staging same (repo, commit) is idempotent"
                                   (and (= st-s1b 200) (getf r :already-present-p)
                                        (= (getf r :staged-count) 1)))))
                        (%http-req "POST" (format nil "~A/v1/train/stage" base)
                                   :token desk-tok
                                   :body-string (render-pure-sexp
                                                 '(:slot :desktop :repo "generix-handbook"
                                                   :commit "0b6dfe3" :summary "sync Epoch chapter")))

                        ;; Claim batch -> mints authoritative gen-002 and opens fresh batch
                        (multiple-value-bind (st-c2 b-c2)
                            (%http-req "POST" (format nil "~A/v1/train/claim" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :desktop :holder "release-bot-1" :ttl-seconds 600)))
                          (let* ((r (read-pure-sexp-string b-c2))
                                 (rel (getf r :release)))
                            (setf rel2-lease (getf rel :lease-id))
                            (check "POST /v1/train/claim mints gen-002 with 2 frozen changes"
                                   (and (= st-c2 200) (string= (getf rel :release-id) "gen-002")
                                        (eq (getf rel :status) :building)
                                        (= (getf rel :change-count) 2)
                                        (stringp rel2-lease)))))

                        ;; Competing claim fails with 409 :release-active
                        (multiple-value-bind (st-cdup b-cdup)
                            (%http-req "POST" (format nil "~A/v1/train/claim" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :desktop :holder "release-bot-2")))
                          (let ((r (read-pure-sexp-string b-cdup)))
                            (check "Competing POST /v1/train/claim fails fast with 409 :release-active"
                                   (and (= st-cdup 409)
                                        (eq (getf (getf r :error) :code) :release-active)
                                        (search "release-bot-1" (getf (getf r :error) :message))))))

                        ;; New merge arrives while gen-002 is building -> lands in fresh open batch!
                        (multiple-value-bind (st-s3 b-s3)
                            (%http-req "POST" (format nil "~A/v1/train/stage" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :desktop :repo "generix"
                                                       :commit "9999aaaa" :summary "late fix during build")))
                          (let ((r (read-pure-sexp-string b-s3)))
                            (check "New merges stage cleanly into fresh open batch while gen-002 builds"
                                   (and (= st-s3 200) (= (getf r :staged-count) 1)
                                        (string= (getf r :active-release-id) "gen-002")))))

                        ;; Active train release fences unleased POST /v1/publish on desktop/x86_64
                        (multiple-value-bind (st-pf b-pf)
                            (%http-req "POST" (format nil "~A/v1/publish" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "desktop/x86_64" :slot :desktop :arch :x86_64
                                                           :id "gen-002" :sha256 gen3-sha)))
                          (let ((r (read-pure-sexp-string b-pf)))
                            (check "Active train release fences unleased desktop publish (409)"
                                   (and (= st-pf 409)
                                        (eq (getf (getf r :error) :code) :release-lease-required)))))

                        ;; Mark gen-002 ready with gen3-sha artifact -> GC MUST retain gen3-sha!
                        (multiple-value-bind (st-rdy b-rdy)
                            (%http-req "POST" (format nil "~A/v1/train/ready" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     (list :slot :desktop :lease-id rel2-lease
                                                           :artifacts (list (list :channel "desktop/x86_64"
                                                                                  :arch :x86_64 :sha256 gen3-sha))
                                                           :notes "VM rehearsal passed")))
                          (let ((r (read-pure-sexp-string b-rdy)))
                            (check "POST /v1/train/ready transitions gen-002 to :awaiting-approval"
                                   (and (= st-rdy 200)
                                        (eq (getf (getf r :release) :status) :awaiting-approval)))))
                        (multiple-value-bind (st-gc2 b-gc2)
                            (%http-req "POST" (format nil "~A/v1/gc" base)
                                       :token admin-tok
                                       :body-string (render-pure-sexp '(:grace-seconds 0 :dry-run nil)))
                          (let ((r (read-pure-sexp-string b-gc2)))
                            (check "POST /v1/gc protects blobs referenced by :awaiting-approval release artifacts"
                                   (and (= st-gc2 200) (= (getf r :deleted-count) 0)
                                        (store-blob-exists-p store gen3-sha)))))

                        ;; Supersede gen-002 via cancel (:requeue t) -> all 3 changes combine in open batch!
                        (multiple-value-bind (st-can b-can)
                            (%http-req "POST" (format nil "~A/v1/train/cancel" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     (list :slot :desktop :lease-id rel2-lease
                                                           :requeue t :reason "roll in late fix")))
                          (let ((r (read-pure-sexp-string b-can)))
                            (check "POST /v1/train/cancel requeues gen-002 changes with late fix (3 total)"
                                   (and (= st-can 200) (getf r :requeued-p)
                                        (= (getf r :open-batch-count) 3)))))

                        ;; Claim again -> monotonically mints gen-003 (never reuses gen-002!) with all 3 changes
                        (multiple-value-bind (st-c3 b-c3)
                            (%http-req "POST" (format nil "~A/v1/train/claim" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     '(:slot :desktop :holder "release-bot-1")))
                          (let* ((r (read-pure-sexp-string b-c3))
                                 (rel (getf r :release)))
                            (setf rel3-lease (getf rel :lease-id))
                            (check "Next claim monotonically mints gen-003 with all 3 combined changes"
                                   (and (= st-c3 200) (string= (getf rel :release-id) "gen-003")
                                        (= (getf rel :change-count) 3)))))

                        ;; Publish gen-003 with matching train :lease-id succeeds, then complete frees slot
                        (multiple-value-bind (st-pub3 b-pub3)
                            (%http-req "POST" (format nil "~A/v1/publish" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     (list :channel "desktop/x86_64" :slot :desktop :arch :x86_64
                                                           :id "gen-003" :sha256 gen3-sha
                                                           :description "Accumulated desktop gen-003"
                                                           :lease-id rel3-lease)))
                          (let ((r (read-pure-sexp-string b-pub3)))
                            (check "POST /v1/publish succeeds with matching train release :lease-id"
                                   (and (= st-pub3 200) (getf r :ok) (getf r :signed-p)))))
                        (multiple-value-bind (st-cmp b-cmp)
                            (%http-req "POST" (format nil "~A/v1/train/complete" base)
                                       :token desk-tok
                                       :body-string (render-pure-sexp
                                                     (list :slot :desktop :lease-id rel3-lease
                                                           :notes "Published gen-003")))
                          (let ((r (read-pure-sexp-string b-cmp)))
                            (check "POST /v1/train/complete finalizes gen-003 and clears active release"
                                   (and (= st-cmp 200)
                                        (string= (getf r :completed-release-id) "gen-003")))))

                        ;; 4o. Remote HTTP MCP mode round-trip for packages + leases + train + 409 error propagation
                        (let* ((tok-file (format nil "~A/admin.token" tmp))
                               (remote-mcp (list :url base :token-file tok-file)))
                          (%write-file tok-file admin-tok)
                          (let* ((r-pkgs (json-parse-string
                                          (mcp-handle-json-line
                                           remote-mcp
                                           "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_list_packages\",\"arguments\":{\"channel\":\"pkg/calendar\"}}}")))
                                 (r-stage (json-parse-string
                                           (mcp-handle-json-line
                                            remote-mcp
                                            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_train_stage\",\"arguments\":{\"slot\":\"desktop\",\"repo\":\"generix\",\"commit\":\"deadbeef\",\"summary\":\"mcp staged commit\",\"agent\":\"mcp-agent\"}}}")))
                                 (r-status (json-parse-string
                                            (mcp-handle-json-line
                                             remote-mcp
                                             "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_train_status\",\"arguments\":{\"slot\":\"desktop\"}}}")))
                                 (r-l1 (json-parse-string
                                        (mcp-handle-json-line
                                         remote-mcp
                                         "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_lease_acquire\",\"arguments\":{\"resource\":\"pkg/epoch\",\"holder\":\"mcp-a\",\"claim_id\":\"epoch-0.1.0\"}}}")))
                                 (r-l2 (json-parse-string
                                        (mcp-handle-json-line
                                         remote-mcp
                                         "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"tools/call\",\"params\":{\"name\":\"herbarium_lease_acquire\",\"arguments\":{\"resource\":\"pkg/epoch\",\"holder\":\"mcp-b\"}}}"))))
                            (let ((pkgs-sexp (read-pure-sexp-string
                                              (gethash "text" (first (gethash "content" (gethash "result" r-pkgs))))))
                                  (stage-sexp (read-pure-sexp-string
                                               (gethash "text" (first (gethash "content" (gethash "result" r-stage))))))
                                  (status-sexp (read-pure-sexp-string
                                                (gethash "text" (first (gethash "content" (gethash "result" r-status))))))
                                  (l1-sexp (read-pure-sexp-string
                                            (gethash "text" (first (gethash "content" (gethash "result" r-l1))))))
                                  (l2-err-text (gethash "text" (first (gethash "content" (gethash "result" r-l2))))))
                              (check "Remote MCP herbarium_list_packages returns 2 calendar versions"
                                     (and (getf pkgs-sexp :ok) (= (getf pkgs-sexp :count) 2)))
                              (check "Remote MCP herbarium_train_stage + status previews gen-004 with 1 staged change"
                                     (and (getf stage-sexp :ok) (string= (getf stage-sexp :next-id) "gen-004")
                                          (= (getf (getf (first (getf status-sexp :trains)) :open-batch) :change-count) 1)))
                              (check "Remote MCP herbarium_lease_acquire surfaces real 409 holder conflict text"
                                     (and (getf l1-sexp :ok)
                                          (eq (gethash "isError" (gethash "result" r-l2)) t)
                                          (search "mcp-a" l2-err-text)))))

                        ;; 4p. Deterministic expiry: expired :building release auto-requeues changes
                        (let* ((clm (store-train-claim store :slot :desktop :holder "crashed-builder" :ttl-seconds 60))
                               (exp-time (1+ (getf (getf clm :release) :expires-at))))
                          (store-train-stage store :slot :desktop :repo "generix" :commit "cafe1234"
                                                   :summary "staged while crashed builder held lease")
                          (sb-thread:with-mutex ((herbarium::%store-lock store))
                            (herbarium::%prune-coordination-unlocked
                             store (herbarium::%store-load-coordination-unlocked store) exp-time))
                          (let* ((st (store-train-status store :slot :desktop))
                                 (tr (first (getf st :trains)))
                                 (ob (getf tr :open-batch))
                                 (commits (mapcar (lambda (c) (getf c :commit)) (getf ob :changes))))
                            (check "Expired :building release auto-rolls changes back to front of :open-batch"
                                   (and (null (getf tr :active-release))
                                        (equal commits '("deadbeef" "cafe1234"))
                                        (eq (getf (first (getf tr :history)) :outcome) :expired)))))

                        ;; 4q. Independent :headless-host release train & channel publish (no desktop pairing)
                        (let* ((all-st (store-train-status store))
                               (slots (mapcar (lambda (tr) (getf tr :slot)) (getf all-st :trains))))
                          (check "Default store-train-status includes :headless-host alongside :desktop and :host"
                                 (and (member :desktop slots :test #'eq)
                                      (member :host slots :test #'eq)
                                      (member :headless-host slots :test #'eq))))
                        (let* ((st-h (store-train-stage store :slot :headless-host :repo "lilac-os"
                                                              :commit "5792eb6" :summary "headless m2"))
                               (clm-h (store-train-claim store :slot :headless-host :holder "headless-builder"))
                               (rel-h (getf clm-h :release))
                               (lid-h (getf rel-h :lease-id)))
                          (check "Headless-host train claims independent headless-host-001"
                                 (and (string= (getf st-h :next-id) "headless-host-001")
                                      (string= (getf rel-h :release-id) "headless-host-001")
                                      (stringp lid-h)))
                          (multiple-value-bind (st-pub b-pub)
                              (%http-req "POST" (format nil "~A/v1/publish" base)
                                         :token admin-tok
                                         :body-string (render-pure-sexp
                                                       (list :channel "headless-host/x86_64"
                                                             :slot :headless-host
                                                             :arch :x86_64
                                                             :id "headless-host-001"
                                                             :sha256 gen3-sha
                                                             :description "Standalone headless host v2"
                                                             :abi-requires (list :glibc-min "2.40")
                                                             :lease-id lid-h
                                                             :set-latest t)))
                            (declare (ignore b-pub))
                            (check "POST /v1/publish accepts standalone headless-host/x86_64 with train lease"
                                   (= st-pub 200)))
                          (let ((cmp-h (store-train-complete store :slot :headless-host :lease-id lid-h)))
                            (check "Headless-host train completes cleanly and advances next-id to headless-host-002"
                                   (and (string= (getf cmp-h :completed-release-id) "headless-host-001")
                                        (string= (getf (first (getf (store-train-status store :slot :headless-host) :trains)) :next-id)
                                                 "headless-host-002"))))))))
                 (stop-herbarium-server server))))
        (ignore-errors
          (sb-ext:run-program "/usr/bin/rm" (list "-rf" tmp) :wait t)))))

  (format t "~&Herbarium tests complete: ~D passed, ~D failed.~%" *pass* *fail*)
  (sb-ext:exit :code (if (zerop *fail*) 0 1)))

(run-all-tests)
