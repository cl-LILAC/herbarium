(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Pluggable Storage Protocol & Atomic Filesystem Store (`fs-herbarium-store`)
;;;
;;; Compatible with existing `blobs/<sha256>.tar.zst` + `index.sexp` + `.sig`.
;;; All index mutations are lock-serialized and written atomically via tmp+rename.
;;; ---------------------------------------------------------------------------

(defclass herbarium-store ()
  ((registry-name :initarg :registry-name :reader store-registry-name :initform "lan"))
  (:documentation "Base CLOS protocol class for pluggable Herbarium storage backends."))

(defgeneric store-read-index (store))
(defgeneric store-read-signature (store))
(defgeneric store-read-packages-index (store))
(defgeneric store-read-packages-signature (store))
(defgeneric store-blob-path (store sha256))
(defgeneric store-blob-exists-p (store sha256))
(defgeneric store-blob-size (store sha256))
(defgeneric store-put-blob-from-file (store expected-sha256 temp-path))
(defgeneric store-publish-entry (store &key channel slot arch id sha256 description abi-requires git set-latest))
(defgeneric store-publish-package-entry (store &key channel slot arch id sha256 description abi-requires git set-latest))
(defgeneric store-promote-entry (store &key from-channel to-channel id set-latest))
(defgeneric store-gc-blobs (store &key keep-per-channel grace-seconds dry-run))
(defgeneric store-list-channels (store))
(defgeneric store-list-package-channels (store))
(defgeneric store-stats (store))
(defgeneric store-staging-dir (store))
(defgeneric store-list-leases (store &key resource))
(defgeneric store-acquire-lease (store &key resource holder scope ttl-seconds claim-id))
(defgeneric store-renew-lease (store &key lease-id ttl-seconds))
(defgeneric store-release-lease (store &key lease-id resource force))
(defgeneric store-train-status (store &key slot))
(defgeneric store-train-stage (store &key slot repo commit summary agent handbook-commit requires-host-p retires-apps))
(defgeneric store-train-claim (store &key slot holder ttl-seconds pins allow-empty id-prefix))
(defgeneric store-train-ready (store &key slot lease-id pins artifacts notes))
(defgeneric store-train-complete (store &key slot lease-id notes))
(defgeneric store-train-cancel (store &key slot lease-id requeue force reason))
(defgeneric %store-enforce-publish-lease-unlocked (store &key channel slot id lease-id))
(defgeneric %store-post-publish-lease-unlocked (store &key channel lease-id release-lease-p))
(defgeneric %store-train-referenced-blobs-unlocked (store))
(defgeneric %store-coordination-summary-unlocked (store))

(defmethod %store-enforce-publish-lease-unlocked ((store herbarium-store)
                                                  &key channel slot id lease-id)
  (declare (ignore channel slot id lease-id))
  nil)

(defmethod %store-post-publish-lease-unlocked ((store herbarium-store)
                                               &key channel lease-id release-lease-p)
  (declare (ignore channel lease-id release-lease-p))
  nil)

(defmethod %store-train-referenced-blobs-unlocked ((store herbarium-store))
  nil)

(defmethod %store-coordination-summary-unlocked ((store herbarium-store))
  (list :active-leases 0 :staged-changes 0 :active-releases 0))

(defmethod store-staging-dir ((store herbarium-store))
  "/tmp")

(defclass fs-herbarium-store (herbarium-store)
  ((root-dir         :initarg :root-dir         :reader store-root-dir)
   (signing-key-path :initarg :signing-key-path :reader store-signing-key-path :initform nil)
   (lock             :initform (sb-thread:make-mutex :name "herbarium-store-lock")
                     :reader %store-lock)))

(defun make-fs-herbarium-store (&key (registry-name "lan") root-dir signing-key-path)
  (let ((clean (string-right-trim "/" root-dir)))
    (%ensure-dir clean #o755)
    (%ensure-dir (format nil "~A/blobs" clean) #o755)
    (make-instance 'fs-herbarium-store
                   :registry-name registry-name
                   :root-dir clean
                   :signing-key-path signing-key-path)))

(defun %store-index-path (store)
  (format nil "~A/index.sexp" (store-root-dir store)))

(defun %store-sig-path (store)
  (format nil "~A/index.sexp.sig" (store-root-dir store)))

(defun %store-packages-index-path (store)
  (format nil "~A/packages-index.sexp" (store-root-dir store)))

(defun %store-packages-sig-path (store)
  (format nil "~A/packages-index.sexp.sig" (store-root-dir store)))

(defun %store-blobs-dir (store)
  (format nil "~A/blobs" (store-root-dir store)))

(defmethod store-staging-dir ((store fs-herbarium-store))
  (%ensure-dir (format nil "~A/.tmp" (store-root-dir store)) #o700))

(defmethod store-blob-path ((store fs-herbarium-store) sha256)
  (unless (valid-sha256-p sha256)
    (%herr 400 :invalid-sha256 "Invalid blob SHA-256: ~S" sha256))
  (format nil "~A/blobs/~A.tar.zst" (store-root-dir store) sha256))

(defmethod store-blob-exists-p ((store fs-herbarium-store) sha256)
  (%file-p (store-blob-path store sha256)))

(defmethod store-blob-size ((store fs-herbarium-store) sha256)
  (%file-size (store-blob-path store sha256)))

(defmethod store-read-index ((store fs-herbarium-store))
  (let ((path (%store-index-path store)))
    (if (%file-p path)
        (%read-text-file path)
        nil)))

(defmethod store-read-signature ((store fs-herbarium-store))
  (let ((path (%store-sig-path store)))
    (if (%file-p path)
        (%read-text-file path)
        nil)))

(defmethod store-read-packages-index ((store fs-herbarium-store))
  (let ((path (%store-packages-index-path store)))
    (if (%file-p path)
        (%read-text-file path)
        nil)))

(defmethod store-read-packages-signature ((store fs-herbarium-store))
  (let ((path (%store-packages-sig-path store)))
    (if (%file-p path)
        (%read-text-file path)
        nil)))

(defun %store-load-or-empty-packages-index-unlocked (store)
  (let ((path (%store-packages-index-path store)))
    (if (%file-p path)
        (validate-registry-index (read-pure-sexp-file path)
                                 :allowed-arches *package-allowed-arches*)
        (empty-registry-index :registry (store-registry-name store)))))

(defun %store-commit-packages-index-unlocked (store index)
  (let* ((rendered (render-pure-sexp
                    (validate-registry-index index :allowed-arches *package-allowed-arches*)))
         (idx-path (%store-packages-index-path store))
         (sig-path (%store-packages-sig-path store))
         (key-path (store-signing-key-path store))
         (signed-p nil))
    (if key-path
        (let* ((tmp-dir (%make-temp-dir "herbarium-pkg-commit" (store-staging-dir store)))
               (tmp-idx (format nil "~A/packages-index.sexp" tmp-dir))
               (tmp-sig (format nil "~A/packages-index.sexp.sig" tmp-dir)))
          (unwind-protect
               (progn
                 (%write-text-atomic tmp-idx rendered :mode #o644)
                 (sign-index-file tmp-idx key-path :output-sig-path tmp-sig)
                 (%write-text-atomic sig-path (%read-text-file tmp-sig) :mode #o644)
                 (%write-text-atomic idx-path rendered :mode #o644)
                 (setf signed-p t))
            (%remove-tree tmp-dir)))
        (%write-text-atomic idx-path rendered :mode #o644))
    signed-p))

(defun %store-load-or-empty-index-unlocked (store)
  (let ((path (%store-index-path store)))
    (if (%file-p path)
        (validate-registry-index (read-pure-sexp-file path))
        (empty-registry-index :registry (store-registry-name store)))))

(defun %store-commit-index-unlocked (store index)
  (let* ((rendered (render-pure-sexp (validate-registry-index index)))
         (idx-path (%store-index-path store))
         (sig-path (%store-sig-path store))
         (key-path (store-signing-key-path store))
         (signed-p nil))
    (if key-path
        (let* ((tmp-dir (%make-temp-dir "herbarium-commit" (store-staging-dir store)))
               (tmp-idx (format nil "~A/index.sexp" tmp-dir))
               (tmp-sig (format nil "~A/index.sexp.sig" tmp-dir)))
          (unwind-protect
               (progn
                 (%write-text-atomic tmp-idx rendered :mode #o644)
                 (sign-index-file tmp-idx key-path :output-sig-path tmp-sig)
                 (%write-text-atomic sig-path (%read-text-file tmp-sig) :mode #o644)
                 (%write-text-atomic idx-path rendered :mode #o644)
                 (setf signed-p t))
            (%remove-tree tmp-dir)))
        (%write-text-atomic idx-path rendered :mode #o644))
    signed-p))

(defmethod store-put-blob-from-file ((store fs-herbarium-store) expected-sha256 temp-path)
  (unless (valid-sha256-p expected-sha256)
    (%herr 400 :invalid-sha256 "Expected 64 lowercase hex chars for blob SHA-256"))
  (unless (%file-p temp-path)
    (%herr 500 :missing-temp "Temp upload file missing"))
  (let* ((actual (compute-file-sha256 temp-path))
         (size (or (%file-size temp-path) 0))
         (dest (store-blob-path store expected-sha256)))
    (unless (string= actual expected-sha256)
      (%herr 400 :checksum-mismatch
             "Uploaded blob SHA-256 mismatch: expected ~A, got ~A" expected-sha256 actual))
    (sb-thread:with-mutex ((%store-lock store))
      (if (%file-p dest)
          (progn
            (ignore-errors (sb-posix:unlink temp-path))
            (list :ok t :created nil :sha256 expected-sha256 :size-bytes size
                  :blob (format nil "blobs/~A.tar.zst" expected-sha256)))
          (progn
            (%ensure-dir (%store-blobs-dir store) #o755)
            (sb-posix:chmod temp-path #o644)
            ;; Try atomic rename; fallback to binary copy + rename across filesystems
            (handler-case
                (sb-posix:rename temp-path dest)
              (sb-posix:syscall-error ()
                (let ((sib (format nil "~A.tmp.~A" dest (%next-nonce))))
                  (unwind-protect
                       (progn
                         (%copy-file-binary temp-path sib #o644)
                         (sb-posix:rename sib dest)
                         (setf sib nil)
                         (ignore-errors (sb-posix:unlink temp-path)))
                    (when (and sib (%exists-p sib))
                      (ignore-errors (sb-posix:unlink sib)))))))
            (list :ok t :created t :sha256 expected-sha256 :size-bytes size
                  :blob (format nil "blobs/~A.tar.zst" expected-sha256)))))))

(defmethod store-publish-entry ((store fs-herbarium-store)
                                &key channel slot arch id sha256 (description "")
                                     abi-requires git (set-latest t)
                                     lease-id (release-lease nil))
  (unless (valid-channel-p channel)
    (%herr 400 :invalid-channel "Invalid channel ~S" channel))
  (unless (%valid-slot-p slot)
    (%herr 400 :invalid-slot "Invalid slot ~S" slot))
  (unless (member arch *allowed-arches* :test #'eq)
    (%herr 400 :invalid-arch "Unsupported arch ~S" arch))
  (unless (valid-slug-p id)
    (%herr 400 :invalid-id "Invalid generation id ~S" id))
  (unless (valid-sha256-p sha256)
    (%herr 400 :invalid-sha256 "Invalid sha256 ~S" sha256))
  (sb-thread:with-mutex ((%store-lock store))
    (%store-enforce-publish-lease-unlocked store :channel channel :slot slot :id id :lease-id lease-id)
    (unless (store-blob-exists-p store sha256)
      (%herr 409 :blob-missing "Blob blobs/~A.tar.zst must be uploaded before publishing" sha256))
    (let* ((size (or (store-blob-size store sha256) 0))
           (now (get-universal-time))
           (blob-rel (format nil "blobs/~A.tar.zst" sha256))
           (entry (append (list :id id
                                :created-at now
                                :description (or description "")
                                :blob blob-rel
                                :sha256 sha256
                                :size-bytes size)
                          (when abi-requires (list :abi-requires abi-requires))
                          (when git (list :git git))))
           (base (%store-load-or-empty-index-unlocked store))
           (updated (index-upsert-entry base
                                        :channel channel :slot slot :arch arch
                                        :entry entry :set-latest set-latest
                                        :updated-at now))
           (signed-p (%store-commit-index-unlocked store updated)))
      (%store-post-publish-lease-unlocked store :channel channel :lease-id lease-id
                                                :release-lease-p release-lease)
      (list :ok t
            :registry (store-registry-name store)
            :channel channel
            :slot slot
            :arch arch
            :id id
            :sha256 sha256
            :size-bytes size
            :blob blob-rel
            :signed-p signed-p))))

(defmethod store-publish-package-entry ((store fs-herbarium-store)
                                        &key channel (slot :pkg) (arch :any) id sha256
                                             (description "") abi-requires git (set-latest t)
                                             lease-id (release-lease nil))
  (unless (and (valid-channel-p channel)
               (>= (length channel) 5)
               (string= channel "pkg/" :end1 4))
    (%herr 400 :invalid-channel "Package channel must start with pkg/, got ~S" channel))
  (unless (eq slot :pkg)
    (%herr 400 :invalid-slot "Package endpoint requires :slot :pkg, got ~S" slot))
  (unless (member arch *package-allowed-arches* :test #'eq)
    (%herr 400 :invalid-arch "Unsupported package arch ~S" arch))
  (unless (valid-slug-p id)
    (%herr 400 :invalid-id "Invalid package version id ~S" id))
  (unless (valid-sha256-p sha256)
    (%herr 400 :invalid-sha256 "Invalid sha256 ~S" sha256))
  (sb-thread:with-mutex ((%store-lock store))
    (%store-enforce-publish-lease-unlocked store :channel channel :slot :pkg :id id :lease-id lease-id)
    (unless (store-blob-exists-p store sha256)
      (%herr 409 :blob-missing "Blob blobs/~A.tar.zst must be uploaded before publishing" sha256))
    (let* ((size (or (store-blob-size store sha256) 0))
           (now (get-universal-time))
           (blob-rel (format nil "blobs/~A.tar.zst" sha256))
           (entry (append (list :id id
                                :created-at now
                                :description (or description "")
                                :blob blob-rel
                                :sha256 sha256
                                :size-bytes size)
                          (when abi-requires (list :abi-requires abi-requires))
                          (when git (list :git git))))
           (base (%store-load-or-empty-packages-index-unlocked store))
           (updated (index-upsert-entry base
                                        :channel channel :slot :pkg :arch arch
                                        :entry entry :set-latest set-latest
                                        :updated-at now
                                        :allowed-arches *package-allowed-arches*))
           (signed-p (%store-commit-packages-index-unlocked store updated)))
      (%store-post-publish-lease-unlocked store :channel channel :lease-id lease-id
                                                :release-lease-p release-lease)
      (list :ok t
            :registry (store-registry-name store)
            :channel channel
            :slot :pkg
            :arch arch
            :id id
            :sha256 sha256
            :size-bytes size
            :blob blob-rel
            :signed-p signed-p))))

(defmethod store-promote-entry ((store fs-herbarium-store)
                                &key from-channel to-channel id (set-latest t))
  (unless (and (valid-channel-p from-channel) (valid-channel-p to-channel))
    (%herr 400 :invalid-channel "Invalid source or target channel"))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((base (%store-load-or-empty-index-unlocked store))
           (src-ch (index-find-channel base from-channel)))
      (unless src-ch
        (%herr 404 :not-found "Source channel ~A not found" from-channel))
      (let ((entry (index-find-entry src-ch id)))
        (unless entry
          (%herr 404 :not-found "Generation ~A not found in channel ~A"
                 (or id "<latest>") from-channel))
        (let* ((now (get-universal-time))
               (updated (index-upsert-entry base
                                            :channel to-channel
                                            :slot (getf src-ch :slot)
                                            :arch (getf src-ch :arch)
                                            :entry entry
                                            :set-latest set-latest
                                            :updated-at now))
               (signed-p (%store-commit-index-unlocked store updated)))
          (list :ok t
                :from-channel from-channel
                :to-channel to-channel
                :id (getf entry :id)
                :sha256 (getf entry :sha256)
                :signed-p signed-p))))))

(defun %unix-now ()
  (- (get-universal-time) 2208988800))

(defmethod store-gc-blobs ((store fs-herbarium-store)
                           &key keep-per-channel (grace-seconds 300) (dry-run nil))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((index (%store-load-or-empty-index-unlocked store))
           (trimmed-entries 0)
           (index-changed nil))
      ;; Optional retention pruning per channel (never drops :latest)
      (when (and (integerp keep-per-channel) (plusp keep-per-channel))
        (let ((new-channels nil))
          (dolist (ch (getf index :channels))
            (let* ((entries (getf ch :entries))
                   (latest (getf ch :latest))
                   (sorted (sort (copy-list entries) #'> :key (lambda (e) (getf e :created-at))))
                   (kept nil))
              (dolist (e sorted)
                (when (or (and latest (string= latest (getf e :id)))
                          (< (length kept) keep-per-channel))
                  (push e kept)))
              (setf kept (nreverse kept))
              (when (< (length kept) (length entries))
                (incf trimmed-entries (- (length entries) (length kept)))
                (setf index-changed t))
              (push (list :name (getf ch :name)
                          :slot (getf ch :slot)
                          :arch (getf ch :arch)
                          :latest latest
                          :entries kept)
                    new-channels)))
          (when index-changed
            (setf index (validate-registry-index
                         (list :version 1
                               :registry (getf index :registry)
                               :updated-at (get-universal-time)
                               :channels (nreverse new-channels))))
            (unless dry-run
              (%store-commit-index-unlocked store index)))))
      ;; Collect referenced blob filenames
      (let ((referenced (make-hash-table :test #'equal))
            (blobs-dir (%store-blobs-dir store))
            (deleted-blobs nil)
            (reclaimed-bytes 0)
            (kept-blobs 0)
            (skipped-grace 0)
            (now-unix (%unix-now)))
        (dolist (ch (getf index :channels))
          (dolist (e (getf ch :entries))
            (let ((rel (getf e :blob)))
              (when (and (stringp rel) (> (length rel) 6))
                (setf (gethash (subseq rel 6) referenced) t)))))
        ;; Retain blobs referenced by the separate Tier 2 packages index as well.
        (when (%file-p (%store-packages-index-path store))
          (let ((pkg-index (%store-load-or-empty-packages-index-unlocked store)))
            (dolist (ch (getf pkg-index :channels))
              (dolist (e (getf ch :entries))
                (let ((rel (getf e :blob)))
                  (when (and (stringp rel) (> (length rel) 6))
                    (setf (gethash (subseq rel 6) referenced) t)))))))
        ;; Retain blobs referenced by active building/awaiting-approval release train artifacts.
        (dolist (fname (%store-train-referenced-blobs-unlocked store))
          (setf (gethash fname referenced) t))
        (when (%dir-p blobs-dir)
          (let ((dir (sb-posix:opendir blobs-dir)))
            (unwind-protect
                 (loop for dirent = (sb-posix:readdir dir)
                       until (sb-alien:null-alien dirent)
                       for name = (sb-posix:dirent-name dirent)
                       unless (or (string= name ".") (string= name ".."))
                         do (let ((full (format nil "~A/~A" blobs-dir name)))
                              (when (%file-p full)
                                (cond
                                  ((gethash name referenced)
                                   (incf kept-blobs))
                                  ((and (plusp grace-seconds)
                                        (< (- now-unix (or (%file-mtime full) now-unix)) grace-seconds))
                                   (incf skipped-grace))
                                  (t
                                   (let ((sz (or (%file-size full) 0)))
                                     (unless dry-run
                                       (ignore-errors (sb-posix:unlink full)))
                                     (push name deleted-blobs)
                                     (incf reclaimed-bytes sz)))))))
              (sb-posix:closedir dir))))
        (list :ok t
              :dry-run (and dry-run t)
              :trimmed-entries trimmed-entries
              :kept-blobs kept-blobs
              :skipped-grace skipped-grace
              :deleted-count (length deleted-blobs)
              :deleted-blobs (nreverse deleted-blobs)
              :reclaimed-bytes reclaimed-bytes)))))

(defmethod store-list-channels ((store fs-herbarium-store))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((has-index (%file-p (%store-index-path store)))
           (index (if has-index (%store-load-or-empty-index-unlocked store) nil))
           (rows (when index
                   (mapcar (lambda (ch)
                             (let* ((entries (getf ch :entries))
                                    (latest-id (getf ch :latest))
                                    (latest-entry (when latest-id (index-find-entry ch latest-id))))
                               (list :name (getf ch :name)
                                     :slot (getf ch :slot)
                                     :arch (getf ch :arch)
                                     :latest latest-id
                                     :entry-count (length entries)
                                     :latest-created-at (when latest-entry (getf latest-entry :created-at))
                                     :latest-size-bytes (when latest-entry (getf latest-entry :size-bytes))
                                     :latest-description (when latest-entry (getf latest-entry :description)))))
                           (getf index :channels)))))
      (list :ok t
            :registry (store-registry-name store)
            :count (length rows)
            :channels rows))))

(defmethod store-list-package-channels ((store fs-herbarium-store))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((has-index (%file-p (%store-packages-index-path store)))
           (index (if has-index (%store-load-or-empty-packages-index-unlocked store) nil))
           (rows (when index
                   (mapcar (lambda (ch)
                             (let* ((entries (getf ch :entries))
                                    (latest-id (getf ch :latest))
                                    (latest-entry (when latest-id (index-find-entry ch latest-id))))
                               (list :name (getf ch :name)
                                     :slot (getf ch :slot)
                                     :arch (getf ch :arch)
                                     :latest latest-id
                                     :entry-count (length entries)
                                     :latest-created-at (when latest-entry (getf latest-entry :created-at))
                                     :latest-size-bytes (when latest-entry (getf latest-entry :size-bytes))
                                     :latest-description (when latest-entry (getf latest-entry :description)))))
                           (getf index :channels)))))
      (list :ok t
            :registry (store-registry-name store)
            :count (length rows)
            :channels rows))))

(defmethod store-stats ((store fs-herbarium-store))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((has-index (%file-p (%store-index-path store)))
           (has-sig (%file-p (%store-sig-path store)))
           (has-pkg-index (%file-p (%store-packages-index-path store)))
           (index (if has-index (%store-load-or-empty-index-unlocked store) nil))
           (pkg-index (if has-pkg-index (%store-load-or-empty-packages-index-unlocked store) nil))
           (blobs-dir (%store-blobs-dir store))
           (blob-count 0)
           (blob-bytes 0))
      (when (%dir-p blobs-dir)
        (let ((dir (sb-posix:opendir blobs-dir)))
          (unwind-protect
               (loop for dirent = (sb-posix:readdir dir)
                     until (sb-alien:null-alien dirent)
                     for name = (sb-posix:dirent-name dirent)
                     unless (or (string= name ".") (string= name ".."))
                       do (let* ((full (format nil "~A/~A" blobs-dir name))
                                 (stat (ignore-errors (sb-posix:stat full))))
                            (when (and stat (sb-posix:s-isreg (sb-posix:stat-mode stat)))
                              (incf blob-count)
                              (incf blob-bytes (sb-posix:stat-size stat)))))
            (sb-posix:closedir dir))))
      (let ((coord (%store-coordination-summary-unlocked store)))
        (list :ok t
              :service "herbarium"
              :version *herbarium-version*
              :registry (store-registry-name store)
              :has-index has-index
              :has-signature has-sig
              :has-packages-index has-pkg-index
              :channels (if index (length (getf index :channels)) 0)
              :package-channels (if pkg-index (length (getf pkg-index :channels)) 0)
              :blobs blob-count
              :blob-bytes blob-bytes
              :active-leases (getf coord :active-leases)
              :staged-changes (getf coord :staged-changes)
              :active-releases (getf coord :active-releases))))))
