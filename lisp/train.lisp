(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Coordination: Channel Publish Leases & Tier 1 Release Train Accumulator
;;;
;;; Persisted atomically in `<root>/coordination.sexp` under `(%store-lock store)`.
;;;
;;; 1. Channel/Resource Leases (`:leases`):
;;;    - Per-channel cooperative + fenced locks (e.g. "pkg/epoch", "desktop/x86_64").
;;;    - Optional `:claim-id` pre-validates against published indices & active leases
;;;      so conflicting SemVer/generation builds fail fast before compiling/tagging.
;;;    - TTL auto-expiry prevents crashed agents from wedging channels.
;;;    - Active leases fence `POST /v1/publish` and `POST /v1/packages/publish`:
;;;      callers must pass matching `:lease-id` when a lease holds that channel.
;;;
;;; 2. Release Train Accumulator (`:trains`):
;;;    - Feature agents call `store-train-stage` after merging core changes instead
;;;      of spawning competing `scripts/lilac-release` builds.
;;;    - One serialized Release Builder calls `store-train-claim` to atomically:
;;;        (a) acquire a renewable builder lease (409 if another release is active),
;;;        (b) mint the authoritative monotonic next ID (`gen-NNN` / `host-NNN`),
;;;        (c) freeze staged changes into `:active-release` (:status :building), and
;;;        (d) open a fresh `:open-batch` for incoming merges.
;;;    - When a `:building` lease expires without heartbeat, its staged changes are
;;;      automatically rolled back to the front of `:open-batch`.
;;;    - `store-train-ready` transitions to `:awaiting-approval` (no builder TTL
;;;      expiry while awaiting operator review; artifacts protected from GC).
;;;    - `store-train-complete` finalizes after publish; `store-train-cancel`
;;;      abandons and optionally requeues changes into `:open-batch`.
;;; ---------------------------------------------------------------------------

(defparameter *default-lease-ttl-seconds* 900)
(defparameter *default-train-claim-ttl-seconds* 1800)
(defparameter *min-lease-ttl-seconds* 10)
(defparameter *max-lease-ttl-seconds* 14400)
(defparameter *max-train-history* 20)

(defun %store-coordination-path (store)
  (format nil "~A/coordination.sexp" (store-root-dir store)))

(defun %empty-coordination-state (&optional (now (get-universal-time)))
  (list :version 1 :updated-at now :leases nil :trains nil))

(defun %valid-holder-p (s)
  (and (stringp s)
       (<= 1 (length s) 128)
       (every (lambda (ch)
                (let ((c (char-code ch)))
                  (<= 32 c 126)))
              s)))

(defun %valid-commit-p (s)
  (and (stringp s)
       (<= 6 (length s) 64)
       (valid-slug-p s)))

(defun %normalize-slot (slot)
  (cond
    ((keywordp slot)
     (unless (%valid-slot-p slot)
       (%herr 400 :invalid-slot "Invalid slot ~S" slot))
     slot)
    ((and (stringp slot) (plusp (length slot)))
     (let ((kw (intern (string-upcase slot) :keyword)))
       (unless (%valid-slot-p kw)
         (%herr 400 :invalid-slot "Invalid slot ~S" slot))
       kw))
    (t (%herr 400 :invalid-slot "Invalid slot ~S" slot))))

(defun %default-id-prefix (slot)
  (case slot
    (:desktop "gen")
    (:host "host")
    (otherwise (string-downcase (symbol-name slot)))))

(defun %clamp-ttl (ttl default)
  (let ((v (or ttl default)))
    (unless (integerp v)
      (%herr 400 :invalid-ttl "TTL must be an integer number of seconds, got ~S" v))
    (cond
      ((< v *min-lease-ttl-seconds*)
       (%herr 400 :invalid-ttl "TTL must be at least ~D seconds" *min-lease-ttl-seconds*))
      ((> v *max-lease-ttl-seconds*)
       (%herr 400 :invalid-ttl "TTL must not exceed ~D seconds" *max-lease-ttl-seconds*))
      (t v))))

(defun %generate-lease-id ()
  (subseq (generate-random-token :bytes 16) 0 32))

(defun %parse-prefixed-seq (id prefix)
  "If ID is \"<PREFIX>-<DIGITS>\", return the integer value of DIGITS, else NIL."
  (when (and (stringp id) (stringp prefix))
    (let* ((head (format nil "~A-" prefix))
           (hlen (length head)))
      (when (and (> (length id) hlen)
                 (string= id head :end1 hlen))
        (let ((tail (subseq id hlen)))
          (when (and (plusp (length tail))
                     (every #'digit-char-p tail))
            (parse-integer tail)))))))

(defun %format-release-id (prefix seq)
  (format nil "~A-~3,'0D" prefix seq))

(defun %make-batch-id (slot)
  (format nil "batch-~(~A~)-~A" slot (subseq (generate-random-token :bytes 6) 0 12)))

(defun %empty-open-batch (slot &optional (now (get-universal-time)))
  (list :batch-id (%make-batch-id slot)
        :created-at now
        :updated-at now
        :changes nil))

(defun %change-same-p (a b)
  (and (string= (getf a :repo) (getf b :repo))
       (string= (getf a :commit) (getf b :commit))))

(defun %merge-changes-front (front back)
  "Prepend FRONT changes before BACK changes, deduplicating by (repo, commit)."
  (let ((result nil))
    (dolist (c front)
      (unless (find c result :test #'%change-same-p)
        (push c result)))
    (dolist (c back)
      (unless (find c result :test #'%change-same-p)
        (push c result)))
    (nreverse result)))

(defun %trim-history (history)
  (if (> (length history) *max-train-history*)
      (subseq history 0 *max-train-history*)
      history))

(defun %store-load-coordination-unlocked (store)
  (let ((path (%store-coordination-path store)))
    (if (%file-p path)
        (let ((raw (read-pure-sexp-file path)))
          (unless (and (%unique-plist-p raw) (eql (getf raw :version) 1))
            (%herr 500 :corrupt-coordination "Invalid coordination.sexp format"))
          (list :version 1
                :updated-at (or (getf raw :updated-at) 0)
                :leases (copy-list (getf raw :leases))
                :trains (copy-list (getf raw :trains))))
        (%empty-coordination-state))))

(defun %store-save-coordination-unlocked (store state &optional (now (get-universal-time)))
  (let ((doc (list :version 1
                   :updated-at now
                   :leases (getf state :leases)
                   :trains (getf state :trains))))
    (%write-text-atomic (%store-coordination-path store)
                        (render-pure-sexp doc :pretty t)
                        :mode #o600)
    doc))

(defun %prune-coordination-unlocked (store state &optional (now (get-universal-time)))
  "Drop expired leases and roll expired :building train releases back into :open-batch.
Returns (values updated-state changed-p)."
  (let ((changed nil)
        (live-leases nil)
        (new-trains nil))
    (dolist (lease (getf state :leases))
      (let ((exp (getf lease :expires-at)))
        (if (and (integerp exp) (<= exp now))
            (setf changed t)
            (push lease live-leases))))
    (setf live-leases (nreverse live-leases))
    (dolist (train (getf state :trains))
      (let* ((slot (getf train :slot))
             (rel (getf train :active-release))
             (open-batch (or (getf train :open-batch) (%empty-open-batch slot now)))
             (history (getf train :history)))
        (if (and rel
                 (eq (getf rel :status) :building)
                 (integerp (getf rel :expires-at))
                 (<= (getf rel :expires-at) now))
            (let* ((requeued (%merge-changes-front (getf rel :changes) (getf open-batch :changes)))
                   (updated-batch (list :batch-id (getf open-batch :batch-id)
                                        :created-at (getf open-batch :created-at)
                                        :updated-at now
                                        :changes requeued))
                   (hist-entry (list :release-id (getf rel :release-id)
                                     :holder (getf rel :holder)
                                     :outcome :expired
                                     :change-count (length (getf rel :changes))
                                     :finished-at now
                                     :notes "Builder lease expired; staged changes requeued")))
              (setf changed t)
              (push (list :slot slot
                          :next-seq (getf train :next-seq)
                          :open-batch updated-batch
                          :active-release nil
                          :history (%trim-history (cons hist-entry history)))
                    new-trains))
            (push train new-trains))))
    (let ((next-state (list :version 1
                            :updated-at (if changed now (getf state :updated-at))
                            :leases live-leases
                            :trains (nreverse new-trains))))
      (when changed
        (%store-save-coordination-unlocked store next-state now))
      (values next-state changed))))

(defun %find-train (state slot)
  (find slot (getf state :trains) :key (lambda (tr) (getf tr :slot)) :test #'eq))

(defun %upsert-train (state train)
  (let* ((slot (getf train :slot))
         (trains (getf state :trains))
         (updated (if (%find-train state slot)
                      (mapcar (lambda (tr) (if (eq (getf tr :slot) slot) train tr)) trains)
                      (append trains (list train)))))
    (list :version 1
          :updated-at (getf state :updated-at)
          :leases (getf state :leases)
          :trains updated)))

(defun %compute-next-seq-unlocked (store state slot id-prefix stored-next-seq)
  "Compute authoritative next monotonic sequence number for SLOT / ID-PREFIX."
  (let ((max-seen 0))
    ;; Scan published channels in index.sexp matching slot
    (when (%file-p (%store-index-path store))
      (let ((idx (%store-load-or-empty-index-unlocked store)))
        (dolist (ch (getf idx :channels))
          (when (eq (getf ch :slot) slot)
            (dolist (e (getf ch :entries))
              (let ((n (%parse-prefixed-seq (getf e :id) id-prefix)))
                (when (and n (> n max-seen))
                  (setf max-seen n))))))))
    ;; Scan active lease claim-ids matching prefix
    (dolist (lease (getf state :leases))
      (let ((n (%parse-prefixed-seq (getf lease :claim-id) id-prefix)))
        (when (and n (> n max-seen))
          (setf max-seen n))))
    (max (if (and (integerp stored-next-seq) (plusp stored-next-seq)) stored-next-seq 1)
         (1+ max-seen))))

(defun %channel-entry-exists-unlocked (store channel entry-id)
  "Return T if ENTRY-ID already exists in CHANNEL in index.sexp or packages-index.sexp."
  (or (when (%file-p (%store-index-path store))
        (let* ((idx (%store-load-or-empty-index-unlocked store))
               (ch (index-find-channel idx channel)))
          (and ch (not (null (index-find-entry ch entry-id))))))
      (when (%file-p (%store-packages-index-path store))
        (let* ((idx (%store-load-or-empty-packages-index-unlocked store))
               (ch (index-find-channel idx channel)))
          (and ch (not (null (index-find-entry ch entry-id))))))))

(defun %annotate-lease (lease now)
  (let ((exp (getf lease :expires-at)))
    (append lease (list :expires-in (if (integerp exp) (max 0 (- exp now)) 0)))))

(defun %annotate-release (rel now)
  (when rel
    (let ((exp (getf rel :expires-at)))
      (append rel
              (list :change-count (length (getf rel :changes)))
              (when (integerp exp)
                (list :expires-in (max 0 (- exp now))))))))

;;; ---------------------------------------------------------------------------
;;; Channel / Resource Lease Operations
;;; ---------------------------------------------------------------------------

(defmethod store-list-leases ((store fs-herbarium-store) &key resource)
  (when (and resource (not (valid-channel-p resource)))
    (%herr 400 :invalid-resource "Invalid resource ~S" resource))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((now (get-universal-time))
           (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
           (leases (remove-if-not (lambda (l)
                                    (or (null resource) (string= resource (getf l :resource))))
                                  (getf state :leases)))
           (annotated (mapcar (lambda (l) (%annotate-lease l now)) leases)))
      (list :ok t
            :registry (store-registry-name store)
            :now now
            :count (length annotated)
            :leases annotated))))

(defmethod store-acquire-lease ((store fs-herbarium-store)
                                &key resource holder (scope "") ttl-seconds claim-id)
  (unless (valid-channel-p resource)
    (%herr 400 :invalid-resource "Invalid lease resource ~S" resource))
  (unless (%valid-holder-p holder)
    (%herr 400 :invalid-holder "Lease :holder must be a printable non-empty string"))
  (when (and scope (not (stringp scope)))
    (%herr 400 :invalid-scope "Lease :scope must be a string"))
  (when (and claim-id (not (valid-slug-p claim-id)))
    (%herr 400 :invalid-id "Invalid :claim-id ~S" claim-id))
  (let ((ttl (%clamp-ttl ttl-seconds *default-lease-ttl-seconds*)))
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (existing (find resource (getf state :leases)
                             :key (lambda (l) (getf l :resource))
                             :test #'string=)))
        (when existing
          (%herr 409 :lease-conflict
                 "Resource ~A is already leased by ~A (lease ~A, expires in ~Ds)~@[ — ~A~]"
                 resource (getf existing :holder) (getf existing :lease-id)
                 (max 0 (- (getf existing :expires-at) now))
                 (when (plusp (length (or (getf existing :scope) "")))
                   (getf existing :scope))))
        (when claim-id
          (when (%channel-entry-exists-unlocked store resource claim-id)
            (%herr 409 :id-already-published
                   "ID ~A is already published in ~A; choose a newer version/id"
                   claim-id resource))
          (let ((dup (find-if (lambda (l)
                                (and (string= resource (getf l :resource))
                                     (getf l :claim-id)
                                     (string= claim-id (getf l :claim-id))))
                              (getf state :leases))))
            (when dup
              (%herr 409 :id-reserved
                     "ID ~A on ~A is already reserved by ~A"
                     claim-id resource (getf dup :holder)))))
        (let* ((lease (append (list :lease-id (%generate-lease-id)
                                    :resource resource
                                    :holder holder
                                    :scope (or scope "")
                                    :created-at now
                                    :renewed-at now
                                    :expires-at (+ now ttl))
                              (when claim-id (list :claim-id claim-id))))
               (next-state (list :version 1
                                 :updated-at now
                                 :leases (append (getf state :leases) (list lease))
                                 :trains (getf state :trains))))
          (%store-save-coordination-unlocked store next-state now)
          (list :ok t
                :registry (store-registry-name store)
                :lease (%annotate-lease lease now)))))))

(defmethod store-renew-lease ((store fs-herbarium-store) &key lease-id ttl-seconds)
  (unless (and (stringp lease-id) (plusp (length lease-id)))
    (%herr 400 :invalid-lease-id ":lease-id is required"))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((now (get-universal-time))
           (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
           (lease (find lease-id (getf state :leases)
                        :key (lambda (l) (getf l :lease-id))
                        :test #'constant-time-string=)))
      (cond
        (lease
         (let* ((ttl (%clamp-ttl ttl-seconds *default-lease-ttl-seconds*))
                (updated (append (list :lease-id (getf lease :lease-id)
                                       :resource (getf lease :resource)
                                       :holder (getf lease :holder)
                                       :scope (or (getf lease :scope) "")
                                       :created-at (getf lease :created-at)
                                       :renewed-at now
                                       :expires-at (+ now ttl))
                                 (when (getf lease :claim-id)
                                   (list :claim-id (getf lease :claim-id)))))
                (next-leases (mapcar (lambda (l)
                                       (if (constant-time-string= (getf l :lease-id) lease-id)
                                           updated l))
                                     (getf state :leases)))
                (next-state (list :version 1
                                  :updated-at now
                                  :leases next-leases
                                  :trains (getf state :trains))))
           (%store-save-coordination-unlocked store next-state now)
           (list :ok t :kind :channel-lease :lease (%annotate-lease updated now))))
        (t
         ;; Also allow renewing an active :building release train lease by its :lease-id
         (let ((matched-train
                 (find-if (lambda (tr)
                            (let ((rel (getf tr :active-release)))
                              (and rel
                                   (getf rel :lease-id)
                                   (constant-time-string= (getf rel :lease-id) lease-id))))
                          (getf state :trains))))
           (unless matched-train
             (%herr 404 :lease-not-found "Active lease ~A not found or already expired" lease-id))
           (let* ((rel (getf matched-train :active-release))
                  (ttl (%clamp-ttl ttl-seconds *default-train-claim-ttl-seconds*))
                  (updated-rel
                    (append (list :release-id (getf rel :release-id)
                                  :batch-id (getf rel :batch-id)
                                  :lease-id (getf rel :lease-id)
                                  :holder (getf rel :holder)
                                  :status (getf rel :status)
                                  :created-at (getf rel :created-at)
                                  :updated-at now)
                            (when (eq (getf rel :status) :building)
                              (list :expires-at (+ now ttl)))
                            (list :changes (getf rel :changes))
                            (when (getf rel :pins) (list :pins (getf rel :pins)))
                            (when (getf rel :artifacts) (list :artifacts (getf rel :artifacts)))
                            (when (getf rel :notes) (list :notes (getf rel :notes)))))
                  (updated-train (list :slot (getf matched-train :slot)
                                       :next-seq (getf matched-train :next-seq)
                                       :open-batch (getf matched-train :open-batch)
                                       :active-release updated-rel
                                       :history (getf matched-train :history)))
                  (next-state (%upsert-train state updated-train)))
             (%store-save-coordination-unlocked store next-state now)
             (list :ok t :kind :train-release :slot (getf matched-train :slot)
                   :release (%annotate-release updated-rel now)))))))))

(defmethod store-release-lease ((store fs-herbarium-store) &key lease-id resource (force nil))
  (unless (or (and (stringp lease-id) (plusp (length lease-id)))
              (and force (valid-channel-p resource)))
    (%herr 400 :invalid-args "release-lease requires :lease-id (or :resource with :force t)"))
  (sb-thread:with-mutex ((%store-lock store))
    (let* ((now (get-universal-time))
           (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
           (target (if lease-id
                       (find lease-id (getf state :leases)
                             :key (lambda (l) (getf l :lease-id))
                             :test #'constant-time-string=)
                       (find resource (getf state :leases)
                             :key (lambda (l) (getf l :resource))
                             :test #'string=))))
      (unless target
        (%herr 404 :lease-not-found "Lease not found or already expired"))
      (let* ((tid (getf target :lease-id))
             (remaining (remove-if (lambda (l) (constant-time-string= (getf l :lease-id) tid))
                                   (getf state :leases)))
             (next-state (list :version 1
                               :updated-at now
                               :leases remaining
                               :trains (getf state :trains))))
        (%store-save-coordination-unlocked store next-state now)
        (list :ok t
              :released t
              :lease-id tid
              :resource (getf target :resource)
              :holder (getf target :holder))))))

;;; ---------------------------------------------------------------------------
;;; Tier 1 Release Train Accumulator Operations
;;; ---------------------------------------------------------------------------

(defun %format-train-view (store state slot now)
  (let* ((train (%find-train state slot))
         (prefix (%default-id-prefix slot))
         (next-seq (%compute-next-seq-unlocked store state slot prefix
                                               (when train (getf train :next-seq))))
         (open-batch (when train (getf train :open-batch)))
         (changes (if open-batch (getf open-batch :changes) nil))
         (active (when train (getf train :active-release)))
         (history (when train (getf train :history))))
    (list :slot slot
          :next-seq next-seq
          :next-id (%format-release-id prefix next-seq)
          :open-batch (list :batch-id (when open-batch (getf open-batch :batch-id))
                            :created-at (when open-batch (getf open-batch :created-at))
                            :updated-at (when open-batch (getf open-batch :updated-at))
                            :change-count (length changes)
                            :changes changes)
          :active-release (%annotate-release active now)
          :history history)))

(defmethod store-train-status ((store fs-herbarium-store) &key slot)
  (let ((norm-slot (when slot (%normalize-slot slot))))
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (slots (if norm-slot
                        (list norm-slot)
                        (let ((seen (list :desktop :host :headless-host)))
                          (dolist (tr (getf state :trains))
                            (pushnew (getf tr :slot) seen :test #'eq))
                          (nreverse (reverse seen)))))
             (views (mapcar (lambda (s) (%format-train-view store state s now)) slots)))
        (list :ok t
              :registry (store-registry-name store)
              :now now
              :trains views)))))

(defmethod store-train-stage ((store fs-herbarium-store)
                              &key (slot :desktop) repo commit summary
                                   (agent "") handbook-commit
                                   (requires-host-p nil) retires-apps)
  (let ((norm-slot (%normalize-slot slot)))
    (unless (valid-slug-p repo)
      (%herr 400 :invalid-repo "Invalid :repo slug ~S" repo))
    (unless (%valid-commit-p commit)
      (%herr 400 :invalid-commit "Invalid :commit ~S (expected 6..64 slug/hex chars)" commit))
    (unless (and (stringp summary) (<= 1 (length summary) 512))
      (%herr 400 :invalid-summary ":summary must be a non-empty string (<= 512 chars)"))
    (when (and agent (not (stringp agent)))
      (%herr 400 :invalid-agent ":agent must be a string"))
    (when (and handbook-commit (not (%valid-commit-p handbook-commit)))
      (%herr 400 :invalid-commit "Invalid :handbook-commit ~S" handbook-commit))
    (when (and retires-apps (not (and (listp retires-apps) (every #'valid-slug-p retires-apps))))
      (%herr 400 :invalid-retires-apps ":retires-apps must be a list of valid app slugs"))
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (train (or (%find-train state norm-slot)
                        (list :slot norm-slot
                              :next-seq nil
                              :open-batch (%empty-open-batch norm-slot now)
                              :active-release nil
                              :history nil)))
             (open-batch (or (getf train :open-batch) (%empty-open-batch norm-slot now)))
             (active (getf train :active-release))
             (entry (append (list :repo repo
                                  :commit commit
                                  :summary summary
                                  :agent (or agent "")
                                  :staged-at now)
                            (when handbook-commit (list :handbook-commit handbook-commit))
                            (when requires-host-p (list :requires-host-p t))
                            (when retires-apps (list :retires-apps retires-apps))))
             (in-active-p (and active (find entry (getf active :changes) :test #'%change-same-p)))
             (existing (find entry (getf open-batch :changes) :test #'%change-same-p))
             (new-changes
               (cond
                 (in-active-p (getf open-batch :changes))
                 (existing
                  (mapcar (lambda (c) (if (%change-same-p c entry) entry c))
                          (getf open-batch :changes)))
                 (t
                  (append (getf open-batch :changes) (list entry)))))
             (updated-batch (list :batch-id (getf open-batch :batch-id)
                                  :created-at (getf open-batch :created-at)
                                  :updated-at now
                                  :changes new-changes))
             (updated-train (list :slot norm-slot
                                  :next-seq (getf train :next-seq)
                                  :open-batch updated-batch
                                  :active-release active
                                  :history (getf train :history)))
             (next-state (%upsert-train state updated-train)))
        (%store-save-coordination-unlocked store next-state now)
        (list :ok t
              :slot norm-slot
              :batch-id (getf updated-batch :batch-id)
              :already-present-p (and (or existing in-active-p) t)
              :in-active-release-p (and in-active-p t)
              :staged-count (length new-changes)
              :active-release-id (when active (getf active :release-id))
              :active-release-status (when active (getf active :status))
              :next-id (%format-release-id
                        (%default-id-prefix norm-slot)
                        (%compute-next-seq-unlocked store next-state norm-slot
                                                    (%default-id-prefix norm-slot)
                                                    (getf updated-train :next-seq))))))))

(defmethod store-train-claim ((store fs-herbarium-store)
                              &key (slot :desktop) holder ttl-seconds pins
                                   (allow-empty nil) id-prefix)
  (let* ((norm-slot (%normalize-slot slot))
         (prefix (or id-prefix (%default-id-prefix norm-slot)))
         (ttl (%clamp-ttl ttl-seconds *default-train-claim-ttl-seconds*)))
    (unless (%valid-holder-p holder)
      (%herr 400 :invalid-holder ":holder must be a printable non-empty string"))
    (unless (valid-slug-p prefix)
      (%herr 400 :invalid-prefix "Invalid :id-prefix ~S" prefix))
    (when (and pins (not (%pure-data-p pins)))
      (%herr 400 :invalid-pins ":pins must be pure-data S-expression"))
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (train (or (%find-train state norm-slot)
                        (list :slot norm-slot
                              :next-seq nil
                              :open-batch (%empty-open-batch norm-slot now)
                              :active-release nil
                              :history nil)))
             (active (getf train :active-release)))
        (when active
          (%herr 409 :release-active
                 "Slot ~(~A~) already has active release ~A (~(~A~)) held by ~A~@[ (expires in ~Ds)~]"
                 norm-slot
                 (getf active :release-id)
                 (getf active :status)
                 (getf active :holder)
                 (when (integerp (getf active :expires-at))
                   (max 0 (- (getf active :expires-at) now)))))
        (let* ((open-batch (or (getf train :open-batch) (%empty-open-batch norm-slot now)))
               (changes (getf open-batch :changes)))
          (when (and (null changes) (not allow-empty))
            (%herr 409 :empty-batch
                   "No staged changes in ~(~A~) open batch (pass :allow-empty t to claim anyway)"
                   norm-slot))
          (let* ((seq (%compute-next-seq-unlocked store state norm-slot prefix (getf train :next-seq)))
                 (rel-id (%format-release-id prefix seq))
                 (lease-id (%generate-lease-id))
                 (release (append (list :release-id rel-id
                                        :batch-id (getf open-batch :batch-id)
                                        :lease-id lease-id
                                        :holder holder
                                        :status :building
                                        :created-at now
                                        :updated-at now
                                        :expires-at (+ now ttl)
                                        :changes changes)
                                  (when pins (list :pins pins))))
                 (fresh-batch (%empty-open-batch norm-slot now))
                 (updated-train (list :slot norm-slot
                                      :next-seq (1+ seq)
                                      :open-batch fresh-batch
                                      :active-release release
                                      :history (getf train :history)))
                 (next-state (%upsert-train state updated-train)))
            (%store-save-coordination-unlocked store next-state now)
            (list :ok t
                  :slot norm-slot
                  :release (%annotate-release release now)
                  :next-open-batch-id (getf fresh-batch :batch-id))))))))

(defun %validate-train-artifacts (artifacts)
  (when artifacts
    (unless (and (listp artifacts) (every #'%unique-plist-p artifacts))
      (%herr 400 :invalid-artifacts ":artifacts must be a list of keyword plists"))
    (dolist (art artifacts)
      (let ((sha (getf art :sha256))
            (ch (getf art :channel)))
        (when (and sha (not (valid-sha256-p sha)))
          (%herr 400 :invalid-artifacts "Artifact :sha256 must be 64 lowercase hex chars"))
        (when (and ch (not (valid-channel-p ch)))
          (%herr 400 :invalid-artifacts "Artifact :channel ~S is invalid" ch))))
    artifacts))

(defmethod store-train-ready ((store fs-herbarium-store)
                              &key (slot :desktop) lease-id pins artifacts (notes ""))
  (let ((norm-slot (%normalize-slot slot)))
    (unless (and (stringp lease-id) (plusp (length lease-id)))
      (%herr 400 :invalid-lease-id ":lease-id is required"))
    (when (and notes (not (stringp notes)))
      (%herr 400 :invalid-notes ":notes must be a string"))
    (%validate-train-artifacts artifacts)
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (train (%find-train state norm-slot))
             (rel (when train (getf train :active-release))))
        (unless rel
          (%herr 404 :no-active-release "No active release for slot ~(~A~)" norm-slot))
        (unless (constant-time-string= lease-id (getf rel :lease-id))
          (%herr 409 :lease-mismatch
                 "Lease mismatch on ~A (held by ~A)" (getf rel :release-id) (getf rel :holder)))
        (let* ((updated-rel (append (list :release-id (getf rel :release-id)
                                          :batch-id (getf rel :batch-id)
                                          :lease-id (getf rel :lease-id)
                                          :holder (getf rel :holder)
                                          :status :awaiting-approval
                                          :created-at (getf rel :created-at)
                                          :updated-at now
                                          :changes (getf rel :changes))
                                    (when (or pins (getf rel :pins))
                                      (list :pins (or pins (getf rel :pins))))
                                    (when (or artifacts (getf rel :artifacts))
                                      (list :artifacts (or artifacts (getf rel :artifacts))))
                                    (when (plusp (length (or notes "")))
                                      (list :notes notes))))
               (updated-train (list :slot norm-slot
                                    :next-seq (getf train :next-seq)
                                    :open-batch (getf train :open-batch)
                                    :active-release updated-rel
                                    :history (getf train :history)))
               (next-state (%upsert-train state updated-train)))
          (%store-save-coordination-unlocked store next-state now)
          (list :ok t
                :slot norm-slot
                :release (%annotate-release updated-rel now)))))))

(defmethod store-train-complete ((store fs-herbarium-store)
                                 &key (slot :desktop) lease-id (notes ""))
  (let ((norm-slot (%normalize-slot slot)))
    (unless (and (stringp lease-id) (plusp (length lease-id)))
      (%herr 400 :invalid-lease-id ":lease-id is required"))
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (train (%find-train state norm-slot))
             (rel (when train (getf train :active-release))))
        (unless rel
          (%herr 404 :no-active-release "No active release for slot ~(~A~)" norm-slot))
        (unless (constant-time-string= lease-id (getf rel :lease-id))
          (%herr 409 :lease-mismatch
                 "Lease mismatch on ~A (held by ~A)" (getf rel :release-id) (getf rel :holder)))
        (let* ((hist-entry (list :release-id (getf rel :release-id)
                                 :holder (getf rel :holder)
                                 :outcome :published
                                 :change-count (length (getf rel :changes))
                                 :finished-at now
                                 :notes (or notes (getf rel :notes) "")))
               (updated-train (list :slot norm-slot
                                    :next-seq (getf train :next-seq)
                                    :open-batch (getf train :open-batch)
                                    :active-release nil
                                    :history (%trim-history (cons hist-entry (getf train :history)))))
               (next-state (%upsert-train state updated-train)))
          (%store-save-coordination-unlocked store next-state now)
          (list :ok t
                :slot norm-slot
                :completed-release-id (getf rel :release-id)
                :open-batch-count (length (getf (getf train :open-batch) :changes))))))))

(defmethod store-train-cancel ((store fs-herbarium-store)
                               &key (slot :desktop) lease-id (requeue t) (force nil) (reason ""))
  (let ((norm-slot (%normalize-slot slot)))
    (unless (or force (and (stringp lease-id) (plusp (length lease-id))))
      (%herr 400 :invalid-lease-id "cancel requires :lease-id (or :admin :force t)"))
    (sb-thread:with-mutex ((%store-lock store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (train (%find-train state norm-slot))
             (rel (when train (getf train :active-release))))
        (unless rel
          (%herr 404 :no-active-release "No active release for slot ~(~A~)" norm-slot))
        (unless (or force (constant-time-string= lease-id (getf rel :lease-id)))
          (%herr 409 :lease-mismatch
                 "Lease mismatch on ~A (held by ~A)" (getf rel :release-id) (getf rel :holder)))
        (let* ((open-batch (or (getf train :open-batch) (%empty-open-batch norm-slot now)))
               (merged-changes (if requeue
                                   (%merge-changes-front (getf rel :changes) (getf open-batch :changes))
                                   (getf open-batch :changes)))
               (updated-batch (list :batch-id (getf open-batch :batch-id)
                                    :created-at (getf open-batch :created-at)
                                    :updated-at now
                                    :changes merged-changes))
               (hist-entry (list :release-id (getf rel :release-id)
                                 :holder (getf rel :holder)
                                 :outcome (if requeue :superseded :cancelled)
                                 :change-count (length (getf rel :changes))
                                 :finished-at now
                                 :notes (or reason "")))
               (updated-train (list :slot norm-slot
                                    :next-seq (getf train :next-seq)
                                    :open-batch updated-batch
                                    :active-release nil
                                    :history (%trim-history (cons hist-entry (getf train :history)))))
               (next-state (%upsert-train state updated-train)))
          (%store-save-coordination-unlocked store next-state now)
          (list :ok t
                :slot norm-slot
                :cancelled-release-id (getf rel :release-id)
                :requeued-p (and requeue t)
                :open-batch-count (length merged-changes)))))))

;;; ---------------------------------------------------------------------------
;;; Store Integration Hooks (Publish Fencing, GC Protection, Health Summary)
;;; ---------------------------------------------------------------------------

(defmethod %store-enforce-publish-lease-unlocked ((store fs-herbarium-store)
                                                  &key channel slot id lease-id)
  (when (or lease-id (%file-p (%store-coordination-path store)))
    (let* ((now (get-universal-time))
           (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
           (ch-lease (find channel (getf state :leases)
                           :key (lambda (l) (getf l :resource))
                           :test #'string=))
           (train (unless (eq slot :pkg) (%find-train state slot)))
           (active-rel (when train (getf train :active-release))))
      (cond
        ;; 1. Explicit channel lease takes precedence
        (ch-lease
         (unless (and (stringp lease-id)
                      (constant-time-string= lease-id (getf ch-lease :lease-id)))
           (%herr 409 :lease-required
                  "Channel ~A is leased by ~A (expires in ~Ds); pass matching :lease-id"
                  channel (getf ch-lease :holder)
                  (max 0 (- (getf ch-lease :expires-at) now))))
         (when (and (getf ch-lease :claim-id)
                    (not (string= id (getf ch-lease :claim-id))))
           (%herr 409 :claim-id-mismatch
                  "Lease on ~A reserved id ~A, cannot publish ~A"
                  channel (getf ch-lease :claim-id) id)))
        ;; 2. Active Tier 1 release train claim fences the whole slot
        (active-rel
         (unless (and (stringp lease-id)
                      (constant-time-string= lease-id (getf active-rel :lease-id)))
           (%herr 409 :release-lease-required
                  "Slot ~(~A~) has active release ~A (~(~A~)) held by ~A; pass matching :lease-id"
                  slot (getf active-rel :release-id) (getf active-rel :status)
                  (getf active-rel :holder)))
         (unless (string= id (getf active-rel :release-id))
           (%herr 409 :release-id-mismatch
                  "Active release lease reserved ~A, cannot publish ~A"
                  (getf active-rel :release-id) id)))
        ;; 3. No active lease/release exists, so reject stale/unknown fencing token if supplied
        (lease-id
         (%herr 409 :lease-not-found
                "Supplied :lease-id ~A is not active for ~A" lease-id channel))))))

(defmethod %store-post-publish-lease-unlocked ((store fs-herbarium-store)
                                               &key channel lease-id release-lease-p)
  (when (and release-lease-p lease-id (%file-p (%store-coordination-path store)))
    (let* ((now (get-universal-time))
           (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
           (ch-lease (find channel (getf state :leases)
                           :key (lambda (l) (getf l :resource))
                           :test #'string=)))
      (when (and ch-lease (constant-time-string= lease-id (getf ch-lease :lease-id)))
        (let ((remaining (remove-if (lambda (l)
                                      (constant-time-string= (getf l :lease-id) lease-id))
                                    (getf state :leases))))
          (%store-save-coordination-unlocked
           store
           (list :version 1 :updated-at now :leases remaining :trains (getf state :trains))
           now))))))

(defmethod %store-train-referenced-blobs-unlocked ((store fs-herbarium-store))
  (when (%file-p (%store-coordination-path store))
    (let* ((now (get-universal-time))
           (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
           (names nil))
      (dolist (tr (getf state :trains))
        (let ((rel (getf tr :active-release)))
          (when rel
            (dolist (art (getf rel :artifacts))
              (let ((sha (getf art :sha256)))
                (when (valid-sha256-p sha)
                  (push (format nil "~A.tar.zst" sha) names)))))))
      names)))

(defmethod %store-coordination-summary-unlocked ((store fs-herbarium-store))
  (if (%file-p (%store-coordination-path store))
      (let* ((now (get-universal-time))
             (state (%prune-coordination-unlocked store (%store-load-coordination-unlocked store) now))
             (staged 0)
             (active-rels 0))
        (dolist (tr (getf state :trains))
          (let ((ob (getf tr :open-batch)))
            (when ob (incf staged (length (getf ob :changes)))))
          (when (getf tr :active-release)
            (incf active-rels)))
        (list :active-leases (length (getf state :leases))
              :staged-changes staged
              :active-releases active-rels))
      (list :active-leases 0 :staged-changes 0 :active-releases 0)))
