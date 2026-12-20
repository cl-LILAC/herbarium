(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Conditions, Pure-Data S-Expression Reader/Writer & Schema Validators
;;;
;;; Wire-compatible with `cl-lblm` (LILAC OS) ADR-013 generation registry:
;;;   - `*read-eval* nil`, locked-down readtable rejecting #, ', `, ,
;;;   - Prescan rejecting package-qualified symbols (`pkg:sym`, `::sym`)
;;;   - Ephemeral scratch package deleted on exit (zero symbol-table leaks)
;;; ---------------------------------------------------------------------------

(defparameter *herbarium-version* "0.2.1")

(defparameter *signature-namespace* "lilac-generation-registry"
  "OpenSSH `ssh-keygen -Y` signature namespace shared with LILAC OS clients.")

(defparameter *allowed-arches* '(:x86_64 :aarch64 :i686)
  "Supported target CPU architectures for base generation channels.")

(defparameter *package-allowed-arches* '(:any :x86_64 :aarch64 :i686)
  "Supported target architectures for Tier 2 live package channels.")

(defvar *nonce-counter* 0)

(defun %next-nonce ()
  (format nil "~D-~D-~D"
          (sb-posix:getpid)
          (get-internal-real-time)
          (incf *nonce-counter*)))

(define-condition herbarium-error (simple-error)
  ((status  :initarg :status  :reader herbarium-error-status  :initform 500)
   (code    :initarg :code    :reader herbarium-error-code    :initform :internal-error)
   (message :initarg :message :reader herbarium-error-message :initform ""))
  (:report (lambda (c stream)
             (format stream "Herbarium error [~D ~(~A~)]: ~A"
                     (herbarium-error-status c)
                     (herbarium-error-code c)
                     (herbarium-error-message c)))))

(defun %herr (status code control &rest args)
  (error 'herbarium-error
         :status status
         :code code
         :message (apply #'format nil control args)))

(defun %trim (s)
  (if (stringp s)
      (string-trim '(#\Space #\Tab #\Newline #\Return) s)
      ""))

(defun valid-sha256-p (s)
  "Return T iff S is a 64-character lowercase hexadecimal SHA-256 string."
  (and (stringp s)
       (= (length s) 64)
       (every (lambda (ch)
                (or (char<= #\0 ch #\9)
                    (char<= #\a ch #\f)))
              s)))

(defun valid-slug-p (s)
  "Return T iff S is a safe single path component slug [A-Za-z0-9._-] without '..'."
  (and (stringp s)
       (<= 1 (length s) 128)
       (string/= s ".")
       (not (search ".." s))
       (every (lambda (ch)
                (or (char<= #\a ch #\z)
                    (char<= #\A ch #\Z)
                    (char<= #\0 ch #\9)
                    (find ch "._-")))
              s)))

(defun valid-channel-p (s)
  "Return T iff S is a safe slash-separated channel path (e.g. \"desktop/x86_64\")."
  (and (stringp s)
       (<= 1 (length s) 128)
       (not (char= (char s 0) #\/))
       (not (char= (char s (1- (length s))) #\/))
       (not (search ".." s))
       (not (search "//" s))
       (every (lambda (ch)
                (or (char<= #\a ch #\z)
                    (char<= #\A ch #\Z)
                    (char<= #\0 ch #\9)
                    (find ch "/._-")))
              s)))

(defun %valid-slot-p (slot)
  (and (keywordp slot) (valid-slug-p (string-downcase (symbol-name slot)))))

(defun %safe-blob-relpath-p (s)
  (and (stringp s)
       (> (length s) 6)
       (string= s "blobs/" :end1 6)
       (let ((leaf (subseq s 6)))
         (and (not (find #\/ leaf))
              (valid-slug-p leaf)))))

;;; ---------------------------------------------------------------------------
;;; Filesystem helpers
;;; ---------------------------------------------------------------------------

(defun %exists-p (path)
  (and (stringp path)
       (not (null (ignore-errors (sb-posix:lstat path))))))

(defun %file-p (path)
  (and (stringp path)
       (ignore-errors
         (sb-posix:s-isreg (sb-posix:stat-mode (sb-posix:stat path))))))

(defun %dir-p (path)
  (and (stringp path)
       (ignore-errors
         (sb-posix:s-isdir (sb-posix:stat-mode (sb-posix:stat path))))))

(defun %file-size (path)
  (ignore-errors (sb-posix:stat-size (sb-posix:stat path))))

(defun %file-mtime (path)
  (ignore-errors (sb-posix:stat-mtime (sb-posix:stat path))))

(defun %ensure-dir (path &optional mode)
  (let* ((clean (string-right-trim "/" path))
         (dir-str (if (zerop (length clean)) "/" (format nil "~A/" clean))))
    (ensure-directories-exist (sb-ext:parse-native-namestring dir-str))
    (when mode
      (sb-posix:chmod clean mode))
    clean))

(defun %make-temp-dir (prefix &optional (parent "/tmp"))
  (let ((dir (format nil "~A/~A-~A" (string-right-trim "/" parent) prefix (%next-nonce))))
    (%ensure-dir dir #o700)
    dir))

(defun %remove-tree (path)
  (when (and (stringp path) (%exists-p path))
    (if (%dir-p path)
        (let ((dir (sb-posix:opendir path)))
          (unwind-protect
               (loop for dirent = (sb-posix:readdir dir)
                     until (sb-alien:null-alien dirent)
                     for entry = (sb-posix:dirent-name dirent)
                     unless (or (string= entry ".") (string= entry ".."))
                       do (%remove-tree (format nil "~A/~A" (string-right-trim "/" path) entry)))
            (sb-posix:closedir dir))
          (ignore-errors (sb-posix:rmdir path)))
        (ignore-errors (sb-posix:unlink path)))))

(defun %write-text-atomic (path content &key (mode #o644))
  (let* ((clean (string-right-trim "/" path))
         (tmp (format nil "~A.tmp.~A" clean (%next-nonce))))
    (ensure-directories-exist (sb-ext:parse-native-namestring clean))
    (unwind-protect
         (progn
           (with-open-file (out (sb-ext:parse-native-namestring tmp)
                                :direction :output
                                :if-exists :supersede
                                :external-format :utf-8)
             (write-string content out))
           (when mode
             (sb-posix:chmod tmp mode))
           (sb-posix:rename tmp clean)
           (setf tmp nil)
           clean)
      (when (and tmp (%exists-p tmp))
        (ignore-errors (sb-posix:unlink tmp))))))

(defun %read-text-file (path)
  (unless (%file-p path)
    (%herr 404 :not-found "File not found: ~A" path))
  (with-open-file (in (sb-ext:parse-native-namestring path)
                      :direction :input
                      :external-format :utf-8)
    (let ((out (make-string-output-stream)))
      (loop for line = (read-line in nil nil)
            while line
            do (write-string line out)
               (write-char #\Newline out))
      (get-output-stream-string out))))

(defun %copy-file-binary (src dst &optional mode)
  (let ((buf (make-array 65536 :element-type '(unsigned-byte 8))))
    (ensure-directories-exist (sb-ext:parse-native-namestring dst))
    (with-open-file (in (sb-ext:parse-native-namestring src)
                        :direction :input :element-type '(unsigned-byte 8))
      (with-open-file (out (sb-ext:parse-native-namestring dst)
                           :direction :output :if-exists :supersede
                           :element-type '(unsigned-byte 8))
        (loop for n = (read-sequence buf in)
              while (plusp n)
              do (write-sequence buf out :end n))))
    (when mode
      (sb-posix:chmod dst mode))
    dst))

;;; ---------------------------------------------------------------------------
;;; Strict pure-data S-expression reader/writer
;;; ---------------------------------------------------------------------------

(defparameter *pure-sexp-readtable*
  (let ((rt (copy-readtable nil)))
    (flet ((reject (stream char)
             (declare (ignore stream))
             (%herr 400 :invalid-sexp "Reader macro ~S is forbidden in pure-data S-expressions" char)))
      (dolist (ch '(#\# #\' #\` #\,))
        (set-macro-character ch #'reject nil rt)))
    rt))

(defun %delim-char-p (ch)
  (or (char= ch #\Space) (char= ch #\Tab) (char= ch #\Newline)
      (char= ch #\Return) (char= ch #\Page) (char= ch #\Vt)
      (char= ch #\() (char= ch #\)) (char= ch #\") (char= ch #\;)))

(defun %prescan-sexp (text)
  (let ((in-string nil)
        (escaped nil)
        (in-comment nil)
        (prev-delim t)
        (len (length text)))
    (loop for i from 0 below len
          for ch = (char text i) do
      (cond
        (in-comment
         (when (char= ch #\Newline)
           (setf in-comment nil prev-delim t)))
        (in-string
         (cond
           (escaped (setf escaped nil))
           ((char= ch #\\) (setf escaped t))
           ((char= ch #\") (setf in-string nil prev-delim t))))
        ((char= ch #\;) (setf in-comment t prev-delim t))
        ((char= ch #\") (setf in-string t prev-delim nil))
        ((find ch "#'`,")
         (%herr 400 :invalid-sexp "Reader macro ~S is forbidden in pure-data S-expressions" ch))
        ((char= ch #\:)
         (when (or (not prev-delim)
                   (and (< (1+ i) len) (char= (char text (1+ i)) #\:)))
           (%herr 400 :invalid-sexp "Package-qualified symbols are forbidden in pure-data S-expressions"))
         (setf prev-delim nil))
        ((%delim-char-p ch) (setf prev-delim t))
        (t (setf prev-delim nil))))))

(defun %pure-data-p (form)
  (cond
    ((or (null form) (eq form t) (keywordp form) (stringp form) (integerp form)) t)
    ((consp form)
     (loop for cell = form then (cdr cell)
           while (consp cell)
           always (%pure-data-p (car cell))
           finally (return (null cell))))
    (t nil)))

(defun read-pure-sexp-string (text)
  "Safely parse TEXT as a single pure-data S-expression (*read-eval* NIL)."
  (unless (stringp text)
    (%herr 400 :invalid-sexp "Expected string S-expression input"))
  (%prescan-sexp text)
  (let ((scratch (make-package (format nil "HERBARIUM-PARSE-~A" (%next-nonce)) :use nil)))
    (import '(cl:t cl:nil) scratch)
    (unwind-protect
         (handler-case
             (let ((*read-eval* nil)
                   (*readtable* *pure-sexp-readtable*)
                   (*package* scratch))
               (with-input-from-string (in text)
                 (let ((form (read in nil :%eof%)))
                   (when (eq form :%eof%)
                     (%herr 400 :invalid-sexp "Empty S-expression"))
                   (let ((extra (read in nil :%eof%)))
                     (unless (eq extra :%eof%)
                       (%herr 400 :invalid-sexp "Unexpected trailing form in S-expression")))
                   (unless (%pure-data-p form)
                     (%herr 400 :invalid-sexp "Disallowed non-pure-data symbol or atom: ~S" form))
                   form)))
           (herbarium-error (e) (error e))
           (error (e)
             (%herr 400 :invalid-sexp "Malformed S-expression: ~A" e)))
      (ignore-errors (delete-package scratch)))))

(defun read-pure-sexp-file (path)
  (read-pure-sexp-string (%read-text-file path)))

(defun render-pure-sexp (form &key (pretty t))
  "Serialize pure-data FORM to canonical lowercase S-expression text."
  (with-standard-io-syntax
    (let ((*print-case* :downcase)
          (*print-pretty* pretty)
          (*print-right-margin* 100)
          (*print-readably* nil)
          (*print-circle* nil))
      (format nil "~S~%" form))))

(defun %plist-p (form)
  (and (listp form)
       (evenp (length form))
       (loop for (k nil) on form by #'cddr always (keywordp k))))

(defun %unique-plist-p (form)
  (and (%plist-p form)
       (loop for (key nil . rest) on form by #'cddr
             never (loop for (other nil) on rest by #'cddr thereis (eq key other)))))

(defun %plist-has-key-p (plist key)
  (loop for (k nil) on plist by #'cddr thereis (eq k key)))

(defun %check-known-keys (plist allowed context)
  (unless (%unique-plist-p plist)
    (%herr 400 :invalid-schema "~A must be a keyword plist" context))
  (loop for (k nil) on plist by #'cddr
        unless (member k allowed :test #'eq)
          do (%herr 400 :invalid-schema "Unknown key ~S in ~A" k context)))

;;; ---------------------------------------------------------------------------
;;; Registry Index Schema (wire-identical to `cl-lblm`)
;;; ---------------------------------------------------------------------------

(defun empty-registry-index (&key (registry "herbarium") (updated-at (get-universal-time)))
  (validate-registry-index
   (list :version 1 :registry registry :updated-at updated-at :channels nil)))

(defun %validate-abi-requires (abi &key (allowed-arches *allowed-arches*))
  (when abi
    (%check-known-keys abi '(:arch :glibc-min :wlroots) ":abi-requires")
    (let ((arch (getf abi :arch))
          (glibc (getf abi :glibc-min))
          (wlr (getf abi :wlroots)))
      (when (and arch (not (member arch allowed-arches :test #'eq)))
        (%herr 400 :invalid-schema "Unsupported :arch ~S in :abi-requires" arch))
      (when (and glibc (not (and (stringp glibc) (plusp (length glibc)))))
        (%herr 400 :invalid-schema ":glibc-min must be a non-empty string"))
      (when (and wlr (not (and (stringp wlr) (plusp (length wlr)))))
        (%herr 400 :invalid-schema ":wlroots must be a non-empty string")))
    abi))

(defun %restore-id-p (value)
  (and (stringp value) (= 32 (length value))
       (every (lambda (ch) (find ch "0123456789ABCDEF")) value)))

(defun %entry-world (entry)
  "Read the optional lineage attached to Generix's v1 source record."
  (let ((seen nil))
    (dolist (row (getf entry :git) seen)
      (let ((world (getf row :world)))
        (when world
          (unless (and (not seen) (equal "generix" (getf row :repo))
                       (%unique-plist-p world)
                       (loop for (k nil) on world by #'cddr
                             always (member k '(:parent :parent-sha256 :os-snapshot :os-restore-id :sbcl-version)))
                       (valid-slug-p (getf world :parent))
                       (not (equal (getf entry :id) (getf world :parent)))
                       (valid-sha256-p (getf world :parent-sha256))
                       (or (null (getf world :os-snapshot)) (valid-slug-p (getf world :os-snapshot)))
                       (or (null (getf world :os-restore-id))
                           (and (getf world :os-snapshot)
                                (%restore-id-p (getf world :os-restore-id))))
                       (typep (getf world :sbcl-version) '(or null string)))
            (%herr 400 :invalid-schema "Invalid signed world ancestry for ~A" (getf entry :id)))
          (setf seen world))))))

(defun %validate-index-entry (entry &key (allowed-arches *allowed-arches*))
  (%check-known-keys entry
                     '(:id :created-at :description :blob :sha256 :size-bytes :abi-requires :git)
                     "channel entry")
  (let ((id (getf entry :id))
        (created-at (getf entry :created-at))
        (description (getf entry :description))
        (blob (getf entry :blob))
        (sha256 (getf entry :sha256))
        (size-bytes (getf entry :size-bytes))
        (abi (getf entry :abi-requires))
        (git (getf entry :git)))
    (unless (valid-slug-p id)
      (%herr 400 :invalid-schema "Invalid generation :id ~S" id))
    (unless (and (integerp created-at) (>= created-at 0))
      (%herr 400 :invalid-schema "Entry ~A :created-at must be a non-negative integer" id))
    (when (and description (not (stringp description)))
      (%herr 400 :invalid-schema "Entry ~A :description must be a string" id))
    (unless (%safe-blob-relpath-p blob)
      (%herr 400 :invalid-schema "Entry ~A has unsafe :blob path ~S" id blob))
    (unless (valid-sha256-p sha256)
      (%herr 400 :invalid-schema "Entry ~A :sha256 must be 64 lowercase hex chars" id))
    (unless (and (integerp size-bytes) (>= size-bytes 0))
      (%herr 400 :invalid-schema "Entry ~A :size-bytes must be a non-negative integer" id))
    (%validate-abi-requires abi :allowed-arches allowed-arches)
    (when (and git (not (and (listp git) (every #'%unique-plist-p git))))
      (%herr 400 :invalid-schema "Entry ~A :git must be a list of plists" id))
    (%entry-world entry)
    (append (list :id id
                  :created-at created-at
                  :description (or description "")
                  :blob blob
                  :sha256 sha256
                  :size-bytes size-bytes)
            (when abi (list :abi-requires abi))
            (when git (list :git git)))))

(defun %validate-index-channel (ch &key (allowed-arches *allowed-arches*))
  (%check-known-keys ch '(:name :slot :arch :latest :entries) "channel")
  (let ((name (getf ch :name))
        (slot (getf ch :slot))
        (arch (getf ch :arch))
        (latest (getf ch :latest))
        (entries (getf ch :entries)))
    (unless (valid-channel-p name)
      (%herr 400 :invalid-schema "Invalid channel :name ~S" name))
    (unless (%valid-slot-p slot)
      (%herr 400 :invalid-schema "Invalid channel :slot ~S" slot))
    (unless (member arch allowed-arches :test #'eq)
      (%herr 400 :invalid-schema "Unsupported channel :arch ~S" arch))
    (unless (listp entries)
      (%herr 400 :invalid-schema "Channel ~A :entries must be a list" name))
    (let ((seen (make-hash-table :test #'equal))
          (norm nil))
      (dolist (e entries)
        (let* ((ne (%validate-index-entry e :allowed-arches allowed-arches))
               (eid (getf ne :id)))
          (when (gethash eid seen)
            (%herr 400 :invalid-schema "Duplicate entry :id ~S in channel ~A" eid name))
          (setf (gethash eid seen) t)
          (push ne norm)))
      (setf norm (nreverse norm))
      (when latest
        (unless (and (stringp latest) (gethash latest seen))
          (%herr 400 :invalid-schema "Channel ~A :latest ~S not found in entries" name latest)))
      (list :name name :slot slot :arch arch :latest latest :entries norm))))

(defun validate-registry-index (index &key (allowed-arches *allowed-arches*))
  (%check-known-keys index '(:version :registry :updated-at :channels) "registry index")
  (let ((version (getf index :version))
        (registry (getf index :registry))
        (updated-at (getf index :updated-at))
        (channels (getf index :channels)))
    (unless (eql version 1)
      (%herr 400 :invalid-schema "Unsupported index :version ~S (expected 1)" version))
    (unless (valid-slug-p registry)
      (%herr 400 :invalid-schema "Invalid :registry name ~S" registry))
    (unless (and (integerp updated-at) (>= updated-at 0))
      (%herr 400 :invalid-schema ":updated-at must be a non-negative integer"))
    (unless (listp channels)
      (%herr 400 :invalid-schema ":channels must be a list"))
    (let ((seen (make-hash-table :test #'equal))
          (norm nil))
      (dolist (ch channels)
        (let* ((nch (%validate-index-channel ch :allowed-arches allowed-arches))
               (cname (getf nch :name)))
          (when (gethash cname seen)
            (%herr 400 :invalid-schema "Duplicate channel ~S" cname))
          (setf (gethash cname seen) t)
          (push nch norm)))
      (list :version 1 :registry registry :updated-at updated-at :channels (nreverse norm)))))

(defun index-find-channel (index channel-name)
  (find channel-name (getf index :channels)
        :key (lambda (ch) (getf ch :name))
        :test #'string=))

(defun index-find-entry (channel &optional gen-id)
  (let ((target (or gen-id (getf channel :latest))))
    (when target
      (find target (getf channel :entries)
            :key (lambda (e) (getf e :id))
            :test #'string=))))

(defun index-upsert-entry (index &key channel slot arch entry (set-latest t)
                                 (updated-at (get-universal-time))
                                 (allowed-arches *allowed-arches*))
  (let* ((norm-index (validate-registry-index index :allowed-arches allowed-arches))
         (norm-entry (%validate-index-entry entry :allowed-arches allowed-arches))
         (eid (getf norm-entry :id))
         (existing (index-find-channel norm-index channel))
         (new-channels nil))
    (if existing
        (progn
          (when (and slot (not (eq slot (getf existing :slot))))
            (%herr 409 :channel-conflict "Channel ~A has :slot ~S, cannot publish :slot ~S"
                   channel (getf existing :slot) slot))
          (when (and arch (not (eq arch (getf existing :arch))))
            (%herr 409 :channel-conflict "Channel ~A has :arch ~S, cannot publish :arch ~S"
                   channel (getf existing :arch) arch))
          (let ((prior (index-find-entry existing eid)))
            (when (and prior (or (%entry-world prior) (%entry-world norm-entry))
                       (or (not (equal (getf prior :sha256) (getf norm-entry :sha256)))
                           (not (equal (%entry-world prior) (%entry-world norm-entry)))))
              (%herr 409 :world-conflict "A saved world id cannot be reassigned. Publish a new id.")))
          (let* ((filtered (remove eid (getf existing :entries)
                                   :key (lambda (e) (getf e :id))
                                   :test #'string=))
                 (updated (list :name channel
                                :slot (getf existing :slot)
                                :arch (getf existing :arch)
                                :latest (if set-latest eid (or (getf existing :latest) eid))
                                :entries (cons norm-entry filtered))))
            (setf new-channels
                  (mapcar (lambda (ch)
                            (if (string= (getf ch :name) channel) updated ch))
                          (getf norm-index :channels)))))
        (let ((created (list :name channel
                             :slot slot
                             :arch arch
                             :latest eid
                             :entries (list norm-entry))))
          (setf new-channels (append (getf norm-index :channels) (list created)))))
    (validate-registry-index
     (list :version 1
           :registry (getf norm-index :registry)
           :updated-at updated-at
           :channels new-channels)
     :allowed-arches allowed-arches)))

;;; ---------------------------------------------------------------------------
;;; Server Configuration Schema (`config.sexp`)
;;; ---------------------------------------------------------------------------

(defparameter *allowed-roles* '(:read :publish :promote :gc :admin))

(defun %validate-token-entry (tok)
  (%check-known-keys tok '(:name :sha256 :roles :channels :enabled) "token entry")
  (let ((name (getf tok :name))
        (sha (getf tok :sha256))
        (roles (getf tok :roles))
        (channels (if (%plist-has-key-p tok :channels) (getf tok :channels) '("*")))
        (enabled (if (%plist-has-key-p tok :enabled) (getf tok :enabled) t)))
    (unless (valid-slug-p name)
      (%herr 400 :invalid-config "Invalid token :name ~S" name))
    (unless (valid-sha256-p sha)
      (%herr 400 :invalid-config "Token ~A :sha256 must be 64 lowercase hex chars" name))
    (unless (and (listp roles) (plusp (length roles))
                 (every (lambda (r) (member r *allowed-roles* :test #'eq)) roles))
      (%herr 400 :invalid-config "Token ~A :roles must be a non-empty subset of ~S" name *allowed-roles*))
    (unless (and (listp channels) (every #'stringp channels))
      (%herr 400 :invalid-config "Token ~A :channels must be a list of glob strings" name))
    (unless (typep enabled 'boolean)
      (%herr 400 :invalid-config "Token ~A :enabled must be T or NIL" name))
    (list :name name :sha256 sha :roles roles :channels channels :enabled enabled)))

(defun validate-server-config (cfg)
  "Validate and normalize a Herbarium server `config.sexp` plist."
  (%check-known-keys cfg
                     '(:version :registry :bind :port :root-dir :signing-key
                       :public-read :max-blob-bytes :tokens)
                     "server config")
  (let ((version (getf cfg :version))
        (registry (or (getf cfg :registry) "lan"))
        (bind (or (getf cfg :bind) "127.0.0.1"))
        (port (or (getf cfg :port) 8740))
        (root-dir (getf cfg :root-dir))
        (signing-key (getf cfg :signing-key))
        (public-read (if (%plist-has-key-p cfg :public-read) (getf cfg :public-read) t))
        (max-blob (or (getf cfg :max-blob-bytes) (* 2 1024 1024 1024)))
        (tokens (getf cfg :tokens)))
    (unless (eql version 1)
      (%herr 400 :invalid-config "Unsupported config :version ~S (expected 1)" version))
    (unless (valid-slug-p registry)
      (%herr 400 :invalid-config "Invalid :registry ~S" registry))
    (unless (and (stringp bind) (plusp (length bind)))
      (%herr 400 :invalid-config ":bind must be a non-empty IPv4 address string"))
    (unless (and (integerp port) (<= 0 port 65535))
      (%herr 400 :invalid-config ":port must be an integer 0..65535"))
    (unless (and (stringp root-dir) (plusp (length root-dir)) (not (search ".." root-dir)))
      (%herr 400 :invalid-config ":root-dir must be a safe non-empty path"))
    (when (and signing-key (not (stringp signing-key)))
      (%herr 400 :invalid-config ":signing-key must be a path string or NIL"))
    (unless (typep public-read 'boolean)
      (%herr 400 :invalid-config ":public-read must be T or NIL"))
    (unless (and (integerp max-blob) (plusp max-blob))
      (%herr 400 :invalid-config ":max-blob-bytes must be a positive integer"))
    (unless (listp tokens)
      (%herr 400 :invalid-config ":tokens must be a list"))
    (list :version 1
          :registry registry
          :bind bind
          :port port
          :root-dir (string-right-trim "/" root-dir)
          :signing-key signing-key
          :public-read public-read
          :max-blob-bytes max-blob
          :tokens (mapcar #'%validate-token-entry tokens))))

(defun read-server-config-string (text)
  (validate-server-config (read-pure-sexp-string text)))

(defun read-server-config (path)
  (validate-server-config (read-pure-sexp-file path)))
