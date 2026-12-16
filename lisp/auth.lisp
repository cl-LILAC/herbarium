(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Pluggable Auth Protocol & Scoped SHA-256 Bearer Token Provider
;;; ---------------------------------------------------------------------------

(defclass herbarium-auth-provider ()
  ((public-read-p :initarg :public-read-p :reader auth-public-read-p :initform t))
  (:documentation "Base CLOS protocol class for pluggable Herbarium authorization."))

(defgeneric authorize-request (auth raw-token action &key channel)
  (:documentation "Authorize ACTION (:read, :publish, :promote, :gc, :admin) on optional CHANNEL.
Returns (values allowed-p principal-or-nil reason-or-nil status-code)."))

(defun channel-glob-match-p (pattern channel)
  "Simple '*' wildcard glob matcher for channel ACLs (e.g. \"desktop/*\", \"*\", exact match)."
  (unless (and (stringp pattern) (stringp channel))
    (return-from channel-glob-match-p nil))
  (let ((plen (length pattern))
        (clen (length channel)))
    (labels ((match (pidx cidx)
               (cond
                 ((and (= pidx plen) (= cidx clen)) t)
                 ((= pidx plen) nil)
                 ((char= (char pattern pidx) #\*)
                  (or (match (1+ pidx) cidx)
                      (and (< cidx clen) (match pidx (1+ cidx)))))
                 ((= cidx clen) nil)
                 ((char= (char pattern pidx) (char channel cidx))
                  (match (1+ pidx) (1+ cidx)))
                 (t nil))))
      (match 0 0))))

(defclass sexp-token-auth (herbarium-auth-provider)
  ((tokens :initarg :tokens :reader auth-tokens :initform nil))
  (:documentation "Pure-data SHA-256-hashed bearer token auth with roles and channel globs."))

(defun make-sexp-token-auth (&key (public-read-p t) (tokens nil))
  (make-instance 'sexp-token-auth
                 :public-read-p (and public-read-p t)
                 :tokens (mapcar #'%validate-token-entry tokens)))

(defun %token-allows-role-p (entry action)
  (let ((roles (getf entry :roles)))
    (or (member :admin roles :test #'eq)
        (member action roles :test #'eq))))

(defun %token-allows-channel-p (entry channel)
  (or (null channel)
      (some (lambda (pat) (channel-glob-match-p pat channel))
            (getf entry :channels))))

(defmethod authorize-request ((auth sexp-token-auth) raw-token action &key channel)
  (when (and (eq action :read) (auth-public-read-p auth))
    (return-from authorize-request (values t "public" nil 200)))
  (when (or (null raw-token) (zerop (length raw-token)))
    (return-from authorize-request
      (values nil nil "Missing bearer token" 401)))
  (let* ((digest (hash-bearer-token raw-token))
         (matched nil))
    ;; Scan all enabled tokens without short-circuiting match timing
    (dolist (entry (auth-tokens auth))
      (when (and (getf entry :enabled)
                 (constant-time-string= digest (getf entry :sha256)))
        (setf matched entry)))
    (unless matched
      (return-from authorize-request
        (values nil nil "Invalid bearer token" 401)))
    (unless (%token-allows-role-p matched action)
      (return-from authorize-request
        (values nil (getf matched :name)
                (format nil "Token ~A lacks role ~(~A~)" (getf matched :name) action)
                403)))
    (unless (%token-allows-channel-p matched channel)
      (return-from authorize-request
        (values nil (getf matched :name)
                (format nil "Token ~A is not authorized for channel ~A"
                        (getf matched :name) channel)
                403)))
    (values t (getf matched :name) nil 200)))
