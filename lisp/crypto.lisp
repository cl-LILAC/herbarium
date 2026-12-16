(in-package #:herbarium)

;;; ---------------------------------------------------------------------------
;;; Cryptography: Pure-CL SHA-256 (FIPS 180-4), Constant-Time Compare,
;;; CSPRNG Token Generation, and OpenSSH Ed25519 (`ssh-keygen -Y`) Sign/Verify
;;; ---------------------------------------------------------------------------

(defparameter *sha256-k*
  (make-array 64 :element-type '(unsigned-byte 32)
                 :initial-contents
                 '(#x428a2f98 #x71374491 #xb5c0fbcf #xe9b5dba5
                   #x3956c25b #x59f111f1 #x923f82a4 #xab1c5ed5
                   #xd807aa98 #x12835b01 #x243185be #x550c7dc3
                   #x72be5d74 #x80deb1fe #x9bdc06a7 #xc19bf174
                   #xe49b69c1 #xefbe4786 #x0fc19dc6 #x240ca1cc
                   #x2de92c6f #x4a7484aa #x5cb0a9dc #x76f988da
                   #x983e5152 #xa831c66d #xb00327c8 #xbf597fc7
                   #xc6e00bf3 #xd5a79147 #x06ca6351 #x14292967
                   #x27b70a85 #x2e1b2138 #x4d2c6dfc #x53380d13
                   #x650a7354 #x766a0abb #x81c2c92e #x92722c85
                   #xa2bfe8a1 #xa81a664b #xc24b8b70 #xc76c51a3
                   #xd192e819 #xd6990624 #xf40e3585 #x106aa070
                   #x19a4c116 #x1e376c08 #x2748774c #x34b0bcb5
                   #x391c0cb3 #x4ed8aa4a #x5b9cca4f #x682e6ff3
                   #x748f82ee #x78a5636f #x84c87814 #x8cc70208
                   #x90befffa #xa4506ceb #xbef9a3f7 #xc67178f2)))

(declaim (inline %u32 %rotr32))
(defun %u32 (x) (logand x #xffffffff))
(defun %rotr32 (x n)
  (logior (ash x (- n)) (%u32 (ash x (- 32 n)))))

(defun sha256-octets-hex (octets)
  "Compute the lowercase 64-char SHA-256 hex digest of a byte vector (pure Common Lisp)."
  (let* ((len (length octets))
         (bit-len (* len 8))
         (pad-len (let ((rem (mod (+ len 9) 64)))
                    (+ len 9 (if (zerop rem) 0 (- 64 rem)))))
         (msg (make-array pad-len :element-type '(unsigned-byte 8) :initial-element 0))
         (w (make-array 64 :element-type '(unsigned-byte 32) :initial-element 0))
         (h0 #x6a09e667) (h1 #xbb67ae85) (h2 #x3c6ef372) (h3 #xa54ff53a)
         (h4 #x510e527f) (h5 #x9b05688c) (h6 #x1f83d9ab) (h7 #x5be0cd19))
    (replace msg octets)
    (setf (aref msg len) #x80)
    (loop for i from 0 below 8
          do (setf (aref msg (- pad-len 1 i))
                   (logand (ash bit-len (* -8 i)) #xff)))
    (loop for chunk from 0 below pad-len by 64 do
      (loop for i from 0 below 16
            for off = (+ chunk (* i 4))
            do (setf (aref w i)
                     (logior (ash (aref msg off) 24)
                             (ash (aref msg (+ off 1)) 16)
                             (ash (aref msg (+ off 2)) 8)
                             (aref msg (+ off 3)))))
      (loop for i from 16 below 64 do
        (let* ((w15 (aref w (- i 15)))
               (w2 (aref w (- i 2)))
               (s0 (logxor (%rotr32 w15 7) (%rotr32 w15 18) (ash w15 -3)))
               (s1 (logxor (%rotr32 w2 17) (%rotr32 w2 19) (ash w2 -10))))
          (setf (aref w i)
                (%u32 (+ (aref w (- i 16)) s0 (aref w (- i 7)) s1)))))
      (let ((a h0) (b h1) (c h2) (d h3) (e h4) (f h5) (g h6) (h h7))
        (loop for i from 0 below 64 do
          (let* ((s1 (logxor (%rotr32 e 6) (%rotr32 e 11) (%rotr32 e 25)))
                 (ch (logxor (logand e f) (logand (%u32 (lognot e)) g)))
                 (temp1 (%u32 (+ h s1 ch (aref *sha256-k* i) (aref w i))))
                 (s0 (logxor (%rotr32 a 2) (%rotr32 a 13) (%rotr32 a 22)))
                 (maj (logxor (logand a b) (logand a c) (logand b c)))
                 (temp2 (%u32 (+ s0 maj))))
            (setf h g g f f e e (%u32 (+ d temp1))
                  d c c b b a a (%u32 (+ temp1 temp2)))))
        (setf h0 (%u32 (+ h0 a)) h1 (%u32 (+ h1 b))
              h2 (%u32 (+ h2 c)) h3 (%u32 (+ h3 d))
              h4 (%u32 (+ h4 e)) h5 (%u32 (+ h5 f))
              h6 (%u32 (+ h6 g)) h7 (%u32 (+ h7 h)))))
    (string-downcase
     (format nil "~8,'0X~8,'0X~8,'0X~8,'0X~8,'0X~8,'0X~8,'0X~8,'0X"
             h0 h1 h2 h3 h4 h5 h6 h7))))

(defun sha256-string-hex (str)
  "Compute the lowercase 64-char SHA-256 hex digest of UTF-8 string STR."
  (sha256-octets-hex (sb-ext:string-to-octets str :external-format :utf-8)))

(defun constant-time-string= (a b)
  "Constant-time equality check for equal-length ASCII/UTF-8 strings."
  (and (stringp a)
       (stringp b)
       (= (length a) (length b))
       (let ((diff 0))
         (loop for i from 0 below (length a)
               do (setf diff (logior diff (logxor (char-code (char a i))
                                                  (char-code (char b i))))))
         (zerop diff))))

(defun generate-random-token (&key (bytes 32))
  "Read BYTES cryptographically random bytes from /dev/urandom and return lowercase hex."
  (let ((buf (make-array bytes :element-type '(unsigned-byte 8))))
    (with-open-file (in "/dev/urandom" :direction :input :element-type '(unsigned-byte 8))
      (let ((n (read-sequence buf in)))
        (unless (= n bytes)
          (%herr 500 :rng-error "Short read from /dev/urandom"))))
    (string-downcase
     (with-output-to-string (out)
       (loop for b across buf
             do (format out "~2,'0x" b))))))

(defun hash-bearer-token (token)
  "Hash a raw bearer token into its stored SHA-256 hex representation."
  (sha256-string-hex token))

;;; ---------------------------------------------------------------------------
;;; Explicit-argv subprocesses (zero /bin/sh) for file SHA-256 & Ed25519
;;; ---------------------------------------------------------------------------

(defparameter *tool-search-paths* '("/usr/local/bin" "/usr/bin" "/bin"))

(defun %find-program (name)
  (if (and (stringp name) (plusp (length name)) (char= (char name 0) #\/))
      (when (%exists-p name) name)
      (loop for dir in *tool-search-paths*
            for cand = (format nil "~A/~A" dir name)
            when (%exists-p cand) do (return cand))))

(defun %run-program (program args &key input (check t))
  (let ((exe (%find-program program)))
    (unless exe
      (%herr 500 :missing-tool "Required system tool not found: ~A" program))
    (let ((stdout "") (stderr "") (code 1)
          (in-arg (when input (sb-ext:parse-native-namestring input))))
      (with-output-to-string (out-s)
        (with-output-to-string (err-s)
          (let ((proc (sb-ext:run-program exe args
                                          :input in-arg
                                          :output out-s
                                          :error err-s
                                          :search nil
                                          :wait t)))
            (setf code (sb-ext:process-exit-code proc)))
          (setf stderr (get-output-stream-string err-s)))
        (setf stdout (get-output-stream-string out-s)))
      (when (and check (not (zerop code)))
        (%herr 500 :exec-failed "Command failed (exit ~D): ~A (~A)"
               code exe (%trim (if (plusp (length stderr)) stderr stdout))))
      (values code stdout stderr))))

(defun compute-file-sha256 (path)
  "Compute the lowercase 64-char SHA-256 hex digest of PATH via `sha256sum`."
  (unless (%file-p path)
    (%herr 404 :not-found "Cannot hash missing file: ~A" path))
  (multiple-value-bind (rc out err)
      (%run-program "sha256sum" (list "--" path) :check nil)
    (unless (zerop rc)
      (%herr 500 :checksum-error "sha256sum failed: ~A" (%trim err)))
    (let* ((trimmed (%trim out))
           (sp (position #\Space trimmed))
           (hex (string-downcase (if sp (subseq trimmed 0 sp) trimmed))))
      (unless (valid-sha256-p hex)
        (%herr 500 :checksum-error "Unexpected sha256sum output: ~S" trimmed))
      hex)))

(defun sign-index-file (index-path private-key-path
                        &key output-sig-path (namespace *signature-namespace*))
  "Sign INDEX-PATH with OpenSSH Ed25519 PRIVATE-KEY-PATH via `ssh-keygen -Y sign`."
  (unless (%file-p index-path)
    (%herr 500 :sign-error "Index file missing: ~A" index-path))
  (unless (%file-p private-key-path)
    (%herr 500 :sign-error "Signing private key missing: ~A" private-key-path))
  (let* ((sig-dest (or output-sig-path (format nil "~A.sig" index-path)))
         (tmp-dir (%make-temp-dir "herbarium-sign"))
         (staged (format nil "~A/index.sexp" tmp-dir))
         (staged-sig (format nil "~A/index.sexp.sig" tmp-dir)))
    (unwind-protect
         (progn
           (%copy-file-binary index-path staged #o600)
           (%run-program "ssh-keygen"
                         (list "-Y" "sign" "-f" private-key-path "-n" namespace staged)
                         :check t)
           (unless (%file-p staged-sig)
             (%herr 500 :sign-error "ssh-keygen produced no signature file"))
           (%write-text-atomic sig-dest (%read-text-file staged-sig) :mode #o644)
           sig-dest)
      (%remove-tree tmp-dir))))

(defun verify-index-signature (index-path sig-path trusted-keys
                               &key (namespace *signature-namespace*))
  "Verify SIG-PATH over INDEX-PATH against TRUSTED-KEYS (fail-closed)."
  (when (null trusted-keys)
    (%herr 403 :verify-failed "No trusted keys configured"))
  (unless (and (%file-p index-path) (%file-p sig-path))
    (%herr 403 :verify-failed "Missing index or signature file"))
  (let* ((tmp-dir (%make-temp-dir "herbarium-verify"))
         (allowed (format nil "~A/allowed_signers" tmp-dir)))
    (unwind-protect
         (progn
           (with-open-file (out (sb-ext:parse-native-namestring allowed)
                                :direction :output :if-exists :supersede
                                :external-format :utf-8)
             (loop for key in trusted-keys
                   for idx from 1
                   do (format out "herbarium-signer-~D ~A~%" idx (%trim key))))
           (sb-posix:chmod allowed #o600)
           (multiple-value-bind (rc-fp out-fp)
               (%run-program "ssh-keygen"
                             (list "-Y" "find-principals" "-f" allowed "-s" sig-path)
                             :check nil)
             (let* ((trimmed (%trim out-fp))
                    (nl (position #\Newline trimmed))
                    (principal (if nl (subseq trimmed 0 nl) trimmed)))
               (when (or (not (zerop rc-fp)) (zerop (length principal)))
                 (%herr 403 :verify-failed "Signature key is not trusted"))
               (multiple-value-bind (rc-v out-v err-v)
                   (%run-program "ssh-keygen"
                                 (list "-Y" "verify" "-f" allowed "-I" principal
                                       "-n" namespace "-s" sig-path)
                                 :input index-path
                                 :check nil)
                 (unless (zerop rc-v)
                   (%herr 403 :verify-failed "Signature verification failed: ~A" (%trim err-v)))
                 (list :verified t :principal principal :detail (%trim out-v))))))
      (%remove-tree tmp-dir))))
