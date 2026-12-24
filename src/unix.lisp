(in-package #:dns-backend-system)

;;; macOS and Linux (glibc) through CFFI: getaddrinfo for addresses, res_nquery with a
;;; fresh res_state per call for records. 64-bit layouts.

(cffi:define-foreign-library libresolv
  (:darwin "libresolv.9.dylib")
  (:unix (:or "libresolv.so.2" "libresolv.so")))

(cffi:use-foreign-library libresolv)

(defconstant +af-unspec+ 0)
(defconstant +af-inet+ 2)
(defconstant +af-inet6+ #+darwin 30 #-darwin 10)
(defconstant +sock-stream+ 1)

;; BSD order: ai_canonname before ai_addr; glibc swaps them.
(cffi:defcstruct addrinfo
  (flags :int)
  (family :int)
  (socktype :int)
  (protocol :int)
  (addrlen :uint32)
  #-linux (canonname :pointer)
  (addr :pointer)
  #+linux (canonname :pointer)
  (next :pointer))

(cffi:defcfun ("getaddrinfo" %getaddrinfo) :int
  (node :string) (service :pointer) (hints :pointer) (result :pointer))

(cffi:defcfun ("freeaddrinfo" %freeaddrinfo) :void
  (addrinfo :pointer))

(defun foreign-octets (pointer offset count)
  "COUNT octets at POINTER + OFFSET, as a fresh octet vector."
  (let ((octets (make-array count :element-type '(unsigned-byte 8))))
    (dotimes (i count octets)
      (setf (aref octets i) (cffi:mem-aref pointer :uint8 (+ offset i))))))

(defun addrinfo-address (ai)
  "The ip-protocol address of one addrinfo entry, or NIL for another family."
  (let ((family (cffi:foreign-slot-value ai '(:struct addrinfo) 'family))
        (sockaddr (cffi:foreign-slot-value ai '(:struct addrinfo) 'addr)))
    ;; sin_addr is at 4 and sin6_addr at 8 whatever the OS's sa_family width.
    (cond ((cffi:null-pointer-p sockaddr) nil)
          ((= family +af-inet+) (ip-protocol:ip-from-octets (foreign-octets sockaddr 4 4)))
          ((= family +af-inet6+) (ip-protocol:ip-from-octets (foreign-octets sockaddr 8 16))))))

(defun os-addresses (name family)
  "getaddrinfo for NAME in FAMILY (:IPV4, :IPV6 or :ANY), no AI_ADDRCONFIG.
Returns (values addresses status), addresses in the OS's order."
  (cffi:with-foreign-objects ((hints '(:struct addrinfo)) (result :pointer))
    (dotimes (i (cffi:foreign-type-size '(:struct addrinfo)))
      (setf (cffi:mem-aref hints :uint8 i) 0))
    (setf (cffi:foreign-slot-value hints '(:struct addrinfo) 'family)
          (ecase family (:ipv4 +af-inet+) (:ipv6 +af-inet6+) (:any +af-unspec+))
          ;; One socket type, or every address comes back once per type.
          (cffi:foreign-slot-value hints '(:struct addrinfo) 'socktype) +sock-stream+
          (cffi:mem-ref result :pointer) (cffi:null-pointer))
    (unwind-protect
         (let ((code (%getaddrinfo name (cffi:null-pointer) hints result)))
           (if (/= code 0)
               (values '() (native-status :gai code))
               (values (loop for ai = (cffi:mem-ref result :pointer)
                               then (cffi:foreign-slot-value ai '(:struct addrinfo) 'next)
                             until (cffi:null-pointer-p ai)
                             for address = (addrinfo-address ai)
                             when address collect address)
                       :ok)))
      (let ((head (cffi:mem-ref result :pointer)))
        (unless (cffi:null-pointer-p head)
          (%freeaddrinfo head))))))

;;; res_nquery

(defparameter *resolv-names*
  #+darwin '(:ninit ("res_9_ninit") :nquery ("res_9_nquery") :nclose ("res_9_nclose"))
  ;; glibc >= 2.34 has the plain names (in libc); older ones only the __ names.
  #-darwin '(:ninit ("res_ninit" "__res_ninit")
             :nquery ("res_nquery" "__res_nquery")
             :nclose ("res_nclose" "__res_nclose"))
  "Foreign names of the per-state resolver functions, first found wins.")

;; Larger than sizeof (struct __res_state) on macOS (552) and glibc (568).
(defconstant +res-state-size+ 1024)
(defconstant +answer-size+ 65535)

(defun resolv-function (key name type)
  "The address of resolver function KEY, looked up per call (no pointer survives a
saved core)."
  (or (loop for foreign-name in (getf *resolv-names* key)
            for pointer = (cffi:foreign-symbol-pointer foreign-name)
            when pointer return pointer)
      (error 'dns-error :name name :rr-type type
                        :message (format nil "No ~{~A~^ or ~} in this process"
                                         (getf *resolv-names* key)))))

(defun last-h-errno (state)
  "res_nquery's h_errno after it returned -1, read per state or per thread."
  #+darwin (cffi:mem-ref state :int 496)  ; res_h_errno in struct __res_state
  #-darwin (progn state (cffi:mem-ref (cffi:foreign-funcall "__h_errno_location" :pointer) :int)))

(defun os-records (name type class)
  "res_nquery for NAME, TYPE and CLASS with a fresh res_state.
Returns (values answer status), ANSWER the response octets or NIL."
  (let ((ninit (resolv-function :ninit name type))
        (nquery (resolv-function :nquery name type))
        (nclose (resolv-function :nclose name type))
        (type-code (rr-type-code type))
        (class-code (rr-class-code class))
        (state (cffi:foreign-alloc :uint8 :count +res-state-size+ :initial-element 0))
        (answer (cffi:null-pointer))
        (open nil))
    (unwind-protect
         (if (/= 0 (cffi:foreign-funcall-pointer ninit () :pointer state :int))
             (values nil :failure)
             (progn
               (setf open t
                     answer (cffi:foreign-alloc :uint8 :count +answer-size+))
               (let ((length (cffi:with-foreign-string (dname name)
                               (cffi:foreign-funcall-pointer
                                nquery () :pointer state :pointer dname :int class-code
                                :int type-code :pointer answer :int +answer-size+ :int))))
                 (if (< length 0)
                     (let ((status (native-status :h-errno (last-h-errno state))))
                       ;; -1 with h_errno 0 (:ok) is still a failure
                       (values nil (if (eq status :ok) :failure status)))
                     (values (foreign-octets answer 0 (min length +answer-size+)) :ok)))))
      (when open
        (cffi:foreign-funcall-pointer nclose () :pointer state :void))
      (unless (cffi:null-pointer-p answer)
        (cffi:foreign-free answer))
      (cffi:foreign-free state))))
