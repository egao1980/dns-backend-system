(in-package #:dns-backend-system)

;;; The resolver, the seam and the response. No foreign code here: each platform file
;;; defines OS-ADDRESSES and OS-RECORDS, which the default methods call.

(defclass system-resolver (dns-resolver)
  ()
  (:documentation "A DNS-RESOLVER that asks the operating system: getaddrinfo
(GetAddrInfoW, InetAddress on ABCL) for A and AAAA in class IN, res_nquery (DnsQuery_W,
JNDI on ABCL) for everything else. The OS applies its own search list, hosts file and
servers. SYSTEM-LOOKUP-ADDRESSES and SYSTEM-LOOKUP-RECORDS are the seam: a subclass
that specializes them feeds answers through the same path as the OS."))

(defun make-system-resolver (&key cache)
  "A new SYSTEM-RESOLVER. CACHE is as for DNS-RESOLVER: NIL, T (a fresh DNS-CACHE) or
a DNS-CACHE."
  (make-instance 'system-resolver :cache cache))

(defgeneric system-lookup-addresses (resolver name family)
  (:documentation "Ask for the addresses of NAME in FAMILY, :IPV4 or :IPV6.
Returns (values addresses status): ADDRESSES a list of ip-protocol addresses, STATUS
one of :OK, :NAME-ERROR, :NO-DATA, :AGAIN, :FAILURE. The default method asks the OS
(getaddrinfo, GetAddrInfoW, InetAddress) with no AI_ADDRCONFIG; before it reports
:NAME-ERROR it checks the other family, and reports :NO-DATA when that has addresses."))

(defgeneric system-lookup-records (resolver name type class)
  (:documentation "Ask for the records of NAME with TYPE and CLASS (keywords, or an
integer TYPE for an unknown type). Returns (values answer status): ANSWER is an
(unsigned-byte 8) vector holding a whole DNS response in wire form (res_nquery), or a
list of DNS-RECORDs (DnsQuery_W, JNDI), or NIL; STATUS as for SYSTEM-LOOKUP-ADDRESSES.
The default method asks the OS."))

(defun lookup-name (name)
  "NAME as text for the OS."
  (if (stringp name) name (name-text name)))

(defmethod system-lookup-addresses ((resolver system-resolver) name family)
  (check-type family (member :ipv4 :ipv6))
  (multiple-value-bind (addresses status) (os-addresses (lookup-name name) family)
    (cond ((and (eq status :ok) (null addresses))
           (values '() :no-data))
          ;; Some getaddrinfo say EAI_NONAME when only the other family exists.
          ((and (eq status :name-error)
                (eq (nth-value 1 (os-addresses (lookup-name name) :any)) :ok))
           (values '() :no-data))
          (t (values addresses status)))))

(defmethod system-lookup-records ((resolver system-resolver) name type class)
  (os-records (lookup-name name) type class))

(defmethod resolver-make-query ((resolver system-resolver) name type class)
  ;; The OS picks its own id and EDNS.
  (make-query name type :class class :id 0 :edns nil))

(defun reply (message rcode answers)
  "A response to MESSAGE: its id, opcode, RD and question; QR and RA set."
  (make-dns-message :id (dns-message-id message)
                    :qr t
                    :opcode (dns-message-opcode message)
                    :rd (dns-message-rd message)
                    :ra t
                    :rcode rcode
                    :questions (dns-message-questions message)
                    :answers answers))

(defun address-records (name type addresses)
  "One TYPE record per distinct address of ADDRESSES, first one kept, TTL 0."
  (loop with seen = '()
        for address in addresses
        unless (member address seen :test #'ip-protocol:ip-equal)
          do (push address seen)
          and collect (make-record type name :ttl 0 :address address)))

(defun outcome-response (message answer status)
  "The response to MESSAGE for what the OS said: ANSWER and STATUS."
  (let ((question (first (dns-message-questions message))))
    (ecase status
      (:again
       (error 'dns-timeout :name (dns-question-name question)
                           :rr-type (dns-question-type question)))
      (:ok
       (if (typep answer '(vector (unsigned-byte 8)))
           ;; Wire form: decode (DNS-FORMAT-ERROR passes through), keep the query's id.
           (let ((decoded (decode-message (coerce answer '(simple-array (unsigned-byte 8) (*))))))
             (setf (dns-message-id decoded) (dns-message-id message))
             decoded)
           (reply message :noerror answer)))
      (:no-data (reply message :noerror '()))
      (:name-error (reply message :nxdomain '()))
      (:failure (reply message :servfail '())))))

(defmethod resolver-query ((resolver system-resolver) message)
  (let ((question (first (dns-message-questions message))))
    (if (null question)
        (reply message :formerr '())
        (let ((name (dns-question-name question))
              (type (dns-question-type question))
              (class (dns-question-class question)))
          (if (and (member type '(:a :aaaa)) (eq class :in))
              (multiple-value-bind (addresses status)
                  (system-lookup-addresses resolver name (if (eq type :a) :ipv4 :ipv6))
                (outcome-response message (address-records name type addresses) status))
              (multiple-value-bind (answer status)
                  (system-lookup-records resolver name type class)
                (outcome-response message answer status)))))))
