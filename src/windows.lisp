(in-package #:dns-backend-system)

;;; Windows through CFFI: GetAddrInfoW for addresses, DnsQuery_W for records.
;;; x64 layouts (windns.h, ws2def.h). Compiled and run only on Windows.

(cffi:define-foreign-library ws2-32
  (:windows "ws2_32.dll"))

(cffi:define-foreign-library dnsapi
  (:windows "dnsapi.dll"))

(cffi:use-foreign-library ws2-32)
(cffi:use-foreign-library dnsapi)

(defconstant +af-unspec+ 0)
(defconstant +af-inet+ 2)
(defconstant +af-inet6+ 23)
(defconstant +sock-stream+ 1)
(defconstant +wsadata-size+ 512)        ; sizeof (WSADATA) is 408 on x64
;; DNS_QUERY_BYPASS_CACHE: right after getaddrinfo fails for a name, the DNS client's
;; cache answers DnsQuery_W for that name with ERROR_TIMEOUT at once (dns-backend-system#2).
;; res_nquery has no cache either.
(defconstant +dns-query-options+ #x8)
(defconstant +dns-free-record-list+ 1)
(defconstant +dns-section-answer+ 1)

;; ADDRINFOW: ai_addrlen is a size_t; ai_canonname before ai_addr.
(cffi:defcstruct addrinfo
  (flags :int)
  (family :int)
  (socktype :int)
  (protocol :int)
  (addrlen :size)
  (canonname :pointer)
  (addr :pointer)
  (next :pointer))

(cffi:defcfun ("WSAStartup" %wsa-startup :convention :stdcall) :int
  (version :uint16) (data :pointer))

(cffi:defcfun ("WSACleanup" %wsa-cleanup :convention :stdcall) :int)

(cffi:defcfun ("GetAddrInfoW" %get-addr-info-w :convention :stdcall) :int
  (node (:string :encoding :utf-16le)) (service :pointer) (hints :pointer)
  (result :pointer))

(cffi:defcfun ("FreeAddrInfoW" %free-addr-info-w :convention :stdcall) :void
  (addrinfo :pointer))

(cffi:defcfun ("DnsQuery_W" %dns-query-w :convention :stdcall) :int32
  (name (:string :encoding :utf-16le)) (type :uint16) (options :uint32)
  (extra :pointer) (results :pointer) (reserved :pointer))

(cffi:defcfun ("DnsRecordListFree" %dns-record-list-free :convention :stdcall) :void
  (records :pointer) (free-type :int))

(defun foreign-octets (pointer offset count)
  "COUNT octets at POINTER + OFFSET, as a fresh octet vector."
  (let ((octets (make-array count :element-type '(unsigned-byte 8))))
    (dotimes (i count octets)
      (setf (aref octets i) (cffi:mem-aref pointer :uint8 (+ offset i))))))

(defun call-with-winsock (function)
  "Call FUNCTION between WSAStartup and WSACleanup (counted, so per call is safe)."
  (cffi:with-foreign-pointer (data +wsadata-size+)
    (let ((code (%wsa-startup #x0202 data)))
      (if (/= code 0)
          (values '() (native-status :gai code))
          (unwind-protect (funcall function)
            (%wsa-cleanup))))))

(defun addrinfo-address (ai)
  "The ip-protocol address of one ADDRINFOW entry, or NIL for another family."
  (let ((family (cffi:foreign-slot-value ai '(:struct addrinfo) 'family))
        (sockaddr (cffi:foreign-slot-value ai '(:struct addrinfo) 'addr)))
    (cond ((cffi:null-pointer-p sockaddr) nil)
          ((= family +af-inet+) (ip-protocol:ip-from-octets (foreign-octets sockaddr 4 4)))
          ((= family +af-inet6+) (ip-protocol:ip-from-octets (foreign-octets sockaddr 8 16))))))

(defun os-addresses (name family)
  "GetAddrInfoW for NAME in FAMILY (:IPV4, :IPV6 or :ANY), no AI_ADDRCONFIG.
Returns (values addresses status), addresses in the OS's order."
  (call-with-winsock
   (lambda ()
     (cffi:with-foreign-objects ((hints '(:struct addrinfo)) (result :pointer))
       (dotimes (i (cffi:foreign-type-size '(:struct addrinfo)))
         (setf (cffi:mem-aref hints :uint8 i) 0))
       (setf (cffi:foreign-slot-value hints '(:struct addrinfo) 'family)
             (ecase family (:ipv4 +af-inet+) (:ipv6 +af-inet6+) (:any +af-unspec+))
             (cffi:foreign-slot-value hints '(:struct addrinfo) 'socktype) +sock-stream+
             (cffi:mem-ref result :pointer) (cffi:null-pointer))
       (unwind-protect
            (let ((code (%get-addr-info-w name (cffi:null-pointer) hints result)))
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
             (%free-addr-info-w head))))))))

;;; DnsQuery_W. DNS_RECORDW on x64: pNext 0, pName 8, wType 16, wDataLength 18,
;;; Flags 20 (section in bits 0-1), dwTtl 24, dwReserved 28, Data 32.

(defun wide-string (pointer)
  (if (cffi:null-pointer-p pointer)
      ""
      (cffi:foreign-string-to-lisp pointer :encoding :utf-16le)))

(defun data-string (record offset)
  (wide-string (cffi:mem-ref record :pointer (+ 32 offset))))

(defun data-word (record offset)
  (cffi:mem-ref record :uint16 (+ 32 offset)))

(defun data-dword (record offset)
  (cffi:mem-ref record :uint32 (+ 32 offset)))

(defun dns-record-record (record name)
  "A dns-protocol record for one DNS_RECORDW. Types without a DNS_*_DATAW struct here
hold their RDATA in Data, wDataLength octets."
  (let* ((type (rr-type-keyword (cffi:mem-ref record :uint16 16)))
         (ttl (cffi:mem-ref record :uint32 24))
         (owner (let ((p (cffi:mem-ref record :pointer 8)))
                  (if (cffi:null-pointer-p p) name (wide-string p)))))
    (case type
      (:a (make-record :a owner :ttl ttl
                       :address (ip-protocol:ip-from-octets (foreign-octets record 32 4))))
      (:aaaa (make-record :aaaa owner :ttl ttl
                          :address (ip-protocol:ip-from-octets (foreign-octets record 32 16))))
      ((:cname :ns :ptr) (make-record type owner :ttl ttl :target (data-string record 0)))
      ;; DNS_MX_DATAW: pNameExchange, wPreference.
      (:mx (make-record :mx owner :ttl ttl :exchange (data-string record 0)
                        :preference (data-word record 8)))
      ;; DNS_SRV_DATAW: pNameTarget, wPriority, wWeight, wPort.
      (:srv (make-record :srv owner :ttl ttl :target (data-string record 0)
                         :priority (data-word record 8)
                         :weight (data-word record 10)
                         :port (data-word record 12)))
      ;; DNS_TXT_DATAW: dwStringCount, then PWSTR pStringArray[] at 8.
      (:txt (make-record :txt owner :ttl ttl
                         :data (loop for i below (data-dword record 0)
                                     collect (wide-string
                                              (cffi:mem-ref record :pointer
                                                            (+ 40 (* 8 i)))))))
      ;; DNS_SOA_DATAW: two names, then five DWORDs.
      (:soa (make-record :soa owner :ttl ttl :mname (data-string record 0)
                         :rname (data-string record 8)
                         :serial (data-dword record 16)
                         :refresh (data-dword record 20)
                         :retry (data-dword record 24)
                         :expire (data-dword record 28)
                         :minimum (data-dword record 32)))
      ;; CAA, HTTPS, SVCB, ...: wDataLength octets of wire RDATA.
      (t (make-record type owner :ttl ttl
                                 :rdata (foreign-octets record 32 (cffi:mem-ref record :uint16 18)))))))

(defun os-records (name type class)
  "DnsQuery_W for NAME and TYPE in class IN. Returns (values records status).
Another class, or status 0 with no record of TYPE, is :FAILURE."
  (if (not (eq class :in))
      (values nil :failure)
      (cffi:with-foreign-object (results :pointer)
        (setf (cffi:mem-ref results :pointer) (cffi:null-pointer))
        (unwind-protect
             (let ((code (%dns-query-w name (rr-type-code type) +dns-query-options+
                                       (cffi:null-pointer) results (cffi:null-pointer))))
               (if (/= code 0)
                   (values nil (native-status :windows code))
                   (let ((records
                           (loop for record = (cffi:mem-ref results :pointer)
                                   then (cffi:mem-ref record :pointer 0)
                                 until (cffi:null-pointer-p record)
                                 when (= (logand (cffi:mem-ref record :uint32 20) 3)
                                         +dns-section-answer+)
                                   collect (dns-record-record record name))))
                     ;; Status 0 and no record of TYPE: the OS dropped a type it does not know (Windows
                     ;; Server 2022 does, for CAA, HTTPS, ...). An empty answer has its own status, 9501.
                     (if (find type records :key #'record-type)
                         (values records :ok)
                         (values nil :failure)))))
          (let ((head (cffi:mem-ref results :pointer)))
            (unless (cffi:null-pointer-p head)
              (%dns-record-list-free head +dns-free-record-list+)))))))
