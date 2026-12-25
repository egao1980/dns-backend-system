(in-package #:dns-backend-system/tests)

;;; Windows only: DNS_RECORDW layouts read by dns-record-record (x64 offsets).

(defun call-with-dns-record (type-code data-length data function)
  "Call FUNCTION with a zeroed DNS_RECORDW: wType TYPE-CODE, wDataLength DATA-LENGTH,
answer section, TTL 300, no pName, the octets DATA at Data."
  (let ((size (+ 32 (max 16 (length data)))))
    (cffi:with-foreign-pointer (record size)
      (dotimes (i size) (setf (cffi:mem-aref record :uint8 i) 0))
      (setf (cffi:mem-ref record :uint16 16) type-code
            (cffi:mem-ref record :uint16 18) data-length
            (cffi:mem-ref record :uint32 20) 1
            (cffi:mem-ref record :uint32 24) 300)
      (loop for octet across data
            for i from 32
            do (setf (cffi:mem-aref record :uint8 i) octet))
      (funcall function record))))

(deftest windows-record-a
  (call-with-dns-record
   1 4 #(192 0 2 1)
   (lambda (record)
     (let ((r (dns-backend-system::dns-record-record record "example.com")))
       (ok (eq :a (record-type r)))
       (ok (= 300 (record-ttl r)))
       (ok (string= "192.0.2.1" (rdata-text r)))))))

(deftest windows-record-rdata-types
  ;; CAA 0 issue "pki.goog": no DNS_*_DATAW struct, Data holds the wire RDATA.
  (let ((caa #(0 5 105 115 115 117 101 112 107 105 46 103 111 111 103)))
    (call-with-dns-record
     257 (length caa) caa
     (lambda (record)
       (let ((r (dns-backend-system::dns-record-record record "google.com")))
         (ok (eq :caa (record-type r)))
         (ok (= 300 (record-ttl r)))
         (ok (string= "\\# 15 00056973737565706b692e676f6f67" (rdata-text r))))))))
