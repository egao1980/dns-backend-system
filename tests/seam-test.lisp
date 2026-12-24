(in-package #:dns-backend-system/tests)

;;; The seam: fixed answers through the path the OS answers take. No network.

(defun call-names-equal (call kind name &rest more)
  (and (eq (first call) kind)
       (name-equal (second call) name)
       (equal (cddr call) more)))

(deftest raw-mx
  (let* ((r (fixed :records (list (raw "mx") :ok)))
         (records (resolve "example.com" :mx :resolver r))
         (sorted (sort (copy-list records) #'< :key #'mx-preference)))
    (ok (= 2 (length records)))
    (ok (every (lambda (x) (typep x 'mx-record)) records))
    (ok (equal (mapcar #'mx-preference sorted) '(10 20)))
    (ok (name-equal (mx-exchange (first sorted)) "mail.example.com"))
    (ok (name-equal (mx-exchange (second sorted)) "backup.example.com"))
    (ok (every (lambda (x) (eql (record-ttl x) 300)) records) "the TTL from the wire")
    (ok (= 1 (length (calls r))) "one OS call")
    (ok (call-names-equal (first (calls r)) :records "example.com" :mx :in))))

(deftest raw-response-takes-the-query-id
  (let* ((r (fixed :records (list (raw "mx") :ok)))
         (response (query (make-query "example.com" :mx :id 77 :edns nil) :resolver r)))
    (ok (eql (dns-message-id response) 77) "not the fixture's 4660")
    (ok (dns-message-qr response))
    (ok (eq (dns-message-rcode response) :noerror))
    (ok (= 2 (length (dns-message-answers response))))))

(deftest raw-txt
  (let ((records (resolve "example.com" :txt :resolver (fixed :records (list (raw "txt") :ok)))))
    (ok (= 1 (length records)))
    (ok (typep (first records) 'txt-record))
    (ok (equal (txt-strings (first records)) '("v=spf1 -all")))
    (ok (eql (record-ttl (first records)) 3600))))

(deftest raw-srv
  (let* ((records (resolve "_sip._tcp.example.com" :srv
                           :resolver (fixed :records (list (raw "srv") :ok))))
         (srv (first records)))
    (ok (= 1 (length records)))
    (ok (typep srv 'srv-record))
    (ok (equal (list (srv-priority srv) (srv-weight srv) (srv-port srv)) '(10 60 5060)))
    (ok (name-equal (srv-target srv) "sip.example.com"))))

(deftest raw-cname-to-mx
  (let ((records (resolve "alias.example.com" :mx
                          :resolver (fixed :records (list (raw "cname-mx") :ok)))))
    (ok (= 1 (length records)))
    (ok (name-equal (mx-exchange (first records)) "mail.example.com"))
    (ok (name-equal (record-name (first records)) "example.com"))))

(deftest raw-ptr
  (let* ((r (fixed :records (list (raw "ptr") :ok)))
         (names (reverse-lookup "192.0.2.1" :resolver r)))
    (ok (= 1 (length names)))
    (ok (name-equal (first names) "host.example.com"))
    (ok (call-names-equal (first (calls r)) :records "1.2.0.192.in-addr.arpa" :ptr :in))))

(deftest record-list-answer
  ;; DnsQuery_W and JNDI give records, not wire octets.
  (let* ((mx (make-record :mx "example.com" :ttl 60 :preference 5 :exchange "mx.example.com"))
         (r (fixed :records (list (list mx) :ok)))
         (records (resolve "example.com" :mx :resolver r))
         (response (query (make-query "example.com" :mx :id 9 :edns nil) :resolver r)))
    (ok (= 1 (length records)))
    (ok (eql (mx-preference (first records)) 5))
    (ok (name-equal (mx-exchange (first records)) "mx.example.com"))
    (ok (eql (record-ttl (first records)) 60))
    (ok (eql (dns-message-id response) 9))
    (ok (dns-message-qr response))
    (ok (dns-message-ra response))
    (ok (eq (dns-message-rcode response) :noerror))
    (ok (name-equal (dns-question-name (first (dns-message-questions response))) "example.com"))))

(deftest other-class-goes-to-records
  (let ((r (fixed :records (list (list (make-record :txt "version.bind" :class :ch
                                                    :data '("9.18")))
                                 :ok))))
    (setf *sink* (resolve "version.bind" :txt :class :ch :resolver r))
    (ok (call-names-equal (first (calls r)) :records "version.bind" :txt :ch))))

(deftest malformed-raw-answer
  (let ((r (fixed :records (list (make-array 3 :element-type '(unsigned-byte 8)
                                                :initial-contents '(1 2 3))
                                 :ok))))
    (ok (signals (setf *sink* (resolve "example.com" :mx :resolver r))
                 'dns-format-error))))

(deftest addresses-go-to-getaddrinfo
  (let* ((r (fixed :addresses `((:ipv4 ,(list (parse-ip "192.0.2.2") (parse-ip "192.0.2.1")
                                              (parse-ip "192.0.2.2"))
                                       :ok)
                                (:ipv6 () :no-data))))
         (records (resolve "host.example" :a :resolver r)))
    (ok (equal (texts records) '("192.0.2.2" "192.0.2.1")) "duplicates gone, OS order kept")
    (ok (every (lambda (x) (and (typep x 'a-record) (eql (record-ttl x) 0))) records))
    (ok (every (lambda (x) (name-equal (record-name x) "host.example")) records))
    (ok (= 1 (length (calls r))))
    (ok (call-names-equal (first (calls r)) :addresses "host.example" :ipv4))
    (ok (equal (mapcar #'ip-string (resolve-addresses "host.example" :resolver r))
               '("192.0.2.2" "192.0.2.1"))
        "AAAA :no-data is skipped")
    (ok (call-names-equal (first (calls r)) :addresses "host.example" :ipv6))
    (ok (notany (lambda (c) (eq (first c) :records)) (calls r)))))

(deftest aaaa-goes-to-getaddrinfo
  (let* ((r (fixed :addresses `((:ipv6 ,(list (parse-ip "2001:db8::1")) :ok))))
         (records (resolve "host.example" :aaaa :resolver r)))
    (ok (equal (texts records) '("2001:db8::1")))
    (ok (typep (first records) 'aaaa-record))
    (ok (call-names-equal (first (calls r)) :addresses "host.example" :ipv6))))
