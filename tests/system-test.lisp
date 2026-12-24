(in-package #:dns-backend-system/tests)

;;; The OS itself, offline: only localhost is reliable without a network.

(deftest resolver-shape
  (let ((r (make-system-resolver)))
    (ok (typep r 'system-resolver))
    (ok (typep r 'dns-resolver))
    (ok (null (resolver-cache r)) "no cache unless asked")
    (ok (typep (resolver-cache (make-system-resolver :cache t)) 'dns-cache))
    (ok (equal (resolver-candidate-names r "host") '("host"))
        "the OS applies its own search list")))

(deftest loading-sets-the-default-resolver
  (ok (typep *dns-resolver* 'system-resolver)
      "*DNS-RESOLVER* was NIL, so loading set it"))

(deftest queries-need-no-random-id
  (let ((q (resolver-make-query (make-system-resolver) "example.com" :mx :in)))
    (ok (eql (dns-message-id q) 0) "the OS sets its own id")
    (ok (null (dns-message-edns q)) "the OS sets its own EDNS")
    (ok (dns-message-rd q))
    (let ((question (first (dns-message-questions q))))
      (ok (name-equal (dns-question-name question) "example.com"))
      (ok (eq (dns-question-type question) :mx))
      (ok (eq (dns-question-class question) :in)))))

(deftest localhost-a
  (let ((records (resolve "localhost" :a :resolver (make-system-resolver))))
    (ok (consp records))
    (ok (every (lambda (r) (typep r 'a-record)) records))
    (ok (member "127.0.0.1" (texts records) :test #'string=))
    (ok (every (lambda (r) (eql (record-ttl r) 0)) records) "getaddrinfo has no TTL")
    (ok (every (lambda (r) (eq (record-class r) :in)) records))
    (ok (every (lambda (r) (name-equal (record-name r) "localhost")) records))
    (ok (= (length (texts records))
           (length (remove-duplicates (texts records) :test #'string=)))
        "one record per address")))

(deftest localhost-aaaa
  (let ((records (resolve "localhost" :aaaa :resolver (make-system-resolver))))
    (ok (every (lambda (r) (typep r 'aaaa-record)) records))
    (ok (member "::1" (texts records) :test #'string=))
    (ok (every (lambda (r) (eql (record-ttl r) 0)) records))))

(deftest localhost-addresses
  (let ((texts (mapcar #'ip-string
                       (resolve-addresses "localhost" :resolver (make-system-resolver)))))
    (ok (member "127.0.0.1" texts :test #'string=))
    (ok (member "::1" texts :test #'string=))
    (ok (< (position "127.0.0.1" texts :test #'string=)
           (position "::1" texts :test #'string=))
        "A before AAAA")))

(deftest synthesized-response
  (let* ((query (make-query "localhost" :a :id 4242 :edns nil))
         (response (query query :resolver (make-system-resolver))))
    (ok (typep response 'dns-message))
    (ok (eql (dns-message-id response) 4242))
    (ok (dns-message-qr response))
    (ok (dns-message-rd response))
    (ok (dns-message-ra response))
    (ok (eq (dns-message-rcode response) :noerror))
    (ok (= 1 (length (dns-message-questions response))))
    (ok (name-equal (dns-question-name (first (dns-message-questions response))) "localhost"))
    (ok (eq (dns-question-type (first (dns-message-questions response))) :a))
    (ok (member "127.0.0.1" (texts (dns-message-answers response)) :test #'string=))))

(deftest localhost-from-threads
  (let* ((r (make-system-resolver))
         (threads (loop repeat 8
                        collect (concurrency-protocol:make-thread
                                 (lambda ()
                                   (loop repeat 10
                                         collect (texts (resolve "localhost" :a :resolver r))))
                                 :name "dns-backend-system test")))
         (results (mapcar (lambda (th) (concurrency-protocol:join-thread th :timeout 60))
                          threads)))
    (ok (= 8 (length results)))
    (ok (every (lambda (runs)
                 (and (= 10 (length runs))
                      (every (lambda (texts) (member "127.0.0.1" texts :test #'string=))
                             runs)))
               results))))
