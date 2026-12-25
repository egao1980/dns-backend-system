(in-package #:dns-backend-system/tests)

;;; The OS's real resolver on the network: only with DNS_LIVE_TESTS=1.

(deftest live-mx-and-txt
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1")
      (let ((r (make-system-resolver)))
        (ok (every (lambda (x) (typep x 'mx-record)) (resolve "gmail.com" :mx :resolver r)))
        (ok (consp (resolve "gmail.com" :mx :resolver r)))
        (ok (consp (resolve "example.com" :txt :resolver r)))
        (ok (consp (resolve-addresses "example.com" :resolver r))))))

(deftest live-other-types
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1")
      (let ((r (make-system-resolver)))
        (ok (consp (resolve "google.com" :caa :resolver r)))
        (ok (consp (resolve "cloudflare.com" :https :resolver r)))
        (ok (consp (resolve "_xmpp-server._tcp.jabber.org" :srv :resolver r)))
        (ok (consp (resolve "example.com" :soa :resolver r)))
        (ok (consp (resolve "example.com" :ns :resolver r))))))

(deftest live-name-error
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1")
      (let ((r (make-system-resolver)))
        (ok (signals (setf *sink* (resolve "nonexistent.invalid" :a :resolver r))
                     'dns-name-error))
        (ok (signals (setf *sink* (resolve "nonexistent.invalid" :mx :resolver r))
                     'dns-name-error)))))

(deftest live-no-answer
  ;; Windows: DnsQuery_W gives 9501 for this, not status 0 with no records.
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1")
      (let ((r (make-system-resolver)))
        (ok (signals (setf *sink* (resolve "example.com" :srv :resolver r))
                     'dns-no-answer)))))

(deftest live-parallel-res-nquery
  (if (not (live-p))
      (skip "set DNS_LIVE_TESTS=1")
      (let* ((r (make-system-resolver))
             (threads (loop repeat 8
                            collect (concurrency-protocol:make-thread
                                     (lambda ()
                                       (loop repeat 5
                                             collect (length (resolve "gmail.com" :mx
                                                                      :resolver r)))))))
             (results (mapcar (lambda (th) (concurrency-protocol:join-thread th :timeout 120))
                              threads)))
        (ok (every (lambda (counts) (every #'plusp counts)) results)))))
