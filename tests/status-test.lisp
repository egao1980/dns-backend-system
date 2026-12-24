(in-package #:dns-backend-system/tests)

;;; Status keywords: what the OS said, mapped to responses and conditions.

(deftest record-statuses-to-conditions
  (loop for (status condition) in '((:name-error dns-name-error)
                                    (:no-data dns-no-answer)
                                    (:failure dns-server-failure)
                                    (:again dns-timeout))
        do (let ((r (fixed :records (list nil status))))
             (ok (signals (setf *sink* (resolve "example.com" :mx :resolver r)) condition)
                 (format nil "~(~a~) → ~(~a~)" status condition)))))

(deftest address-statuses-to-conditions
  (loop for (status condition) in '((:name-error dns-name-error)
                                    (:no-data dns-no-answer)
                                    (:failure dns-server-failure)
                                    (:again dns-timeout))
        do (let ((r (fixed :addresses `((:ipv4 () ,status)))))
             (ok (signals (setf *sink* (resolve "host.example" :a :resolver r)) condition)
                 (format nil "A ~(~a~) → ~(~a~)" status condition)))))

(deftest statuses-to-rcodes
  ;; RESOLVER-QUERY returns the response whatever its rcode; only :again signals.
  (loop for (status rcode) in '((:name-error :nxdomain) (:no-data :noerror) (:failure :servfail))
        do (let ((response (query (make-query "example.com" :mx :id 5 :edns nil)
                                  :resolver (fixed :records (list nil status)))))
             (ok (eq (dns-message-rcode response) rcode) (format nil "~(~a~)" status))
             (ok (null (dns-message-answers response)))
             (ok (eql (dns-message-id response) 5)))
           (let ((response (query (make-query "host.example" :a :id 6 :edns nil)
                                  :resolver (fixed :addresses `((:ipv4 () ,status))))))
             (ok (eq (dns-message-rcode response) rcode) (format nil "A ~(~a~)" status)))))

(deftest timeout-names-the-query
  (let ((c (handler-case (progn (resolve "example.com" :mx
                                         :resolver (fixed :records (list nil :again)))
                                nil)
             (dns-timeout (c) c))))
    (ok (typep c 'dns-timeout))
    (ok (and c (name-equal (dns-error-name c) "example.com")))
    (ok (and c (eq (dns-error-rr-type c) :mx))))
  (ok (signals (setf *sink* (query (make-query "example.com" :mx :id 1 :edns nil)
                                   :resolver (fixed :records (list nil :again))))
               'dns-timeout)
      "RESOLVER-QUERY itself signals it"))

(deftest retry-restart-after-timeout
  ;; RESOLVE's RETRY asks the OS again.
  (let* ((r (fixed :records (list nil :again)))
         (tries 0)
         (records (handler-bind ((dns-timeout
                                   (lambda (c)
                                     (declare (ignore c))
                                     (when (= (incf tries) 2)
                                       (setf (slot-value r 'records) (list (raw "mx") :ok)))
                                     (invoke-restart 'dns-protocol:retry))))
                    (resolve "example.com" :mx :resolver r))))
    (ok (= 2 tries))
    (ok (= 2 (length records)))
    (ok (= 3 (count :records (calls r) :key #'first)))))

;;; NATIVE-STATUS

(deftest h-errno-statuses
  (loop for (code status) in '((0 :ok) (1 :name-error) (2 :again) (3 :failure) (4 :no-data)
                               (99 :failure))
        do (ok (eq (native-status :h-errno code) status) (format nil "h_errno ~d" code))))

(deftest windows-dns-statuses
  (loop for (code status) in '((0 :ok) (9003 :name-error) (9501 :no-data) (1460 :again)
                               (9002 :failure) (12345 :failure))
        do (ok (eq (native-status :windows code) status) (format nil "DNS_STATUS ~d" code))))

(defun gai-table ()
  "This OS's getaddrinfo codes, or NIL when the test has none for it."
  (cond ((uiop:os-windows-p)
         '((0 :ok) (11001 :name-error) (11002 :again) (11003 :failure) (11004 :no-data)))
        ((uiop:os-macosx-p)
         '((0 :ok) (8 :name-error) (2 :again) (4 :failure) (7 :no-data)))
        ((uiop:featurep :linux)
         '((0 :ok) (-2 :name-error) (-3 :again) (-4 :failure) (-5 :no-data)))))

(deftest gai-statuses
  (let ((table (gai-table)))
    (if (null table)
        (skip "no getaddrinfo codes recorded for this OS")
        (loop for (code status) in table
              do (ok (eq (native-status :gai code) status) (format nil "EAI ~d" code))))))
