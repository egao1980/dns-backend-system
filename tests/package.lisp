(defpackage #:dns-backend-system/tests
  (:use #:cl #:rove #:dns-protocol #:dns-backend-system)
  (:import-from #:ip-protocol #:ip-string #:parse-ip))

(in-package #:dns-backend-system/tests)

(defvar *sink* nil
  "Results the compiler must not drop (see the team-solve test-shape trap).")

(defparameter *raw-answers*
  (with-open-file (in (asdf:system-relative-pathname "dns-backend-system" "tests/raw-answers.sexp"))
    (let ((*read-eval* nil))
      (read in)))
  "res_query-style answers frozen from dnspython (parity/raw_answers.py).")

(defun hex-octets (hex)
  (let ((octets (make-array (floor (length hex) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length octets) octets)
      (setf (aref octets i) (parse-integer hex :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun raw (key)
  "The wire octets of fixture KEY."
  (let ((entry (find key *raw-answers* :key (lambda (e) (getf e :key)) :test #'string=)))
    (assert entry () "no fixture ~a" key)
    (hex-octets (getf entry :hex))))

;;; A system resolver whose OS calls are replaced through the public seam:
;;; SYSTEM-LOOKUP-RECORDS and SYSTEM-LOOKUP-ADDRESSES.

(defclass fixed-resolver (system-resolver)
  ((records :initarg :records :initform (list nil :failure)
            :documentation "(answer status) given by SYSTEM-LOOKUP-RECORDS.")
   (addresses :initarg :addresses :initform '()
              :documentation "Alist family → (addresses status).")
   (calls :initform '() :accessor calls
          :documentation "Seam calls, newest first: (:records name type class)
or (:addresses name family).")))

(defmethod system-lookup-records ((r fixed-resolver) name type class)
  (push (list :records name type class) (calls r))
  (values-list (slot-value r 'records)))

(defmethod system-lookup-addresses ((r fixed-resolver) name family)
  (push (list :addresses name family) (calls r))
  (values-list (or (cdr (assoc family (slot-value r 'addresses)))
                   (list '() :no-data))))

(defun fixed (&key records addresses)
  (make-instance 'fixed-resolver :records records :addresses addresses))

(defun texts (records)
  (mapcar (lambda (r) (ip-string (record-address r))) records))

(defun live-p ()
  (equal (uiop:getenv "DNS_LIVE_TESTS") "1"))
