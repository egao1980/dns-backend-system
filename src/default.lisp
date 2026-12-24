(in-package #:dns-backend-system)

;;; Loading the system makes it the default resolver unless one is set.
(unless *dns-resolver*
  (setf *dns-resolver* (make-system-resolver)))
