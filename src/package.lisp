(defpackage #:dns-backend-system
  (:use #:cl #:dns-protocol)
  (:export
   #:system-resolver
   #:make-system-resolver
   #:system-lookup-addresses
   #:system-lookup-records
   #:native-status))
