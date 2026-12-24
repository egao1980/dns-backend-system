(in-package #:dns-backend-system)

;;; ABCL through the JDK: InetAddress.getAllByName for addresses, the JNDI DNS provider
;;; (com.sun.jndi.dns, module jdk.naming.dns, URL "dns:") for records. No CFFI.

(defun java-null-p (object)
  (or (null object) (and (java:java-object-p object) (java:jnull-ref-p object))))

(defun java-exception-p (exception class-name)
  "Whether the Java throwable EXCEPTION is an instance of CLASS-NAME."
  (java:jinstance-of-p exception (java:jclass class-name)))

(defun java-elements (array)
  "The elements of a Java array, or of ABCL's Lisp translation of one, as a list."
  (if (vectorp array)
      (coerce array 'list)
      (loop for i below (java:jarray-length array)
            collect (java:jarray-ref array i))))

(defun java-octets (array)
  "A Java byte[] (or ABCL's translation of one) as an octet vector."
  (map '(vector (unsigned-byte 8)) (lambda (b) (ldb (byte 8 0) b)) (java-elements array)))

(defun os-addresses (name family)
  "InetAddress.getAllByName for NAME, the addresses of FAMILY (:IPV4, :IPV6 or :ANY).
The JDK cannot tell a missing name from a failed lookup: both are :NAME-ERROR."
  (let ((all (handler-case (java:jstatic "getAllByName" "java.net.InetAddress" name)
               (java:java-exception (c)
                 (if (java-exception-p (java:java-exception-cause c)
                                       "java.net.UnknownHostException")
                     (return-from os-addresses (values '() :name-error))
                     (error c))))))
    (values (loop for address in (java-elements all)
                  when (ecase family
                         (:ipv4 (java:jinstance-of-p address "java.net.Inet4Address"))
                         (:ipv6 (java:jinstance-of-p address "java.net.Inet6Address"))
                         (:any t))
                    collect (ip-protocol:ip-from-octets
                             (java-octets (java:jcall "getAddress" address))))
            :ok)))

;;; JNDI gives presentation text, fields in wire order. No TTLs.

(defun split-words (text)
  (let ((words '()) (start nil))
    (loop for i from 0 to (length text)
          for c = (if (< i (length text)) (char text i) #\Space)
          do (cond ((member c '(#\Space #\Tab))
                    (when start (push (subseq text start i) words) (setf start nil)))
                   ((null start) (setf start i))))
    (nreverse words)))

(defun jndi-txt-strings (text)
  "The character-strings of a JNDI TXT value: quoted pieces, or the text itself."
  (if (and (plusp (length text)) (char= (char text 0) #\"))
      (let ((strings '()) (current nil) (escaped nil))
        (loop for c across text
              do (cond (escaped (write-char c current) (setf escaped nil))
                       ((and current (char= c #\\)) (setf escaped t))
                       ((char= c #\")
                        (if current
                            (progn (push (get-output-stream-string current) strings)
                              (setf current nil))
                            (setf current (make-string-output-stream))))
                       (current (write-char c current))))
        (nreverse strings))
      (list text)))

(defparameter *jndi-fields*
  '((:mx :preference :exchange)
    (:srv :priority :weight :port :target)
    (:soa :mname :rname :serial :refresh :retry :expire :minimum)
    (:cname :target) (:ns :target) (:ptr :target))
  "For each type read from JNDI text, its initargs in the order of the text's words.")

(defparameter *jndi-numeric-fields*
  '(:preference :priority :weight :port :serial :refresh :retry :expire :minimum))

(defun jndi-record (name type class text)
  "A dns-protocol record for one JNDI value TEXT, or NIL for a type read here not."
  (let ((fields (cdr (assoc type *jndi-fields*))))
    (cond (fields
           (let ((words (split-words text)))
             (when (= (length words) (length fields))
               (apply #'make-record type name :class class :ttl 0
                      (loop for field in fields
                            for word in words
                            collect field
                            collect (if (member field *jndi-numeric-fields*)
                                        (parse-integer word)
                                        word))))))
          ((eq type :txt)
           (make-record :txt name :class class :ttl 0 :data (jndi-txt-strings text)))
          ((member type '(:a :aaaa))
           (make-record type name :class class :ttl 0
                                  :address (ip-protocol:parse-ip text))))))

(defun jndi-attribute-id (type class)
  (if (eq class :in)
      (rr-type-text type)
      (format nil "~A ~A" (rr-class-text class) (rr-type-text type))))

(defun jndi-status (exception)
  (cond ((java-exception-p exception "javax.naming.NameNotFoundException") :name-error)
        ((or (java-exception-p exception "javax.naming.CommunicationException")
             (java-exception-p exception "javax.naming.TimeLimitExceededException"))
         :again)
        ((java-exception-p exception "javax.naming.NamingException") :failure)))

(defun os-records (name type class)
  "JNDI DNS lookup of NAME, TYPE and CLASS on the OS's servers.
Returns (values records status). A type with no reader here is :FAILURE."
  (unless (or (assoc type *jndi-fields*) (member type '(:txt :a :aaaa)))
    (return-from os-records (values nil :failure)))
  (let ((environment (java:jnew "java.util.Hashtable"))
        (context nil))
    (java:jcall "put" environment "java.naming.factory.initial"
                "com.sun.jndi.dns.DnsContextFactory")
    (java:jcall "put" environment "java.naming.provider.url" "dns:")
    (handler-case
        (unwind-protect
             (let* ((id (jndi-attribute-id type class))
                    (attributes
                      (progn
                        (setf context (java:jnew "javax.naming.directory.InitialDirContext"
                                                 environment))
                        (java:jcall "getAttributes" context name
                                    (java:jnew-array-from-list "java.lang.String" (list id)))))
                    (attribute (java:jcall "get" attributes id)))
               (if (java-null-p attribute)
                   (values nil :no-data)
                   (let ((records (loop for i below (java:jcall "size" attribute)
                                        for record = (jndi-record
                                                      name type class
                                                      (princ-to-string
                                                       (java:jcall "get" attribute i)))
                                        when record collect record)))
                     (if records (values records :ok) (values nil :failure)))))
          (unless (java-null-p context)
            (java:jcall "close" context)))
      (java:java-exception (c)
        (let ((status (jndi-status (java:java-exception-cause c))))
          (if status (values nil status) (error c)))))))
