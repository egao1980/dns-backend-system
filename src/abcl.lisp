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

;;; JNDI asked by type code: presentation text for the types it knows, RDATA (byte[]) for
;;; the rest. dns-protocol reads both. No TTLs.

(defun jndi-record (name type class value)
  "A dns-protocol record for one JNDI VALUE: a String in presentation form or a byte[] of RDATA."
  (if (stringp value)
      (make-record type name :class class :ttl 0 :text value)
      (make-record type name :class class :ttl 0 :rdata (java-octets value))))

(defun jndi-attribute-id (type class)
  "The JNDI attribute id for TYPE and CLASS: the numeric type code, so JNDI answers every type."
  (if (eq class :in)
      (princ-to-string (rr-type-code type))
      (format nil "~A ~D" (rr-class-text class) (rr-type-code type))))

(defun jndi-status (exception)
  (cond ((java-exception-p exception "javax.naming.NameNotFoundException") :name-error)
        ((or (java-exception-p exception "javax.naming.CommunicationException")
             (java-exception-p exception "javax.naming.TimeLimitExceededException"))
         :again)
        ((java-exception-p exception "javax.naming.NamingException") :failure)))

(defun os-records (name type class)
  "JNDI DNS lookup of NAME, TYPE and CLASS on the OS's servers.
Returns (values records status)."
  (let ((environment (java:jnew "java.util.Hashtable"))
        (context nil))
    (java:jcall "put" environment "java.naming.factory.initial"
                "com.sun.jndi.dns.DnsContextFactory")
    (java:jcall "put" environment "java.naming.provider.url" "dns:")
    (handler-case
        (unwind-protect
             (let* ((attributes
                      (progn
                        (setf context (java:jnew "javax.naming.directory.InitialDirContext"
                                                 environment))
                        (java:jcall "getAttributes" context name
                                    (java:jnew-array-from-list
                                     "java.lang.String" (list (jndi-attribute-id type class))))))
                    ;; JNDI renames the attribute to the type's mnemonic when it knows one.
                    (all (java:jcall "getAll" attributes))
                    (records (loop while (java:jcall "hasMore" all)
                                   append (let ((attribute (java:jcall "next" all)))
                                            (loop for i below (java:jcall "size" attribute)
                                                  collect (jndi-record
                                                           name type class
                                                           (java:jcall "get" attribute i)))))))
               (if records (values records :ok) (values nil :no-data)))
          (unless (java-null-p context)
            (java:jcall "close" context)))
      (java:java-exception (c)
        (let ((status (jndi-status (java:java-exception-cause c))))
          (if status (values nil status) (error c)))))))
