(defsystem "dns-backend-system"
  :version "0.2.1"
  :description "The OS resolver for dns-protocol: getaddrinfo for A/AAAA, res_nquery or DnsQuery_W for other types, the JDK on ABCL"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "dns-protocol" "0.13.0") "ip-protocol" (:feature (:not :abcl) "cffi"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "status")
               (:file "resolver")
               (:file "unix" :if-feature (:and (:not :abcl) (:not (:or :windows :win32)) :unix))
               (:file "windows" :if-feature (:and (:not :abcl) (:or :windows :win32)))
               (:file "abcl" :if-feature :abcl)
               (:file "default"))
  :in-order-to ((test-op (test-op "dns-backend-system/tests"))))

(defsystem "dns-backend-system/tests"
  :depends-on ("dns-backend-system" "rove" "ip-protocol" (:version "concurrency-protocol" "0.1.1")
               (:feature (:not :abcl) "cffi"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:static-file "raw-answers.sexp")
               (:static-file "../parity/raw_answers.py")
               (:file "system-test")
               (:file "seam-test")
               (:file "status-test")
               (:file "live-test")
               (:file "windows-test" :if-feature (:and (:not :abcl) (:or :windows :win32))))
  :perform (test-op (o c)
                    (unless (symbol-call :rove :run c)
                      (error "tests failed for ~A" (component-name c)))))
