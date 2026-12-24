(defsystem "dns-backend-system"
  :version "0.0.1"
  :description "The OS resolver for dns-protocol: getaddrinfo for A/AAAA, res_nquery or DnsQuery_W for other types, the JDK on ABCL"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "dns-protocol" "0.8.1"))
  :serial t
  :pathname "src"
  :components ((:file "package")))
