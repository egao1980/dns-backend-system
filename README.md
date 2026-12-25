# dns-backend-system

The OS resolver as a [dns-protocol](https://github.com/egao1980/dns-protocol) backend: getaddrinfo for A/AAAA, `res_nquery` (Unix) or `DnsQuery_W` (Windows) for the other types, the JDK on ABCL.

Status: 0.2.1, alpha ([dns-protocol#2](https://github.com/egao1980/dns-protocol/issues/2)). Tested on macOS with SBCL, CCL and ABCL, and with SBCL on the Linux (glibc) and Windows CI runners, live tests included. Design and API: [BRIEF.md](BRIEF.md).

```lisp
(asdf:load-system "dns-backend-system")   ; sets *dns-resolver* when it is NIL

(let ((r (dns-backend-system:make-system-resolver)))
  (dns-protocol:resolve "localhost" :a :resolver r)       ; getaddrinfo, TTL 0
  (dns-protocol:resolve "example.com" :mx :resolver r))   ; res_nquery → decode-message
```

Limits:

- A/AAAA come from getaddrinfo, so their TTL is 0 and a `dns-cache` keeps none.
- Windows: `DnsQuery_W`, class IN only (another class gives a server failure). A, AAAA, CNAME, NS, PTR, MX, SRV, TXT and SOA come from their `DNS_*_DATAW` structs; every other type (CAA, HTTPS, SVCB, ...) from its RDATA. Windows Server 2022 drops the types it does not know (no records, status 0): that is a server failure, not "no answer". Server 2025 returns them. Record queries bypass the DNS client cache, as `res_nquery` has none.
- ABCL: JNDI gives no TTLs (0), reads every type (asked by type code; dns-protocol reads JNDI's text or RDATA), and asks only the OS's DNS servers (no hosts file, no mDNS). `InetAddress` cannot tell a missing name from a failed lookup: both are a name error.
- Linux needs glibc (`res_nquery` in libresolv or libc); musl is not supported.

License: MIT.

## Changes

- 0.2.1: Linux (glibc) and Windows checked on CI runners (#2). Windows reads every record type: those without a `DNS_*_DATAW` struct go through `make-record :rdata`; record queries bypass the DNS client cache, which answered a name that getaddrinfo had just failed with a timeout. The `test` workflow's dispatch takes `os-json` and `live` inputs.
- 0.2.0: ABCL reads every record type (CAA, HTTPS, SVCB, ...) through dns-protocol 0.13.0's `make-record :text` / `:rdata`; JNDI field table gone (#3).
- 0.1.0: first release.
