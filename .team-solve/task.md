---
system: dns-backend-system
test-system: dns-backend-system/tests
brief: BRIEF.md
---

# dns-protocol#2: OS resolver backend (dns-backend-system 0.1.0)

Implement `dns-backend-system` 0.1.0 as BRIEF.md says: the exports in `src/package.lisp`, `resolver-query` / `resolver-make-query` methods for `system-resolver`, and the default methods of `system-lookup-addresses` and `system-lookup-records` that ask the OS.

- SBCL and CCL: CFFI. getaddrinfo (`GetAddrInfoW` on Windows); `res_ninit` / `res_nquery` / `res_nclose` with a fresh `res_state` per call (macOS `res_9_*` in libresolv; glibc libresolv or libc); `DnsQuery_W` + `DnsRecordListFree` on Windows. Foreign libraries load at ASDF load time (`load-foreign-library`), no `load-*` / `ensure-*` call for users. Add `cffi` with `(:feature (:not :abcl) "cffi")`.
- ABCL: the JDK (`java.net.InetAddress.getAllByName`, JNDI `com.sun.jndi.dns` with a `dns:` URL) through ABCL's own Java interface; JNA only where the JDK does not cover a need. Say in notes.md what JNDI could not do.
- `native-status` holds the code tables of BRIEF.md (EAI_* per OS).
- dns-protocol 0.8.1 public exports only: no `dns-protocol::` symbols. Errors are dns-protocol's conditions.
- Loading sets `*dns-resolver*` when it is NIL.
- Do not edit `tests/`, `BRIEF.md` or this file.

Verified on this Mac only (SBCL, macOS). Linux and Windows code paths must compile on their OS; the coordinator runs them later.
