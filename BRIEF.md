# dns-backend-system — the OS resolver for dns-protocol

**Issue:** [dns-protocol#2](https://github.com/egao1980/dns-protocol/issues/2). Family brief: [cl-stack dns.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/dns.md).
**Protocol:** dns-protocol **0.8.1**, public exports only.
**Lisps:** SBCL, CCL, ABCL. ECL postponed.

Ask the operating system, the way `getent hosts`, Python's `socket.getaddrinfo` or Java's `InetAddress` do. It follows nsswitch, `/etc/hosts`, mDNS, VPN split DNS and the OS's search list. The stub, DoH and DoT backends do not.

## Decisions (locked, user 2026-12-24)

| Decision | Choice |
|----------|--------|
| **A / AAAA** | getaddrinfo (`GetAddrInfoW` on Windows), family `AF_INET` / `AF_INET6`, no `AI_ADDRCONFIG`. The answer is synthesized: one `a-record` / `aaaa-record` per distinct address, in the OS's order, TTL **0**, class IN, owner = the query name. Class IN only: A/AAAA in another class take the other-types path. |
| **Other types** | Unix: `res_nquery` with a per-call `res_state` (`res_ninit` / `res_nclose`; macOS `res_9_*` in libresolv, glibc libresolv or libc ≥ 2.34). The raw answer goes through `decode-message`. Never the shared `_res` state. |
| **Windows** | `DnsQuery_W` for the other types; each `DNS_RECORD` becomes a dns-protocol record. `DnsQueryRaw` is not used (Windows 11 / Server 2022 only). |
| **ABCL** | The JDK first: `java.net.InetAddress.getAllByName` for A/AAAA, the JNDI DNS provider (`com.sun.jndi.dns`, `dns:` URL, the OS's servers) for other types. JNA only where the JDK does not cover a need. No CFFI on ABCL. |
| **Search list** | The OS applies it (getaddrinfo). `resolver-candidate-names` is the name alone (the protocol's default). `res_nquery`, not `res_nsearch`: the answer owner must be the asked name. |
| **Query** | `resolver-make-query` on a system resolver makes id **0**, no EDNS. The OS sets its own id and EDNS. So no secrets backend is needed to resolve. |
| **Response** | `resolver-query` returns a `dns-message` whose id is the query's id, QR set, RD as asked, RA set, the query's question. For a raw answer: the decoded message with the id replaced. |
| **Default** | Loading the system sets `*dns-resolver*` to a fresh system resolver when it is NIL (as dns-backend-stub does). |
| **Errors** | Below. |

## Surface

```lisp
(dns-backend-system:make-system-resolver)            ; &key cache → SYSTEM-RESOLVER
(dns-protocol:resolve "localhost" :a :resolver r)    ; → (#<A-RECORD localhost. 0 IN A 127.0.0.1>)
(dns-protocol:resolve "example.com" :mx :resolver r) ; res_nquery → decode-message
```

Exports of `dns-backend-system`:

- `system-resolver`: class, a `dns-protocol:dns-resolver`.
- `make-system-resolver &key cache`: a new one. CACHE as for `dns-resolver`.
- `system-lookup-addresses (resolver name family)`: generic function, FAMILY `:ipv4` or `:ipv6`. → `(values addresses status)`, ADDRESSES a list of ip-protocol addresses. The default method asks the OS (getaddrinfo / `InetAddress`).
- `system-lookup-records (resolver name type class)`: generic function, TYPE and CLASS keywords. → `(values answer status)`. ANSWER is either an `(unsigned-byte 8)` vector holding a whole DNS response in wire form (`res_nquery`), or a list of `dns-record`s (`DnsQuery_W`, JNDI). The default method asks the OS.
- `native-status (source code)`: the status keyword for an OS code. SOURCE is `:gai` (getaddrinfo `EAI_*`, this OS's values; `WSA*` on Windows), `:h-errno` (`res_nquery`'s `h_errno`) or `:windows` (`DnsQuery_W`'s `DNS_STATUS`). An unknown nonzero code is `:failure`.

These two generic functions are the seam: a subclass of `system-resolver` that specializes them feeds fixed answers through the same path as the OS. The tests do that.

### Status keywords and what `resolver-query` does with them

| Status | Native codes | `resolver-query` |
|--------|--------------|------------------|
| `:ok` | 0; `res_nquery` length ≥ 0 | answer → response, rcode NOERROR (raw: the decoded rcode) |
| `:name-error` | `EAI_NONAME`, `HOST_NOT_FOUND` (1), `WSAHOST_NOT_FOUND` (11001), `DNS_ERROR_RCODE_NAME_ERROR` (9003) | response, rcode NXDOMAIN, no answers → `resolve` signals `dns-name-error` |
| `:no-data` | `EAI_NODATA` (where it exists), `NO_DATA` (4), `WSANO_DATA` (11004), `DNS_INFO_NO_RECORDS` (9501) | response, rcode NOERROR, no answers → `dns-no-answer` |
| `:again` | `EAI_AGAIN`, `TRY_AGAIN` (2), `WSATRY_AGAIN` (11002), `ERROR_TIMEOUT` (1460) | signals `dns-timeout` with the name and type |
| `:failure` | `EAI_FAIL`, `NO_RECOVERY` (3), `WSANO_RECOVERY` (11003), `DNS_ERROR_RCODE_SERVER_FAILURE` (9002), anything else | response, rcode SERVFAIL → `dns-server-failure` |

`EAI_*` values per OS (`:gai`): macOS `EAI_AGAIN` 2, `EAI_FAIL` 4, `EAI_NODATA` 7, `EAI_NONAME` 8; glibc `EAI_NONAME` −2, `EAI_AGAIN` −3, `EAI_FAIL` −4, `EAI_NODATA` −5. Some getaddrinfo versions answer `EAI_NONAME` when the name exists but has only the other family's addresses. `resolve-addresses` skips only `dns-no-answer`, so the default `system-lookup-addresses` checks with `AF_UNSPEC` before it reports `:name-error`: the name has addresses of the other family → `:no-data`.

TTL 0 means a `dns-cache` keeps no A/AAAA answers from this backend.

A raw answer that does not decode signals `dns-format-error` (from `decode-message`). `use-value` and `retry` come from `resolve`, as for every backend.

## Thread safety

Each `res_nquery` call has its own `res_state`, made and closed in the call. getaddrinfo and `DnsQuery_W` are thread-safe. Calls from several threads at once must all succeed.

## Tests

- Offline, every OS: `localhost` A (127.0.0.1) and AAAA (::1), TTL 0; `resolve-addresses`; eight threads at once.
- The seam (every OS, no network): fixed `res_query` octets from dnspython (`parity/raw_answers.py` → `tests/raw-answers.sexp`) for MX, TXT, SRV, a CNAME to MX and PTR; a list-of-records answer; each status; a malformed answer.
- `native-status`: `:h-errno` and `:windows` everywhere; `:gai` per OS, skipped where the OS's values are not in the table.
- Live, only with `DNS_LIVE_TESTS=1`: `gmail.com` MX and `example.com` TXT through the OS, `nonexistent.invalid` → `dns-name-error`, parallel `res_nquery`.

## Not yet

- `DnsQueryRaw` on Windows 11.
- TTLs for A/AAAA (getaddrinfo has none).
- The per-call `res_state` options (timeout, attempts) as resolver settings.
