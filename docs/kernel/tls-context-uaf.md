# TLS context UAF (CVE-2023-0461)

> A TLS upper-layer-protocol context attached to a connected TCP socket is not cleared when the socket is repurposed as a listener, so accepted child sockets inherit a dangling `icsk_ulp_data` pointer — an unprivileged local use-after-free in Linux.

## Mechanism

!!! note
    Linux lets userspace stack an *upper-layer protocol* (ULP) onto a TCP
    socket via `setsockopt(TCP_ULP, "tls")`. This allocates a
    `struct tls_context` and stores it in `icsk_ulp_data` of the socket's
    `inet_connection_sock`. The invariant that breaks: a socket that has a ULP
    context installed must not be allowed to become a **listening** socket
    whose accepted children blindly *inherit* that context. The TLS ULP only
    supports established connections; when a `TCP_ULP=tls` socket is
    disconnected and then `listen()`ed, the stale `tls_context` is left
    attached. On `accept()`, the new child socket inherits the parent's
    `icsk_ulp_data` pointer, but the context's lifetime is tied to the
    original socket — yielding a dangling pointer and a use-after-free.

Crucially, `setsockopt(TCP_ULP)` requires **no privilege**, so any local user
on a kernel built with `CONFIG_TLS` (or `CONFIG_XFRM_ESPINTCP`) can reach the
flaw — a strong local-privilege-escalation primitive.

## Walkthrough

High-level, from the Red Hat advisory and upstream fix:

1. `s = socket(AF_INET, SOCK_STREAM)`; connect it, then
   `setsockopt(s, SOL_TCP, TCP_ULP, "tls", 4)` to install a `tls_context`.
2. Disconnect (e.g. `connect()` to `AF_UNSPEC`) and reuse `s` as a server:
   `listen(s, ...)`. The TLS context is **not** torn down on this transition.
3. `accept(s)` produces a child socket that inherits `icsk_ulp_data` pointing
   at the parent's `tls_context`.
4. Operations on the child (or freeing the original context) dereference the
   inherited pointer after the backing object is freed/reused, giving the
   classic UAF: reclaim the slot with attacker-controlled data to corrupt
   function pointers or escalate.

!!! warning
    The disclosure is conceptual; this entry deliberately omits the heap-spray
    reclamation and control-flow steps needed to weaponize the dangling
    context.

## Detection

- KASAN "use-after-free" reports referencing `tls_context`, `tls_*` callbacks,
  or `inet_connection_sock`/ULP teardown paths in kernel logs.
- Unprivileged processes performing the unusual sequence
  `TCP_ULP=tls` → disconnect → `listen()` → `accept()` on the same fd; an
  abnormal state machine for a real TLS workload.
- Kernel panics/oops originating from socket close or `accept()` followed by a
  child process gaining elevated privileges.
- Exposure scan: kernels before the Dec-2022/early-2023 fix with
  `CONFIG_TLS=y` and unrestricted local users.

## Mitigation

- **Patch**: fixed by upstream commit `2c02d41d71f9` ("net/ulp: prevent ULP
  without clone op from entering the LISTEN status"), merged ~6.2-rc3 and
  backported by distributions. Update the kernel.
- If patching lags and TLS-in-kernel (kTLS) is unused, building without
  `CONFIG_TLS`/`CONFIG_XFRM_ESPINTCP` removes the attack surface.
- Restrict untrusted local code; containerize. Allocator hardening
  ([slab-freelist-randomization](../mitigation/slab-freelist-randomization.md),
  `init_on_free`) raises UAF exploitation cost.

## References

- [Red Hat Bugzilla 2176192 (CVE-2023-0461)](https://bugzilla.redhat.com/show_bug.cgi?id=2176192)
- [Ubuntu CVE-2023-0461](https://ubuntu.com/security/CVE-2023-0461)
