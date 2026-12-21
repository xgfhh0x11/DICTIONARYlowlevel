# vsock UAF (CVE-2025-21756)

> A reference-counting flaw in vsock transport reassignment lets an unbound socket be removed from the bind table twice, yielding a use-after-free on `struct vsock_sock` ("Attack of the Clones").

## Mechanism

!!! note "Invariant: a vsock must live in the bind table for its whole life"
    Every `vsock_sock` is tracked in the global `vsock_bind_table` hash, either on
    the *unbound* list (after `vsock_create()` -> `vsock_insert_unbound()`) or on the
    *bound* list (after `vsock_bind()`). The implicit invariant is that an object is
    on exactly one of these lists, and that the extra reference taken when inserting
    is balanced by exactly one removal.

    The bug breaks this. When a connecting socket has its transport reassigned (e.g.
    G2H vs H2G transports during `connect()`), `transport->release()` ultimately calls
    `vsock_remove_bound()` *without first checking whether the socket was actually
    bound and moved to the bound list*. The reference and list membership are dropped,
    but the socket is left logically still "unbound." A subsequent `vsock_bind()`
    assumes the socket is still in the unbound list and calls `__vsock_remove_bound()`
    again — a second removal and `sock_put()` on an object whose refcount has already
    reached zero, leaving a dangling, freed `vsock_sock` that other code still uses.

The reference-count sequence the public analyses describe:

```
vsock_create()           refcnt = 1
  vsock_insert_unbound()  refcnt = 2   (now in bind table)
transport->release()
  vsock_remove_bound()    refcnt = 1   (removed even though not "bound")
vsock_bind()
  __vsock_remove_bound()  refcnt -> 0  -> freed while still referenced  => UAF
```

The fix (`fcdd2242c023`, and the stable backports referenced by NVD) preserves
socket bindings until the socket is actually destroyed: removal is gated on
`SOCK_DEAD` in `vsock_remove_sock()`, and the ordering in `__vsock_release()` is
corrected so transport reassignment no longer evicts the object from the bind table.

## Walkthrough

This is a guest-to-host / local privilege-escalation primitive. The flow below
mirrors the public n-day analysis; run only in an authorized lab VM.

1. Confirm the vulnerable surface exists. `AF_VSOCK` and a transport (virtio or
   loopback) must be available:

   ```console
   $ modprobe vsock_loopback 2>/dev/null
   $ ls -l /dev/vsock 2>/dev/null; grep -i vsock /proc/modules
   vmw_vsock_virtio_transport_common ...
   ```

2. Trigger the double removal. The exploit creates a vsock, forces a transport
   reassignment so `transport->release()` runs `vsock_remove_bound()`, then calls
   `bind()` to drive the second `__vsock_remove_bound()` and free the object:

   ```c
   int s = socket(AF_VSOCK, SOCK_STREAM, 0);
   /* drive connect() far enough to reassign transport, then... */
   struct sockaddr_vm addr = { .svm_family = AF_VSOCK,
                               .svm_cid = VMADDR_CID_ANY,
                               .svm_port = 1234 };
   bind(s, (struct sockaddr *)&addr, sizeof(addr));   /* second remove => UAF */
   ```

3. Reclaim the freed object. The public exploit grooms the freed `vsock_sock`'s
   page (reported as an order-2, `MIGRATE_UNMOVABLE` page shared with `PINGv6`
   slabs) and page-sprays it with controlled bytes via `unix_dgram_sendmsg()`,
   using a `vsock` dump path as a side channel to locate the reclaimed object.

4. Hijack control flow. With the object reclaimed, the socket's
   `sk->sk_prot->close()` path (e.g. `udp_abort`) is steered into a ROP chain, ending
   in `commit_creds(prepare_kernel_cred(NULL))` for root. See
   [commit-creds](commit-creds.md) and [kernel-function-pointer-overwrite](kernel-function-pointer-overwrite.md).

??? example "Crash signature when the UAF is hit without grooming"
    ```
    BUG: KASAN: slab-use-after-free in vsock_remove_bound
    Call Trace:
     __vsock_remove_bound+0x...
     vsock_remove_sock+0x...
     ...
    Freed by task ...: vsock_release
    ```

## Detection

- KASAN builds catch the second removal immediately as a slab-use-after-free in
  `vsock_remove_bound` / `vsock_remove_sock`.
- A process repeatedly creating `AF_VSOCK` sockets and racing `connect()`/`bind()`
  from an unprivileged context is a strong behavioral signal.
- Watch for `vsock` modules loaded inside guests that do not need them.

## Mitigation

- Apply the fix and its stable backports (5.10, 5.15, 6.1, 6.6, 6.12, 6.13);
  mainline is fixed in 6.14.
- If vsock is unused (especially in nested/guest workloads), blacklist the
  `vmw_vsock_*` / `vsock_loopback` modules to remove the attack surface.
- Generic slab hardening (`CONFIG_SLAB_FREELIST_HARDENED`, `init_on_free`) and
  KASLR raise the bar for the reclaim/spray stages but do not fix the root cause.

## References

- [NVD: CVE-2025-21756](https://nvd.nist.gov/vuln/detail/CVE-2025-21756)
- [Wiz vulnerability database: CVE-2025-21756](https://www.wiz.io/vulnerability-database/cve/cve-2025-21756)
- [CVE-2025-21756 n-day analysis (HackMD, ktranowl)](https://hackmd.io/@ktranowl/H1XRm4zBxl)
- [SUSE security: CVE-2025-21756](https://www.suse.com/security/cve/CVE-2025-21756.html)
