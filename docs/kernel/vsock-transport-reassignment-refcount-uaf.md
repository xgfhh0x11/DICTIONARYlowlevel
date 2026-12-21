# vsock transport reassignment refcount UAF (CVE-2025-21756)

> A Linux `af_vsock` reference-counting flaw where transport reassignment unbinds an already-unbound socket, prematurely freeing the `vsock_sock` while it stays linked in the bind table — a use-after-free escalatable to root.

## Mechanism

!!! note
    `vsock` keeps sockets on bound/unbound lists, and that list membership holds a
    reference. The broken invariant: a reference is dropped for a list removal that did not
    actually happen. During **transport reassignment** (e.g. on `connect()`),
    `vsock_remove_sock()` could call `vsock_remove_bound()` on a socket that was never on
    the bound list, decrementing the `vsock_sock` refcount once too often. The object is
    then freed while still reachable through the bind table and the dangling handle — a
    [use-after-free](../primitive/use-after-free.md) of the socket object. See the
    [vsock-uaf](vsock-uaf.md) family.

## Walkthrough

High-level, from the public hoefler.dev writeup. Conceptual stages only — no offsets.

1. **Provoke the refcount imbalance.** Drive the bind/connect sequence that triggers
   transport reassignment so the buggy unbind path runs and over-decrements the socket's
   reference count, freeing the `vsock_sock` while a userland handle remains:

   ```text
   vsock_create()          -> refcnt = 1; vsock_insert_unbound() -> +1
   transport reassignment  -> vsock_remove_sock() wrongly runs vsock_remove_bound() -> -1
   later vsock_bind()      -> assumes still-unbound, removes again -> object freed early
   ```

2. **Reclaim the freed slot.** Groom the SLUB cache and reclaim the freed object's memory
   with an attacker-controlled buffer of the same size class — the writeup uses **pipe
   buffers** — so the dangling socket now overlays controlled bytes. See
   [heap-grooming-feng-shui](../primitive/heap-grooming-feng-shui.md).

3. **Defeat KASLR via a benign side channel.** Most operations on the recycled socket are
   blocked by AppArmor LSM hooks (they panic before anything useful happens). The writeup
   routes around this using `vsock_diag_dump()` — not gated by those hooks — as an
   oracle to brute-force a kernel pointer and recover the kernel base.

4. **Hijack a function pointer.** With the overlay controlled, overwrite a socket callback
   (the writeup targets `sk->sk_error_report`) with a stack-pivot gadget, then drive
   `vsock_release()` → `sk_prot->close()` → the error-report callback to pivot onto a
   ROP chain.

5. **Escalate to root.** The chain calls `commit_creds(init_cred)` (or equivalent) to give
   the process full privileges.

??? example "Why list membership matters"
    The object stays linked in the bind table after the early free, so the kernel will keep
    walking and dereferencing a freed (then attacker-reclaimed) `vsock_sock` during normal
    lookups — that is what converts a one-off over-decrement into a durable, triggerable UAF.

## Detection

- **Unusual `AF_VSOCK` use from unprivileged/containerized processes.** vsock is mainly a
  guest↔host channel; heavy bind/connect churn from ordinary userland is anomalous.
- **`vsock_diag` (NETLINK_SOCK_DIAG) queries** paired with vsock socket churn can indicate
  the KASLR-leak oracle being exercised.
- **SLUB/grooming signals:** bursts of pipe-buffer allocations sized to the vsock cache,
  alongside vsock socket create/free storms.
- **Crash/oops telemetry:** UAF detectors (KASAN in test fleets) or oopses in
  `vsock_remove_bound` / `__vsock_bind` paths are strong indicators; production EDR should
  flag kernel oopses referencing vsock symbols.
- **`commit_creds`/cred-change anomalies** — an unprivileged task suddenly running as root
  with no setuid execve is a generic post-exploit tell.

## Mitigation

- **Patch:** upstream commit *"vsock: Keep the binding until socket destruction"*
  (`fcdd2242c0231032fc84e1404315c245ae56322a`, merged for 6.14) preserves the binding for
  the socket's lifetime and removes it only on destruction, fixing the refcount imbalance.
  Apply the stable backports (5.10/5.15/6.1/6.6/6.12 and later point releases).
- **Reduce attack surface:** blacklist/unload the `vsock` and `vmw_vsock_*` modules where
  guest↔host sockets are not needed; restrict `AF_VSOCK` via seccomp/LSM policy.
- **Hardening that raises cost:** KASLR (forces the leak step), SMEP/SMAP/KPTI,
  `CONFIG_SLAB_FREELIST_RANDOM` / hardened freelist, and CFI (e.g. `CONFIG_CFI_CLANG`)
  break the function-pointer hijack and stack pivot.
- **Defense-in-depth:** AppArmor/SELinux already blocked most operations on the recycled
  socket here; tightening LSM coverage of diagnostic interfaces narrows leak oracles.

## References

- [hoefler.dev — Linux Kernel Exploitation: CVE-2025-21756](https://hoefler.dev/articles/vsock.html)
- [NVD — CVE-2025-21756](https://nvd.nist.gov/vuln/detail/CVE-2025-21756)
- [Red Hat — CVE-2025-21756: vsock: Keep the binding until socket destruction](https://access.redhat.com/solutions/7118790)
- [Ubuntu — CVE-2025-21756](https://ubuntu.com/security/CVE-2025-21756)
