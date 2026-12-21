# Android Binder spinlock UAF (CVE-2022-20421)

> A binder node refcount imbalance frees a `binder_proc` whose embedded spinlock stays live, turning a held lock on freed memory into a kernel R/W primitive on Pixel-class devices.

## Mechanism

!!! note "Why a held spinlock on freed memory is exploitable"
    Binder represents every IPC endpoint as a `binder_node` and tracks how many
    other processes reference it through strong/weak ref counts. When a
    transaction carrying a `BINDER_TYPE_HANDLE` object is processed,
    `binder_inc_ref_for_node()` is supposed to increment the node reference
    exactly once, balanced by a later decrement when the transaction buffer is
    released. CVE-2022-20421 is a mismatch in that bookkeeping: an attacker can
    arrange for the decrement path to run without the matching increment, so the
    reference count underflows and the kernel drops the owning object —
    ultimately the `binder_proc` — earlier than it should.

    What makes this bug unusual is the *primitive* it leaves behind. Most kernel
    UAFs hand you a dangling object pointer that you immediately reallocate. Here
    the dangling thing is an **embedded `spinlock_t`** inside the freed
    `binder_proc`. Binder code paths keep taking and releasing that lock
    (`spin_lock(&proc->...)`), so the kernel performs writes — the lock's
    `val`/owner words — into memory that has already been returned to the page
    allocator and potentially reused. A spinlock has no useful data fields to
    hijack on its own, so the entire exploit is about *what backs that page now*.

    The invariant being violated is **lifetime ⊇ all uses**: every code path that
    dereferences `proc` (including the lock) must be inside the object's lifetime.
    The refcount underflow shortens the lifetime while live code still holds a
    pointer. Because the lock operations are tiny, deterministic writes at a
    fixed offset, the freed page can be groomed (via a
    [page-level cross-cache attack](page-level-cross-cache-attack.md)) so that a
    controllable structure — e.g. pipe buffer pages — lands under the stale lock.
    A pointer whose two least-significant bits are cleared (the spinlock word
    aliases the bottom of a reused pointer) yields a **type confusion** that the
    exploit converts into an arbitrary read/write and a KASLR break by leaking a
    kernel `.text` pointer such as `anon_pipe_buf_ops`.

## Walkthrough

This is a defensive/educational reconstruction. The public exploit is `badspin`
by Zhenpeng Lin (0xkol); the steps below describe its shape, not a runnable drop.

1. Open the binder device and learn the node/ref API surface:

```c
int fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
/* Drive transactions via BINDER_WRITE_READ with BC_TRANSACTION commands
   carrying flat_binder_object entries of type BINDER_TYPE_HANDLE. */
```

2. Trigger the refcount imbalance. Craft transactions so that the failure /
   cleanup path through `binder_transaction_buffer_release()` decrements a node
   reference that `binder_inc_ref_for_node()` never incremented. The underflow
   drives the strong ref to zero prematurely and frees the owning `binder_proc`.

3. Free the page while the spinlock is still in use. The freed `binder_proc`
   lives in a `kmalloc`/page-backed allocation; arrange for the whole backing
   page to be returned to the page allocator while binder still issues
   `spin_lock`/`spin_unlock` on the embedded lock.

4. Reclaim the page with attacker-controlled content using a page-level
   cross-cache spray (pipe pages are a clean choice — see
   [pipe-buffer-hijack](pipe-buffer-hijack.md)). The stale lock writes now land
   inside structures the attacker can read back.

5. Build type confusion. The lock word overlaps a pointer in the reclaimed
   object with its two LSBs cleared; reading that object back through a normal
   read path discloses the partially-modified pointer, and writing through it
   gives a constrained kernel write.

??? example "Expected end state (from the badspin writeup)"
    ```
    [*] binder_proc freed, spinlock still hot
    [*] page reclaimed by pipe buffer spray
    [+] leaked kernel text ptr (anon_pipe_buf_ops): 0xffffffc00xxxxxxx
    [+] KASLR base resolved
    [+] arbitrary kernel read/write established
    [+] creds overwritten -> uid=0, SELinux permissive
    ```
    Result on Google Pixel 6: root + SELinux bypass from the `untrusted_app`
    SELinux domain, no other memory-corruption primitive required.

The escalation from arbitrary R/W to root follows the usual
[commit-creds](commit-creds.md) / credential-overwrite pattern.

## Detection

- Kernel `BUG`/`WARN` from binder ref accounting (`binder_dec_node`,
  `binder_node` ref underflow) in `dmesg` are a strong signal of attempted abuse.
- KASAN builds catch the `binder_proc` use-after-free at the spinlock access.
- SELinux `untrusted_app` processes issuing dense binder transaction churn plus
  many `pipe()`/page-spray allocations is an anomalous pattern worth flagging.

## Mitigation

- Apply the **2022-10-05** Android security patch level or later; the fix
  corrects the node reference accounting in `binder.c`.
- Generic hardening that raises the bar: SLAB freelist randomization,
  `init_on_free`, and page-allocator hardening that complicates the page-level
  [cross-cache-attack](cross-cache-attack.md) reuse step.

## References

- [Racing Against the Lock: Exploiting Spinlock UAF in the Android Kernel (0xkol)](https://0xkol.github.io/assets/files/Racing_Against_the_Lock__Exploiting_Spinlock_UAF_in_the_Android_Kernel.pdf)
- [badspin PoC / README (0xkol)](https://github.com/0xkol/badspin/blob/main/README.md)
- [Android Security Bulletin — October 2022 (CVE-2022-20421)](https://source.android.com/docs/security/bulletin/2022-10-01)
- [CVE-2022-20421 (feedly/NVD summary)](https://feedly.com/cve/CVE-2022-20421)
