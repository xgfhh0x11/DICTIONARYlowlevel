# Reference count overflow/underflow

> A resource's reference counter is updated incorrectly (over-incremented past its width, or decremented too early), so the object is freed while live references remain — yielding use-after-free; CWE-911.

## Mechanism

!!! note "The invariant"
    Reference counting maintains one invariant: **the counter equals the number of outstanding references, and the resource is freed exactly when that count reaches zero**. Every code path that takes a reference must increment, and every path that drops one must decrement — symmetrically. CWE-911 ("Improper Update of Reference Count") describes the bug as a product that "uses a reference count to manage a resource, but it does not update or incorrectly updates the reference count."

    Two failure modes break the invariant, both ending in a dangling object:

    - **Underflow / premature decrement** — an error path or duplicated `put` decrements too early or twice. The count hits zero (or wraps below zero) while a reference is still held; the object is freed; the surviving reference becomes a dangling pointer → use-after-free.
    - **Overflow** — the counter is a fixed-width integer (commonly a 32-bit `atomic_t` in the Linux kernel). A leak path that increments without a matching decrement lets an attacker pump the count up to its maximum and **wrap it to 0**. The kernel then treats the still-referenced object as unreferenced and frees it — again a UAF, but reached by saturating the counter rather than by an early drop.

    Either way the dangerous moment is the same: `free()` runs while a pointer to the object survives. Whoever next dereferences that pointer operates on freed (and potentially reallocated, attacker-controlled) memory.

## Walkthrough

The textbook case is **CVE-2016-0728**, a refcount-overflow UAF in the Linux keyring (Perception Point, 2016). `join_session_keyring()` in `security/keys/process_keys.c` takes a reference via `find_keyring_by_name()` but, when a process tries to replace its session keyring with *the same* keyring, jumps to an error label that **skips the matching `key_put()`** — leaking one reference per call. The reference count is a 32-bit `atomic_t`, so repeated calls can overflow it to zero.

```c
/* Conceptual shape of the leaking path (per the Perception Point analysis):
 * each KEYCTL_JOIN_SESSION_KEYRING on the SAME name leaks one refcount.   */
for (i = 0; i < 0xfffffffd; i++)              /* ~4.29 billion iterations  */
    keyctl(KEYCTL_JOIN_SESSION_KEYRING, "leaked-keyring");
/* key->usage (atomic_t, 32-bit) now near overflow; a few more wrap it to 0,
 * the keyring is freed while our process still references it -> UAF.       */
```

Because the loop must drive a 32-bit counter through ~2^32 increments, the PoC runs billions of `keyctl` syscalls (the published exploit loops to `0xfffffffd`); the actual overflow-and-free is the last handful of increments.

```bash
# On a vulnerable kernel (< 4.4.1) the PoC runs for minutes pumping the refcount:
$ gcc cve-2016-0728.c -o poc -lkeyutils && ./poc
uid=0 ...        # after the keyring is freed and reclaimed with a fake key_type,
                 # KEYCTL_REVOKE invokes an attacker-controlled key_type->revoke
```

??? example "Why the overflow becomes code execution"
    Once `key->usage` wraps to 0 the keyring object is freed but a dangling reference remains. The exploit sprays heap objects to reclaim the freed slot with attacker-controlled data shaped like a `struct key`, so that the embedded `key_type` (with its `revoke`/`destroy` function pointers) points into attacker memory. A subsequent `KEYCTL_REVOKE` dereferences `key_type->revoke`, redirecting kernel control flow — the classic `commit_creds(prepare_kernel_cred(0))` privilege escalation. The refcount overflow is the *primitive*; the UAF and reclaim are the exploitation that follows.

!!! warning "Width and timing footguns"
    - The counter width matters: a 32-bit `atomic_t` is reachable in minutes of syscalls; widening to 64-bit or using `refcount_t` (which saturates instead of wrapping) defeats the overflow path entirely.
    - Decrement bugs are far cheaper than overflow bugs — a single mismatched `put` on an error path drops the count immediately. Audit *every* early-return/`goto err` for a leaked or double-dropped reference.

## Detection

- **Linux `refcount_t`**: converting `atomic_t` reference counters to `refcount_t` makes the kernel `WARN` and saturate on overflow/underflow, surfacing the bug instead of wrapping silently.
- KASAN/ASan catch the resulting use-after-free at the dereference even when the counting bug itself is silent.
- Static analysis and code review: check that take/put are balanced on *all* paths, especially error `goto` chains.

## Mitigation

- Use saturating reference types (`refcount_t` in the kernel; checked `Rc`/`Arc` semantics in safe languages) so overflow/underflow is detected, not wrapped.
- Make take/put symmetric and centralized; avoid manual increment/decrement scattered across error paths.
- Widen counters and/or rate-limit operations so an attacker cannot realistically drive a counter through its full range.

## References

- [CWE-911: Improper Update of Reference Count (MITRE)](https://cwe.mitre.org/data/definitions/911.html)
- [Linux Kernel 4.4.1 - REFCOUNT Overflow Use-After-Free in Keyrings (CVE-2016-0728), Exploit-DB 39277](https://www.exploit-db.com/exploits/39277)

Related kernel-category technique: [refcount overflow use-after-free](../kernel/refcount-overflow-use-after-free.md).
