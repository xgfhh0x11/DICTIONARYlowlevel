# Refcount overflow use-after-free

> Repeatedly increment a 32-bit reference counter until it wraps past 2^32 back toward zero; a subsequent legitimate `put` then frees the object while live references remain, yielding a use-after-free — the classic CVE-2016-0728 keyring bug.

## Mechanism

!!! note
    Before `refcount_t` existed, the kernel counted references with a plain `atomic_t` — a signed 32-bit integer with no overflow checking. The lifetime invariant ("free when the count reaches zero") silently assumes the counter can never *reach* zero except by genuine releases. An `atomic_t` counter breaks that assumption: it wraps. If an attacker can drive the count up `2^32` times, it overflows back through zero. As the hardening discussion puts it: *"first the counter is overflowed, then decremented back to zero, leading to a premature freeing of the object."*

    The danger is not the wrap itself but what it desynchronizes: after the count wraps to a small value, the *true* number of live references is far larger than the counter claims. The next handful of legitimate `put`s drives the bogus count to zero and frees the object — while many real references still point at it. Every one of those becomes a dangling pointer: a use-after-free, reachable from an attacker who controls the reclaimed memory. This is the *overflow* sibling of the [refcount-imbalance-uaf](refcount-imbalance-uaf.md) (which reaches zero early via arithmetic imbalance rather than wrap-around).

## Walkthrough

CVE-2016-0728 lived in `join_session_keyring()` in `security/keys/process_keys.c`. When a process asked to join a session keyring it *already* belonged to, an error/short-circuit path returned without dropping the extra reference it had taken — leaking one increment of the keyring's `usage` count per call.

```c
/* struct key carries the reference count in an atomic_t */
struct key {
        atomic_t usage;     /* number of references -- no overflow check */
        ...
};

/* join_session_keyring: the "already a member" path leaked a usage increment */
if (PTR_ERR(keyring) == -EDEADLK) {
        /* ... returns without the matching key_put() -> usage leaks by 1 */
}
```

Exploitation drives that leak to a full wrap:

1. **Leak the refcount** `2^32 - 1` times by repeatedly calling the buggy syscall path, so `usage` overflows and wraps to a small value while the keyring is still very much in use.

```c
/* repeatedly invoke the leaking path ~4 billion times */
for (i = 0; i < 0xfffffffd; i++)
        keyctl(KEYCTL_JOIN_SESSION_KEYRING, "leak-keyring");
```

2. **Drive the count to zero**: a couple more increments/decrements push the now-tiny `usage` through zero. The key garbage collector sees `usage == 0` and frees the `struct key` via the normal `key_put()` → free path — even though the process still holds a valid reference to it.

3. **Reclaim and use**: spray the freed slot with attacker-controlled objects (the public PoC sprayed fake keyring structures using kernel message objects, e.g. via `msgsnd`), then operate on the still-"valid" key reference (`keyctl(KEYCTL_REVOKE, ...)`) so the kernel calls through attacker-controlled function pointers — RIP control and privilege escalation.

??? example "Why 2^32 increments is feasible"
    `usage` is a 32-bit counter, so overflow needs ~4.29 billion increments. On the disclosure-era hardware Perception Point measured this taking on the order of tens of minutes — slow but entirely practical for a local privilege-escalation exploit that only needs to run once. The bug had been present since 2012 (kernel 3.8) and affected all kernels before 4.4.1.

## Detection

KASAN catches the use-after-free at the point the stale key reference is dereferenced after the premature free. Runtime, `refcount_t` saturation (below) converts the overflow into a `WARN` splat in the kernel log rather than a free. An abnormal, sustained spin of a single syscall (billions of identical `keyctl` calls) is a behavioral signal of an overflow attempt in progress.

## Mitigation

The direct fix for CVE-2016-0728 added the missing `key_put()` on the error path so the count no longer leaks. The systemic mitigation is `refcount_t`, introduced in 4.11: it duplicates the fast `atomic_t` paths but adds a check that the count never goes negative, and **saturates** an overflowing or about-to-wrap counter to a pinned high value (the implementation pins around `INT_MIN/2`, conceptually clamping near `0x70000000`) so it can never wrap back to zero. Once saturated, further `get`/`put` are no-ops, so *overflow becomes impossible and the spurious use-after-free is structurally avoided*. Converting reference counters from `atomic_t` to `refcount_t` is the standing remediation across the kernel; see the network-stack and `kref` conversions.

## References

- [Two approaches to reference count hardening (LWN)](https://lwn.net/Articles/693038/)
- [CVE-2016-0728 (CVE Details)](https://www.cvedetails.com/cve/CVE-2016-0728/)
- [Linux Kernel 4.4.1 - REFCOUNT Overflow Use-After-Free in Keyrings LPE (Exploit-DB 39277)](https://www.exploit-db.com/exploits/39277)
