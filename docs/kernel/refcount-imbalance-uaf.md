# Refcount imbalance UAF

> A reference-counting imbalance — a missing increment or a redundant/extra decrement — drops an object's count to zero while live references remain, freeing it early and leaving those references dangling for a use-after-free.

## Mechanism

!!! note
    Reference counting is the kernel's manual lifetime contract: every party that holds a pointer to a shared object is supposed to take one `get` (increment), and release exactly one `put` (decrement) when done; the object is freed when the count reaches zero. The invariant is a strict balance — **the counter must equal the number of outstanding references at all times.** An *imbalance* breaks that contract in the dangerous direction:

    - a **missing increment** (under-counting on acquire): a new reference is created without bumping the count, so the object can be freed while that reference is still live;
    - a **redundant / over-decrement** (over-counting on release): an error path or a double `put` decrements more than was acquired, so the count hits zero one or more references too early.

    Either way the last `put` frees the object while another subsystem still believes it owns a valid pointer. That dangling pointer is the use-after-free. This is distinct from a counter *overflow*: here the count is simply driven to zero too soon by an arithmetic-balance bug, not wrapped around 2^32. See [refcount-overflow-use-after-free](refcount-overflow-use-after-free.md) for the wrap-around variant.

## Walkthrough

The canonical shape is an error path that `put`s a reference it never successfully took, or that double-`put`s on cleanup:

```c
/* Illustrative over-decrement on an error path */
obj = lookup_get(id);          /* refcount: 1 -> contract: caller owns one put */
if (some_check_fails) {
        put_obj(obj);          /* legitimate release: 1 -> 0, object FREED here */
        goto err;
}
...
err:
        put_obj(obj);          /* BUG: redundant decrement on already-freed obj  */
                               /* second put underflows ownership -> UAF/double-free */
```

A real-world example: the AF_UNIX garbage-collector UAF in Linux 6.8-class kernels, where legacy GC called `kfree_skb()` expecting an skb refcount of 2, but after upstream changes out-of-band skbs only carried a refcount of 1 — so the decrement freed the skb one reference early, leaving the GC walking a freed object.

Exploiting an imbalance follows the standard UAF flow:

1. **Trigger the imbalance** to free the object while you still hold a reference (or while the kernel still holds one it will dereference later).
2. **Reclaim** the freed slot by spraying a controllable victim object of a compatible size (or, for whole-slab cases, a cross-cache reclaim).
3. **Use the stale reference** — the kernel dereferences the now-attacker-controlled memory, giving a controlled call/read/write.

```bash
# detecting the bug class during fuzzing / testing
echo Y > /sys/kernel/debug/kasan/...   # KASAN reports "use-after-free" on the dangling put/deref
```

??? example "Over- vs under-counting (LinKRID terminology)"
    Reference-count bugs split into two outcomes: a *missing decrement* (over-counting) leaks memory and is merely a DoS/leak; a *redundant decrement* (under-counting) — or a missing increment — leads to premature free and use-after-free. Only the under-counting / missing-increment direction is exploitable for code execution, which is why these imbalance UAFs are the security-relevant half.

## Detection

KASAN reliably flags the dangling dereference as a use-after-free or double-free, and reports the freeing and re-use stacks. Static analyzers that model acquire/release balance per path (e.g. the LinKRID approach, and kernel `coccinelle`/`smatch` refcount checks) catch missing-increment / redundant-decrement bugs before runtime. `CONFIG_DEBUG_KOBJECT_RELEASE` and `refcount_t` underflow warnings surface premature drops to zero.

## Mitigation

Converting raw `atomic_t` counters to `refcount_t` does **not** prevent imbalance UAFs the way it prevents overflow ones — but `refcount_t`'s `WARN` on decrement-below-zero and its refusal to increment a zero count (`refcount_inc()` on a dead object warns) turn many imbalances into loud, non-exploitable failures instead of silent frees. The durable fix is correct accounting: take exactly one reference per stored pointer and release exactly one on every path, including error paths. Related credential-lifetime abuses appear in [dirtycred-credential-swap](dirtycred-credential-swap.md).

## References

- [Two approaches to reference count hardening (LWN)](https://lwn.net/Articles/693038/)
- [LinKRID: Vetting Imbalance Reference Counting in Linux kernel (USENIX Security 2022)](https://www.usenix.org/system/files/sec22summer_liu-jian.pdf)
