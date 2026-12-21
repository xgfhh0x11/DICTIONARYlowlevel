# RCU callback UAF read KASLR defeat

> Trigger `call_rcu()` on a controlled object so the kernel writes a `.text` function pointer into its `rcu_head`, then read that pointer back through an adjacent use-after-free / out-of-bounds primitive to leak the kernel base and defeat KASLR.

## Mechanism

!!! note
    Read-Copy-Update (RCU) defers the destruction of an object until a *grace period* has elapsed — a point at which every CPU is guaranteed to have left any RCU read-side critical section, so no reader can still hold a stale pointer. To schedule that deferred free, the kernel embeds a `struct rcu_head` (alias `struct callback_head`) in the object and calls `call_rcu(head, func)`. The invariant being abused is that `call_rcu()` *writes the callback function pointer into the object itself* before the grace period ends:

    ```c
    struct callback_head {
        struct callback_head *next;                     // offset 0
        void (*func)(struct callback_head *head);       // offset 8
    } __attribute__((aligned(sizeof(void *))));
    #define rcu_head callback_head
    ```

    `func` holds the address of a kernel `.text` routine (the destructor / freeing callback). Because KASLR shifts the whole kernel image by a single random base, *any* leaked `.text` pointer reveals the kernel base after subtracting its known static offset. If you have a read primitive (UAF read or adjacent out-of-bounds read) that can reach `head->func` *before* the grace period runs the callback, you turn a deferred-free implementation detail into a KASLR oracle — no write primitive required.

## Walkthrough

The classic instance pairs an object you can read past with a freed-then-reallocated object whose first member is an `rcu_head`. A common reclaim target is `struct user_key_payload`, whose layout begins with an `rcu_head` and which is freed via `call_rcu()` when the key is revoked.

1. Get two objects adjacent in the same slab cache: object A (you can read out-of-bounds past its end) and object B (the RCU-managed object). B's `rcu_head` lands at a fixed offset reachable from A.

```c
/* user_key_payload: rcu_head is the first member, so func lands at +8 */
struct user_key_payload {
    struct rcu_head rcu;     /* next @ +0, func @ +8 */
    unsigned short datalen;
    char data[];
};
```

2. Cause the kernel to call `call_rcu()` on B. For a key payload this happens when the key is updated or revoked — the old payload is scheduled for RCU-deferred free, so the kernel writes the destructor pointer into `rcu->func`:

```bash
# pseudo-trigger: revoke/update the key whose payload backs object B
keyctl revoke <key_id>
```

3. Immediately — *without sleeping* — read object B's `rcu_head.func` through A's out-of-bounds / UAF read. The race window is the RCU grace period; once it elapses the callback runs and the memory is freed (and reused), destroying the leak. Reading promptly avoids both that free and the value being overwritten.

```c
/* read 24 bytes past A into B's rcu_head; func is the leaked .text pointer */
unsigned long leak[3];
oob_read(A, leak, sizeof(leak));          /* leak[0]=next, leak[1]=func */
unsigned long kbase = leak[1] - KNOWN_FUNC_OFFSET;
printf("kernel base: %lx\n", kbase);
```

??? example "Why `func` is a stable, known offset"
    The pointer stored is the address of a specific freeing callback (e.g. the payload destructor passed to `call_rcu`). That symbol sits at a fixed file offset in the kernel image, so `leaked_func - static_offset(symbol)` yields the randomized base. The static offset is read once from the matching `vmlinux` / `System.map` for the target kernel. Nothing here depends on heap addresses, so the leak is reliable across boots.

## Detection

This is an exploitation primitive built on a separate memory-safety bug (the UAF/OOB read), not a bug class of its own — detection belongs to the underlying flaw. KASAN flags the out-of-bounds / use-after-free read that supplies the leak. The RCU machinery itself behaves normally; the abuse is purely a *read* of legitimately-written callback state during the grace period.

## Mitigation

The leak relies on a usable read primitive reaching a freed/adjacent `rcu_head`, so the same hardening that blunts UAF reads applies: cache separation (`CONFIG_RANDOM_KMALLOC_CACHES`) makes co-locating A and B harder, and zero-on-free / freelist hardening shortens the window in which stale callback state is readable. Eliminating the underlying OOB/UAF read removes the oracle entirely. KASLR alone does not help — that is exactly what this technique defeats. See [kernel-base-leak-via-ops-pointer](kernel-base-leak-via-ops-pointer.md) and [kptr-restrict-pk-pointer-leak-bypass](kptr-restrict-pk-pointer-leak-bypass.md) for related leak vectors.

## References

- [Abusing RCU callbacks with a Use-After-Free read to defeat KASLR (anatomic.rip)](https://anatomic.rip/abusing_rcu_callbacks_to_defeat_kaslr/)
