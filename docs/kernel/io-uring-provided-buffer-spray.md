# io_uring provided-buffer spray

> Use io_uring provided buffers to allocate many controlled `io_buffer` objects in a small kmalloc cache, a convenient heap-spray primitive for reclaiming freed slots.

## Mechanism

io_uring lets an application hand the kernel pools of buffers ahead of time. Classic provided buffers are added with the `IORING_OP_PROVIDE_BUFFERS` opcode; ring-based provided buffers are registered with `IORING_REGISTER_PBUF_RING`. Adding classic provided buffers causes the kernel to allocate `struct io_buffer` objects to track them.

!!! note
    Each provided buffer is tracked by a small `io_buffer` kernel object (linked via `&bl->buf_list`). Because the attacker chooses how many buffers to provide and with what addresses/lengths, this is a controllable allocation in a small cache (`io_buffer` is documented as landing in **kmalloc-32**). That makes it a clean reclaim/spray primitive: free a victim object, then provide buffers to refill the slab and overlay `io_buffer`s onto the freed slot.

!!! warning
    Spray utility depends on the target object's size matching the `io_buffer` cache. For other sizes, ring-based provided buffers (`IORING_REGISTER_PBUF_RING`) allocate page-backed rings instead, which is a different (page-level) primitive — see [io_uring provided-buffer ring UAF](io-uring-provided-buffer-ring-uaf.md).

## Walkthrough

Conceptual spray flow with classic provided buffers:

1. Set up an io_uring instance (`io_uring_setup`).
2. Submit `IORING_OP_PROVIDE_BUFFERS` SQEs specifying a count of buffers, a length, a buffer group id, and a starting buffer id; the kernel allocates the corresponding `io_buffer` objects.
3. Use this immediately after freeing a victim object in the same cache so the allocator reuses the freed slot for `io_buffer`s under attacker control.
4. Pair with an info-leak or overwrite primitive: e.g. an object whose contents the attacker controls overlapping a dangling reference.

This spray appears as a building block in several io_uring exploits and is one reason small-cache objects like `io_buffer` are favored reclaim targets.

## Detection

High-volume `IORING_OP_PROVIDE_BUFFERS` submissions from an unprivileged task, or many `io_buffer` allocations in `kmalloc-32`, are observable. KASAN catches the UAF that the spray is being used to exploit.

## Mitigation

Restricting unprivileged io_uring (`/proc/sys/kernel/io_uring_disabled`) removes the spray surface. Slab hardening (`CONFIG_SLAB_FREELIST_RANDOM`, dedicated/random kmalloc caches) reduces deterministic overlap of `io_buffer` onto a chosen victim slot.

## References

- [A Series of io_uring pbuf Vulnerabilities (u1f383)](https://u1f383.github.io/linux/2025/03/02/a-series-of-io_uring-pbuf-vulnerabilities.html)
- [io_uring — new code, new bugs, and a new exploit technique (STAR Labs)](https://starlabs.sg/blog/2022/06-io_uring-new-code-new-bugs-and-a-new-exploit-technique/)
