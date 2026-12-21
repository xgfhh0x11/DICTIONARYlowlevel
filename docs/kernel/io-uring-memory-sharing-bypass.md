# io_uring memory-sharing bypass (CVE-2025-21836)

> `IORING_REGISTER_PBUF_RING` reuses an existing `io_buffer_list` that was created for legacy provided buffers and later emptied, violating the assumption that its fields stay stable after publication — a type-confusion / UAF on the shared buffer-list structure.

## Mechanism

io_uring's provided-buffer machinery has two flavors backed by the same `struct io_buffer_list`: legacy/classic buffers (added with `IORING_OP_PROVIDE_BUFFERS`, chained via `bl->buf_list`) and ring buffers (registered with `IORING_REGISTER_PBUF_RING`, described by `bl->buf_ring`). These two views share a union, so the same memory means different things in each mode.

!!! note
    When `IORING_REGISTER_PBUF_RING` finds an existing, now-empty `io_buffer_list` (originally created for legacy buffers), it reuses it and `io_alloc_pbuf_ring()` flips it into ring mode (`bl->is_mmap = 1`, allocates ring pages). But the buffer list can still be reached concurrently — the mmap validation path (`io_uring_validate_mmap_request()` / `io_pbuf_get_bl()`) can bump `bl->refs` after allocation but before the refcount is reset, an "incorrect update of the reference count." Combined with the `buf_list`/`buf_ring` union overlap, the freed/reused `io_buffer_list` stays reachable via the xarray with inconsistent fields — a use-after-free / type confusion.

!!! warning
    The invariant being broken is "most fields of `io_buffer_list` must stay stable after publish." Reusing a published structure and re-typing it under concurrency is the root cause; the fix is to *always reallocate* a fresh `io_buffer_list` instead of reusing the legacy one.

## Walkthrough

Presented as "Déjà Vu in Linux io_uring: Breaking Memory Sharing Again After Generations of Fixes" (Pumpkin Chang / u1f383). Conceptual path:

1. Create a legacy provided-buffer group with `IORING_OP_PROVIDE_BUFFERS`, allocating an `io_buffer_list`.
2. Empty that buffer group so the list is eligible for reuse.
3. Register a buffer ring with `IORING_REGISTER_PBUF_RING` targeting the same group id, so `io_register_pbuf_ring()` → `io_buffer_get_list()` reuses the stale list and `io_alloc_pbuf_ring()` re-types it.
4. Race the mmap-validation refcount path to leave the reused list with inconsistent state and a corrupted refcount, yielding the UAF/type-confusion on `io_buffer_list`.

## Detection

KASAN reports use-after-free / refcount underflow on `io_buffer_list`. The trigger sequence (legacy provide-buffers → empty → register pbuf ring on the same group with concurrent mmap) is the observable behavior.

## Mitigation

Update to a kernel where `io_register_pbuf_ring()` always allocates a new `io_buffer_list` rather than reusing the legacy one. Restricting unprivileged io_uring removes the surface.

## References

- [Déjà Vu in Linux io_uring (slides, u1f383 / Hexacon 2025)](https://u1f383.github.io/slides/talks/2025_Hexacon-Deja_Vu_in_Linux_io_uring_Breaking_Memory_Sharing_Again_After_Generations_of_Fixes.pdf)
- [A Series of io_uring pbuf Vulnerabilities (u1f383)](https://u1f383.github.io/linux/2025/03/02/a-series-of-io_uring-pbuf-vulnerabilities.html)
- [Use After Free in io_uring — CVE-2025-21836 (Snyk)](https://security.snyk.io/vuln/SNYK-CENTOS9-KERNELRTDEBUGKVM-9373550)
