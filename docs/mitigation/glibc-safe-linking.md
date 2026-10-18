# Glibc Safe-Linking

> glibc 2.32+ XORs the `fd` pointers in tcache/fastbin singly-linked lists with `(&pos >> 12)`, so an attacker who corrupts a freelist pointer must already know the heap's page address.

## Mechanism

The tcache and fastbins are singly-linked free lists threaded through each chunk's `fd` field. The classic "tcache poisoning" primitive overwrites that `fd` with an attacker-chosen address so the next allocation returns a pointer of the attacker's choosing. Safe-Linking (Check Point Research, 2020; merged into glibc 2.32, default on) mangles every such pointer before storing it and demangles on read:

```c
#define PROTECT_PTR(pos, ptr) \
  ((__typeof (ptr)) ((((size_t) pos) >> 12) ^ ((size_t) ptr)))
#define REVEAL_PTR(ptr)  PROTECT_PTR (&ptr, ptr)
```

`pos` is the address where the pointer is stored, `ptr` is the linked-list pointer. Right-shifting `pos` by 12 (`PAGE_SHIFT`) mixes the storage location's *page number* — randomized by ASLR — into the stored value.

!!! note "Invariant enforced"
    A stored freelist `fd` is no longer the raw next-chunk address but `(storage_page >> 12) XOR next`. To forge a `fd` that demangles to a chosen target, the attacker must know the heap page where the pointer lives — i.e. they need a heap-base leak. Blind injection of an arbitrary address is defeated.

A second, cheap check piggybacks on this: demangled pointers must satisfy chunk alignment (16 bytes on 64-bit). A randomly/incorrectly forged pointer fails alignment 15 out of 16 times on 64-bit, turning many corruptions into immediate aborts.

## Walkthrough

Compare pre- and post-2.32 behavior with a tiny tcache poison:

```c
#include <stdlib.h>
#include <stdio.h>
int main(void) {
    void *a = malloc(0x20);
    void *b = malloc(0x20);
    free(a); free(b);              // tcache: head -> b -> a
    // b's fd now stores PROTECT_PTR(&b->fd, a) on glibc >= 2.32,
    // i.e. (((size_t)&b->fd) >> 12) ^ (size_t)a  -- not the raw address of a.
    printf("stored fd word = %p\n", *(void **)b);
    printf("real a         = %p\n", a);
    return 0;
}
```

??? example "Expected output (glibc >= 2.32)"
    ```text
    stored fd word = 0x55a1c3d2e010   # mangled: differs from a, low bits scrambled
    real a         = 0x55a1c3d2f2a0
    # On glibc < 2.32 the stored fd word equals real a exactly.
    ```

!!! warning "Not a leak-proof barrier"
    Safe-Linking only borrows entropy from ASLR. With a heap-base/heap-address info leak the attacker can recompute `PROTECT_PTR` and forge a valid mangled pointer, so it raises the bar but does not eliminate freelist-corruption exploitation. It also does nothing against linear heap overflows that don't go through the `fd` of a freed chunk.

## Mitigation

Pair Safe-Linking with `glibc-tcache-double-free-key`, heap ASLR, and allocator hardening. The alignment check means correctly-aligned targets (page-aligned heap groomed to 16-byte boundaries) remain the practical attack path, so it does not replace eliminating the underlying UAF/overflow.

## References

- [Safe-Linking — Eliminating a 20-year-old malloc() exploit primitive (Check Point Research)](https://research.checkpoint.com/2020/safe-linking-eliminating-a-20-year-old-malloc-exploit-primitive/)
- [glibc patch: Add Safe-Linking to fastbins and tcache (libc-alpha)](https://sourceware.org/pipermail/libc-alpha/2020-March/112021.html)
