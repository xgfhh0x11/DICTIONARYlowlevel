# grsecurity AUTOSLAB

> grsecurity compiler-plugin feature that gives each generic kernel allocation site its own dedicated SLAB cache, breaking the cross-cache reuse and heap-spray primitives most kernel exploits rely on.

## Mechanism

Generic kernel allocations (`kmalloc`, `kzalloc`, ...) draw from a small set of
size-bucketed shared caches (`kmalloc-64`, `kmalloc-128`, ...). Because *many
unrelated object types* land in the same bucket, an attacker who frees a
victim object can immediately reallocate a controllable object of the same size
over the freed slot — the heap-spray / use-after-free reuse primitive — and
*cross-cache* attacks recycle whole slab pages back through the page allocator to
overlap one cache's objects with another's.

AUTOSLAB attacks the root assumption: it uses a **compiler plugin** to
instrument heap allocation functions automatically so that *each generic
allocation site* (`k*alloc*`) draws from its **own dedicated memory cache**,
with little manual modification. Wrapper allocators such as `sock_kmalloc` are
**inlined** so that each distinct caller emits a distinct `kmalloc` statement and
therefore gets its own cache.

!!! note "Invariant AUTOSLAB enforces"
    Two objects of *different declared types/allocation sites* never share a
    slab cache, so a freed slot can only be reclaimed by an allocation **from the
    same site/type**. The classic "free type A, spray type B of equal size into
    the hole" primitive is denied by construction, and several anti-cross-cache
    hardenings make page-level recycling unreliable:

    - a **random offset at the beginning of slab pages** (up to 8 bytes added to
      object size) disrupts precise payload alignment;
    - freed slab pages are added to the **tail** of the buddy-allocator freelist,
      reducing attacker control over recycling order;
    - slab page **order is dynamically increased**, forcing an attacker to
      fragment higher-order pages first;
    - frees targeting the **middle of an object** are rejected.

    The defense's boundary: objects allocated *directly* from the buddy/page
    allocator are not covered, and newly introduced wrapper functions need
    annotation.

## Walkthrough

AUTOSLAB ships only in grsecurity-patched kernels, so it cannot be reproduced on
a stock tree. You observe it through the slab namespace instead of a shared
`kmalloc-N` bucket.

**1. Inspect the live cache list.** On a stock kernel, generic allocations all
share size buckets:

```text
$ sudo cat /proc/slabinfo | awk '{print $1}' | grep '^kmalloc-'
kmalloc-8
kmalloc-16
kmalloc-32
kmalloc-64
...
```

On an AUTOSLAB kernel the same data structure types appear as **per-site
dedicated caches** rather than collapsing into the shared `kmalloc-N` pools, so
two unrelated allocations of identical size live in separate caches.

!!! warning "Not a substitute for fixing the bug"
    AUTOSLAB raises the cost of *exploiting* a use-after-free or overflow; the
    underlying memory-safety bug still exists. It also does not protect objects
    that bypass the slab allocator (direct page-allocator allocations), so a
    full exploit chain may pivot to those.

**2. Compare against upstream's narrower variant.** Mainline later landed a
"dedicated bucket allocator" (`kmem_buckets` / `kmalloc()` call-site caches)
that generalizes the same idea for a subset of call sites; the LWN coverage and
the grsecurity write-up contrast the two approaches and their coverage.

## Detection

There is no runtime "alert" — AUTOSLAB is preventive. Failed exploit attempts
surface as the usual slab-hardening faults (e.g. rejected mid-object frees) or
simply as the spray landing in the wrong, isolated cache and the
use-after-free read/write hitting unrelated or unmapped data rather than
attacker-controlled bytes.

## Mitigation

AUTOSLAB pairs with the rest of the kernel heap-hardening stack — see
[slab freelist hardening](slab-freelist-hardening.md),
[slab freelist randomization](slab-freelist-randomization.md),
[init-on-free](init-on-free.md), and
[randstruct](randstruct-structure-layout-randomization.md) — which together
attack different links of the reuse-and-corrupt chain.

## References

- grsecurity. *How AUTOSLAB Changes the Memory Unsafety Game.* —
  <https://grsecurity.net/how_autoslab_changes_the_memory_unsafety_game>
- LWN.net. *Per-call-site slab caches for heap-spraying protection.* —
  <https://lwn.net/Articles/986174/>
