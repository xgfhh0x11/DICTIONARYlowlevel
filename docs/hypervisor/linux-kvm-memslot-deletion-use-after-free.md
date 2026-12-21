# Linux KVM memslot deletion use-after-free (CVE-2020-36313)

> A bug introduced by KVM's dynamic memslot allocation lets memslot deletion leave a stale "last used" (LRU) cache index, causing out-of-range / use-after-free access while searching the memslot array.

## Mechanism

!!! note
    KVM tracks a guest's physical memory layout as an array of **memslots**
    (`struct kvm_memory_slot`). Lookups (`search_memslots()` /
    `__gfn_to_memslot()` in `virt/kvm/kvm_main.c`, plus s390's approximation in
    `arch/s390/kvm/kvm-s390.c`) are accelerated by a cached **"last used slot"
    (LRU) index**, on the assumption that consecutive translations hit the same
    slot.

    The broken invariant is that this cached index must always point inside the
    *current, live* set of used slots. When dynamic memslot allocation was added,
    **deleting a memslot** could leave the LRU index pointing at a slot that no
    longer exists (or past the end of the now-smaller array). A subsequent lookup
    trusts the stale index and performs an **out-of-range read** of freed/invalid
    memslot memory — a [use-after-free](../primitive/use-after-free.md) /
    out-of-bounds access. There is also the edge case of **zero used slots**,
    where the search must not dereference the array at all. The result is a
    host-side memory-safety violation reachable through normal memslot management
    (e.g. hot-unplug, deletion via the `KVM_SET_USER_MEMORY_REGION` ioctl path).

## Walkthrough

Public, patched material: NVD CVE-2020-36313 ("KVM subsystem allows out-of-range
access to memslots after a deletion, aka CID-0774a964ef56"), fixed before Linux
5.7 (commit `0774a964ef56`). Conceptual reproduction path:

1. A privileged host-side actor (e.g. the userspace VMM, or a path reachable by a
   local low-privileged caller) establishes several guest memory regions, warming
   the LRU "last used slot" cache to a particular index.
2. A memslot is **deleted**, shrinking the used-slot set. The LRU index is not
   reset and now references a slot outside the live range — or all slots are gone.
3. The next translation calls `search_memslots()`, which uses the stale LRU index
   and reads beyond the valid memslot array.

```c
// Conceptual: lookup trusting a cached index that deletion left dangling.
slot = slots->memslots[slots->lru_slot];   // index may now be out of range
if (gfn >= slot->base_gfn && ...)          // reads freed/invalid slot
```

!!! warning
    Fragments are illustrative of the bug class only; field/array names differ by
    kernel version. This is not a turnkey exploit.

## Detection

- Audit the memslot lookup fast path for any cached index (LRU / "last used")
  that is not invalidated on slot deletion, and for missing "zero used slots"
  guards.
- KASAN/UBSAN on the host kernel will flag the out-of-range memslot access during
  delete-then-lookup workloads.
- Host crashes, KASAN slab-out-of-bounds reports, or oopses correlated with
  memory-region teardown / device hot-unplug are behavioural signals.

## Mitigation

- Apply the upstream fix (reset the LRU cache when the cached slot becomes invalid
  on deletion, and explicitly handle the no-used-slots case), present in Linux 5.7+
  and in vendor backports.
- Keep host kernels patched to the distribution's KVM advisory level.
- Restrict access to the VMM/KVM ioctl surface to trusted management components.

## References

- NVD — CVE-2020-36313. https://nvd.nist.gov/vuln/detail/CVE-2020-36313
- Ubuntu Security — CVE-2020-36313. https://ubuntu.com/security/CVE-2020-36313
- LKML — "[PATCH 0/7] KVM: Fix memslot use-after-free bug" (search_memslots / LRU fix). https://lkml.iu.edu/hypermail/linux/kernel/2003.2/07056.html
