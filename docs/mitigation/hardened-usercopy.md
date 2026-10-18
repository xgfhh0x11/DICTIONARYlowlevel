# Hardened usercopy

> Linux `CONFIG_HARDENED_USERCOPY` bounds-checks every `copy_to_user` / `copy_from_user` against the slab object's whitelisted region, stack frame, and kernel text/rodata, so a buggy copy cannot over-read or over-write into adjacent memory.

## Mechanism

`copy_to_user()` / `copy_from_user()` move arbitrary-length buffers across the
user/kernel boundary. If a length or pointer is attacker-influenced, a copy can
run off the end of its intended object and **disclose** adjacent kernel memory
(over-read) or **corrupt** it (over-write) — a classic information-leak and
heap-corruption primitive.

Hardened usercopy interposes a check on every such copy. The whitelisting
extension (ported from grsecurity/PaX `PAX_USERCOPY` by David Windsor, reviewed
by Kees Cook) lets a slab cache declare a **usercopy region** inside its
objects: `kmem_cache_create_usercopy()` takes a `useroffset` (where the
copyable window begins) and `usersize` (its length; `0` means *no* copying is
allowed from this cache).

!!! note "Invariant hardened usercopy enforces"
    Whenever an object obtained from the slab allocator is passed to a
    user-space copy function, the area to be copied must lie **entirely within
    the whitelisted window** `[useroffset, useroffset + usersize)`. Any copy
    that would cross the object boundary, span the wrong region, or originate
    from a `usersize == 0` cache is **rejected** (the kernel reports
    `usercopy: kernel memory ...` and `BUG`s). The check also covers:

    - **slab objects** — copy must stay inside the object's usercopy region;
    - **stack** — copy must lie within the current stack frame, not run off it;
    - **kernel text / rodata** — copies overlapping `.text`/`.rodata` are
      forbidden, since those are never legitimate copy sources/targets.

    Each object may expose only a *single* region, which forces drivers to group
    user-exposed fields together. After the whitelisting series, less than ~15%
    of slab-cache memory remains exposed to usercopy bugs on a fresh boot.

`GFP_USERCOPY` / dedicated usercopy slabs further isolate user-exposed objects
to complicate heap-layout attacks.

## Walkthrough

**1. Confirm the feature is built in.**

```text
$ zgrep HARDENED_USERCOPY /proc/config.gz
CONFIG_HARDENED_USERCOPY=y
```

**2. Read a real whitelist annotation.** Caches that expose data to userspace
declare their window explicitly, e.g. the per-architecture FPU/`task_struct`
caches call `kmem_cache_create_usercopy(name, size, align, flags,
useroffset, usersize, ctor)`. A generic cache created with
`kmem_cache_create()` has `usersize == 0`, so copying *any* of its bytes to/from
userspace is rejected.

**3. Observe a rejection.** A copy that overruns the whitelisted region aborts
the offending task with a report:

??? example "usercopy violation report"
    ```text
    usercopy: Kernel memory overwrite attempt detected to slab 'kmalloc-512'
              (offset 480, size 64)!
    ------------[ cut here ]------------
    kernel BUG at mm/usercopy.c:NNN!
    ...
    Call Trace:
     usercopy_abort+0x...
     __check_heap_object+0x...
     __check_object_size+0x...
     copy_to_user+0x...
    ```

!!! warning "Whitelisting depends on correct annotations"
    The check only protects what is annotated. A missing whitelist historically
    fell back to checking the whole **slab allocation size** rather than the
    intended field range (`CONFIG_HARDENED_USERCOPY_FALLBACK`, with a `WARN()` to
    flag the gap), which is weaker than a tight `usersize`. It also does not
    catch a copy that stays *within* an over-broad whitelist.

## Detection

A violation is self-reporting: `__check_object_size()` / `__check_heap_object()`
call `usercopy_abort()`, which logs the cache name, offset, and size before
killing the task — useful both as a runtime defense and as a signal during
fuzzing that a driver mis-sized a copy.

## Mitigation

Pair with [SMAP](supervisor-mode-access-prevention.md) (which blocks
unintended kernel access to user pages at all), slab hardening
([slab freelist hardening](slab-freelist-hardening.md)), and
[init-on-alloc](init-on-alloc.md) to reduce what a leaked region can reveal.

## References

- LWN.net. *Hardened usercopy whitelisting.* — <https://lwn.net/Articles/727322/>
- Kees Cook / kernel-hardening. *[PATCH 00/23] Hardened usercopy whitelisting.* —
  <https://www.openwall.com/lists/kernel-hardening/2017/06/19/17>
