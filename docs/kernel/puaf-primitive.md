# PUAF (Physical Use-After-Free) primitive

> A primitive where physical pages are freed back to the kernel while userspace still holds dangling read/write PTEs that map them, giving read/write over whatever kernel object is later reallocated into those pages.

## Mechanism

PUAF is the generic primitive at the heart of `felix-pb`'s `kfd` exploits (PhysPuppet, Smith, Landa). Where a classic use-after-free dangles a *virtual* pointer to a freed object, a PUAF dangles a *page-table entry*: the physical page is on the free list, but a valid PTE in the attacker's address space still points at it with `VM_PROT_READ | VM_PROT_WRITE`.

!!! note
    The invariant a kernel maintains is that **a physical page may only be reused after every PTE mapping it has been torn down** (`pmap_disconnect()`). A PUAF bug violates this: through a VM/pmap desynchronization (e.g. an unaligned VM entry, a double map, or a missing `pmap_disconnect()` on reap), the page is freed *while its PTE survives*. The attacker therefore has a stable user VA that reads and writes raw physical memory the kernel believes is free — and will hand out to the next allocation request. Whatever kernel object lands there becomes attacker-readable and -writable **without any kernel pointer ever being forged**, which is why PUAF sidesteps mitigations like `zone_require()` / data-PAC that only guard *pointers*.

## Walkthrough

A PUAF exploit has two halves: (1) a bug that produces the dangling PTEs, (2) a generic "grab + reallocate + scan + corrupt" pipeline to turn it into kernel read/write (`krkw`).

```c
// (1) A bug (e.g. PhysPuppet / Landa) leaves N dangling R/W PTEs at puaf_uaddr.
//     The physical pages behind them are now free.

// (2a) grab_free_pages: force the kernel to reallocate the freed pages with
//      a target object. kfd uses krkw_helper_grab_free_pages() driving
//      vm_copy() over purgeable regions until the PUAF pages are reused.

// (2b) spray a recognizable kernel object into the freed pages, e.g.
//      kqueue_workloop_ctl() -> kqworkloop, sem_open() -> psemnode, dup() -> fileproc
```

The exploit then scans the PUAF pages *through the dangling PTEs* for a magic value it planted, locates the target object, and corrupts one non-PAC'd pointer:

```c
// (3) overwrite a pointer inside the reclaimed object via the dangling PTE:
//       socket method:  inp6_outputopts
//       kqueue method:  kqwl_owner
// (4) a normal syscall that follows that pointer now reads/writes attacker memory,
//     e.g. kread_sem_open() abuses psemnode->pinfo via proc_info() to leak 8 bytes.
```

??? example "Bootstrapping to full kernel R/W"
    The first weak `kread8`/`kwrite8` is used to set up a faster, arbitrary-size primitive. On supported builds `kfd` bootstraps a perfmon-based read/write (`perf_init()` / `perf_free()`), after which the exploit has clean arbitrary kernel memory access and can patch credentials / unsandbox.

!!! warning
    PUAF gives **physical** read/write of reallocated pages — extremely powerful, but the attacker must win the race to reallocate the freed pages with a *useful* object before the kernel reuses them for something inert (or panics on a stale mapping). Reliability hinges on the grab/spray ordering.

## Detection

- Page-fault / pmap anomalies and panics on affected Apple builds.
- Heavy use of purgeable-memory + spray syscalls (`kqueue_workloop_ctl`, `sem_open`) in quick succession is characteristic.

## Mitigation

- Fix the underlying VM/pmap desync bugs so pages are never freed with live PTEs.
- `zone_require()` and PAC raise the cost of the *post-PUAF* corruption step; PPL/SPTM on newer Apple silicon restrict direct physical-page tampering.

## References

- [felix-pb, kfd repository (PUAF exploits)](https://github.com/felix-pb/kfd)
- [kfd: exploiting PUAFs writeup](https://github.com/felix-pb/kfd/tree/main/writeups)
