# /proc/PID/pagemap physical address leak

> Translate a virtual address to its physical frame number by reading the 64-bit-per-page entries in `/proc/PID/pagemap`, giving userspace a virtual→physical oracle.

## Mechanism

!!! note
    `/proc/PID/pagemap` exposes one **64-bit entry per virtual page**. For a present
    page, bit 63 is set and bits 0–54 hold the page frame number (PFN). Indexing the file
    at `(vaddr / PAGE_SIZE) * 8` yields the entry for `vaddr`, and the physical address is
    `phys = (PFN << PAGE_SHIFT) | (vaddr & (PAGE_SIZE - 1))`. This hands a userspace
    process a virtual→physical translation oracle — exactly what physical-memory attacks
    (Rowhammer templating, DMA, cache eviction-set building) need.

Entry bit layout (present page):

```text
Bits 0-54   page frame number (PFN) if present
Bit  55     pte is soft-dirty
Bit  56     page exclusively mapped (since 4.2)
Bits 57-60  zero
Bit  61     page is file-page or shared-anon (since 3.5)
Bit  62     page swapped
Bit  63     page present
```

Swapped page: bits 0–4 = swap type, bits 5–54 = swap offset.

## Walkthrough

Resolve the PFN for a virtual address `vaddr` in your own process:

```c
uint64_t entry, pfn, phys;
int fd = open("/proc/self/pagemap", O_RDONLY);
off_t off = (vaddr / 0x1000) * sizeof(uint64_t);
pread(fd, &entry, sizeof(entry), off);

if (entry & (1ULL << 63)) {                 /* present */
    pfn  = entry & ((1ULL << 55) - 1);      /* bits 0-54 */
    phys = (pfn << 12) | (vaddr & 0xfff);
}
```

!!! warning
    Without `CAP_SYS_ADMIN` on kernels >= 4.2 the PFN field reads back as **0** — the
    file still opens, but `entry & ((1ULL<<55)-1)` is zero, so the translation fails.
    Touch (write to) the page first to force it present, otherwise bit 63 is clear.

## Detection

A monitored process opening `/proc/self/pagemap` and reading non-zero PFNs implies it
holds `CAP_SYS_ADMIN`; auditing for pagemap reads from unprivileged contexts flags
attempts to build a phys-map oracle.

## Mitigation

From the kernel pagemap documentation:

- Since Linux 4.0 only users with **CAP_SYS_ADMIN** can obtain PFNs.
- In 4.0 and 4.1 unprivileged `open()` fails with `-EPERM`.
- Since 4.2 the file opens but the **PFN field is zeroed** for callers without
  `CAP_SYS_ADMIN`.

The stated rationale: "information about PFNs helps in exploiting Rowhammer."

## References

- [Examining Process Page Tables — pagemap.rst (kernel.org v4.19)](https://www.kernel.org/doc/html/v4.19/_sources/admin-guide/mm/pagemap.rst.txt)
