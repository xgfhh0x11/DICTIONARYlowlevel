# USMA (User-Space Mapping Attack)

> Convert a heap UAF/OOB/double-free into an arbitrary read/write by corrupting `pg_vec` so `packet_mmap()` maps attacker-chosen kernel pages (kernel `.text`, page tables) straight into userspace.

## Mechanism

!!! note "Why it works"
    `AF_PACKET` sockets support a memory-mapped ring buffer (`PACKET_RX_RING` /
    `PACKET_TX_RING`). When you `setsockopt()` such a ring, the kernel allocates a
    **`pg_vec`** — an array of kernel pointers, each pointing at a block of the
    ring's backing pages. Later, `mmap()` on the socket fd calls `packet_mmap()`,
    which walks `pg_vec`, converts each stored pointer to its `struct page`, and
    hands it to **`vm_insert_page()`** to map that physical page into the calling
    process's address space.

    The trust assumption is that every entry in `pg_vec` points at memory the
    kernel allocated for the ring. USMA breaks exactly that assumption: if a memory
    corruption bug lets you overwrite one `pg_vec` entry, you can make it point at
    **any kernel virtual address**. `packet_mmap()` then dutifully maps *that* page
    into userspace, giving you a userspace window onto arbitrary kernel memory. The
    invariant abused: *`pg_vec` entries are assumed kernel-owned ring pages, but
    nothing re-validates them before `vm_insert_page()`.*

This is a **universal converter**: it turns "I can corrupt one kernel pointer"
(the output of a UAF, OOB write, or double-free) into "I can read and write
arbitrary kernel memory from userspace" — including remapping the kernel's own
code or page tables, sidestepping the usual KASLR-leak + ROP requirements.

## Walkthrough

!!! warning "Authorized testing only"
    `AF_PACKET` ring setup needs `CAP_NET_RAW`; in a user namespace an unprivileged
    user may hold it over a private net ns. Test only on a VM you own.

**1. Set up a packet ring (allocates `pg_vec`).** This part is benign:

```c
int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
int ver = TPACKET_V2;
setsockopt(s, SOL_PACKET, PACKET_VERSION, &ver, sizeof ver);

struct tpacket_req req = {
    .tp_block_size = 0x1000, .tp_block_nr = 1,
    .tp_frame_size = 0x1000, .tp_frame_nr = 1,
};
setsockopt(s, SOL_PACKET, PACKET_RX_RING, &req, sizeof req);
// kernel now holds pg_vec[0] -> a kernel page it allocated for this ring
```

**2. Corrupt a `pg_vec` entry with your bug.** Use the UAF/OOB/double-free to
overwrite `pg_vec[0]` so it points at the kernel virtual address you want to
expose. Two high-value targets:

```text
# (a) kernel .text  -> remap a code page, patch an instruction to flip creds
# (b) a PTE/PMD page -> a Dirty-Pagetable-style data-only write primitive
pg_vec[0] = (void *) target_kva;   // written via the corruption primitive
```

The exact corruption depends on your bug: spray `pg_vec` arrays into the
victim cache, free the victim, and reclaim its slot so your controlled write
lands on a `pg_vec` pointer.

**3. Map the target into userspace.** `mmap()` the socket fd; `packet_mmap()`
feeds your forged pointer to `vm_insert_page()`:

```c
char *kpage = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE,
                   MAP_SHARED, s, 0);
// kpage[] now aliases target_kva: read = kernel read, write = kernel write
```

**Expected effect:** `kpage` is a userspace alias of an arbitrary kernel page.
Reading it leaks kernel memory (no separate KASLR oracle needed if you remap a
known structure); writing it modifies kernel memory directly — e.g. overwrite a
`.text` byte to neutralize a check, or edit a page table to gain physical R/W and
then patch your own `cred` for root.

??? example "Why it is 'universal'"
    USMA does not care *how* you got the single pointer overwrite. UAF, OOB write,
    and double-free all reduce to "control one `pg_vec` entry," after which the
    read/write primitive is identical — which is what makes it a generic
    exploitation backend across many CVEs (e.g. CVE-2021-22600, CVE-2022-34918).

## Detection

- An `AF_PACKET` ring whose `pg_vec` pointer resolves outside the ring's own
  allocation, or a `vm_insert_page()` mapping a page that overlaps kernel `.text`
  or page-table pages, is anomalous.
- Behavioral: heavy `PACKET_RX_RING` setup interleaved with heap-spray syscalls
  on the same slab, followed by `mmap()` of the socket fd.

## Mitigation

- Restrict `CAP_NET_RAW` / unprivileged user namespaces (`AF_PACKET` ring needs
  it) — removes the primitive for unprivileged attackers.
- Generic slab hardening that blocks the underlying corruption: freelist
  randomization/hardening, `CONFIG_SLAB_FREELIST_HARDENED`, allocator integrity
  checks, and `init_on_free` reduce the chance of reclaiming `pg_vec`.
- Mark kernel `.text` read-only (`CONFIG_STRICT_KERNEL_RWX`) so the `.text`-remap
  variant cannot write, pushing the attacker to the harder page-table route.

## References

- Yong Liu, Xiaodong Wang, Jun Yao — *USMA: Share Kernel Code with Me*
  (Black Hat Asia 2022), whitepaper —
  <https://i.blackhat.com/Asia-22/Thursday-Materials/AS-22-YongLiu-USMA-Share-Kernel-Code-wp.pdf>
- Slides —
  <https://i.blackhat.com/Asia-22/Thursday-Materials/AS-22-YongLiu-USMA-Share-Kernel-Code.pdf>