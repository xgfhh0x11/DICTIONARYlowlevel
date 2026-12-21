# Filesystem object data-only attack

> Escalate privilege by corrupting or swapping *data* fields in file-subsystem objects (credentials, file mode flags, page references) rather than hijacking control flow, sidestepping CFI/KASLR/SMAP.

## Mechanism

A data-only (data-oriented programming) attack never redirects execution. It violates the binding between a security-relevant data field and the privilege decision derived from it — e.g. a write permission is decided once from `file->f_mode`, so flipping `FMODE_WRITE` after the check grants writes the policy never intended.

!!! note
    The "Beyond Control" study (arXiv:2401.17618) groups exploitable file-system fields into three families: **Flags** (`inode.i_mode`, `file.f_mode`, `posix_acl.e_perm`, `vm_area_struct.vm_flags`, `pipe_buffer.flags`), **References** (`file.f_mapping`, `address_space.i_pages`, `bio.bi_iter.bi_sector`, `buffer_head.b_blocknr`), and **Operations** (`bio.bi_opf`, `request.cmd_flags`, `iomap_dio.flags`). Corrupting any one re-points or re-authorizes an I/O without touching a function pointer, so CFI, KASLR and SMAP are largely irrelevant.

!!! warning
    Because no kernel pointer is dereferenced under attacker control, these attacks frequently need **no KASLR leak** and survive control-flow-integrity mitigations that would block a classic ROP chain.

## Walkthrough

Representative concrete techniques built on this principle:

- **DirtyCred** (Lin, Wu, Xing; ACM CCS 2022): abuse heap reuse to *swap* a low-privilege object for a high-privilege one of the same type. Free a writable `struct file` after its permission check but before the write, reclaim the slot with a read-only file's `struct file`, and the in-flight write lands in the read-only file. See [DirtyCred credential swap](dirtycred-credential-swap.md) and [DirtyCred file exploitation](dirtycred-file-exploitation.md).
- **Dirty Pagetable** (Nicolas Wu): hold a dangling reference to a page-table page and edit PTEs for arbitrary physical read/write — a pure data-only primitive. See [Dirty PageTable](dirty-pagetable-page-table-data-only-attack.md).
- **Bridge objects** ("Beyond Control"): objects holding a `struct page *` (e.g. `pipe_buffer.page`, `bio_vec.bv_page`) create page-granularity dangling references that survive slab-cache boundaries, avoiding cross-cache. The paper reports 23/282 fields exploitable and 10 end-to-end exploits with mitigations enabled.

Window control for the swap step is typically obtained with [FUSE](fuse-based-exploitation.md) or filesystem locks, holding the kernel between the permission check and the write.

## Mitigation

DirtyCred's proposed defense isolates privileged objects (`cred`, `file`) into a dedicated virtual-memory region so they cannot share a slab with attacker-controlled objects of the same type. Slab hardening (`CONFIG_SLAB_FREELIST_HARDENED`, dedicated caches, cross-cache mitigations) raises the bar, but page-level bridge-object UAFs defeat slab isolation and require page-granularity defenses.

## References

- [Beyond Control: Novel File System Objects for Data-Only Attacks (arXiv)](https://arxiv.org/html/2401.17618)
- [Linux Kernel PWN | 06 DirtyCred (Fernweh)](https://blog.wohin.me/posts/linux-kernel-pwn-06/)
- [The DirtyCred Vulnerability Haunting the Linux Kernel (SecurityWeek)](https://www.securityweek.com/dirtycred-vulnerability-haunting-linux-kernel-8-years/)
