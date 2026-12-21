# QEMU load_device_tree() signed-int heap overflow

> A heap buffer overflow (CVE-2018-20815) in QEMU's `load_device_tree()` where a device-tree blob size flows through a signed-int path into the deprecated `load_image()`, letting an oversized/crafted DTB overflow the host allocation made for it.

## Mechanism

!!! note
    QEMU loads a flattened device tree (FDT/DTB) into guest RAM at boot via
    `load_device_tree()` in `device_tree.c`. The isolation invariant is that the
    buffer QEMU allocates on the host heap to hold the blob must be at least as large
    as the number of bytes subsequently copied into it. The bug is a classic
    size/type mismatch: the device-tree total size (`fdt_totalsize`) is handled
    through a **signed int** and the routine calls the **deprecated `load_image()`**,
    which returns/uses a signed length with no robust bound against the allocated
    size. A size value that overflows the signed int (or otherwise diverges from the
    allocation) makes QEMU copy more bytes than it reserved, writing guest/operator-
    influenced data past the end of a host heap object.

This is a host-process memory-safety failure during VM setup. Because the corruption
happens in the QEMU process address space, it crosses the guest/operator → host
boundary: a process able to influence the DTB (a malicious or oversized device-tree
blob) can corrupt host heap memory with QEMU's privileges, the precondition for host
code execution. The fix replaces `load_image()` with the size-checked
`load_image_size()` so the copy can never exceed the allocation.

## Walkthrough

Public, already-patched material (Red Hat / openwall advisory and upstream commit
`da885fe1ee8b4589047484bd7fa05a4905b52b17`). Conceptual reproduction path only:

1. `load_device_tree()` determines the blob size and allocates a host buffer sized
   from that value (a signed-int quantity derived from `fdt_totalsize`).
2. It then calls the deprecated `load_image()` to read the blob into that buffer.
   `load_image()` does not enforce the allocation size as an upper bound, and the
   signed size path means a crafted/oversized size can wrap or mismatch.
3. The copy writes more bytes than were allocated → out-of-bounds write on the host
   heap adjacent to the device-tree allocation.

!!! warning
    Historical, patched issue (QEMU 3.1.0). This entry documents the bug class only;
    it gives no host heap layout, offsets, or weaponized DTB.

??? example "Representative fix shape (illustrative)"
    ```c
    /* before (vulnerable): unchecked, signed-size load */
    fdt = g_malloc0(dt_size);
    load_image(filename, fdt);              /* may copy > dt_size */

    /* after (fixed, upstream): size-bounded load */
    fdt = g_malloc0(dt_size);
    if (load_image_size(filename, fdt, dt_size) < 0) { ... }  /* clamped to dt_size */
    ```

Expected observable on a non-exploit attempt: QEMU aborts / heap-corruption crash
during machine init while loading the device tree.

## Detection

- Host side: QEMU crash or glibc heap-corruption abort during early machine
  initialization (device-tree load), before the guest is fully up.
- ASan/instrumented builds flag a heap-buffer-overflow write in `load_device_tree()` /
  `load_image()`.
- Operationally: anomalously large or malformed `-dtb` / device-tree inputs.

## Mitigation

- Apply the QEMU fix for CVE-2018-20815 (use size-checked `load_image_size()` in
  `load_device_tree()`; commit `da885fe1ee8b4589047484bd7fa05a4905b52b17`).
- Do not load untrusted device-tree blobs; validate `-dtb` provenance and size.
- Defense-in-depth: run QEMU deprivileged/sandboxed (seccomp, SELinux/sVirt) so a
  host-process overflow is not full host control.

## References

- openwall oss-security, "CVE-2018-20815 QEMU: device_tree: heap buffer overflow while loading device tree blob": https://www.openwall.com/lists/oss-security/2019/03/27/1
- Red Hat Bugzilla 1693101 (CVE-2018-20815): https://bugzilla.redhat.com/show_bug.cgi?id=1693101
