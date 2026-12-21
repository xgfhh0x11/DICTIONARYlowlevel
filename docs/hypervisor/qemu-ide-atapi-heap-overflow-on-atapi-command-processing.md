# QEMU IDE/ATAPI heap overflow on ATAPI command processing

> A guest-to-host heap buffer overflow (CVE-2015-5154, XSA-138) in QEMU's IDE/ATAPI emulation: when an ATAPI command's `end_transfer_func` does not properly complete the command, the DRQ bit and transfer function stay set, letting the guest keep reading past `s->data_end` and overflow `s->io_buffer`.

## Mechanism

!!! note
    QEMU's IDE core drives PIO data transfers through a fixed-size per-channel
    `io_buffer`, bounded by `s->data_ptr`/`s->data_end`, with an `end_transfer_func`
    callback invoked when a PIO chunk is exhausted. The isolation invariant is that
    when enough data has been transferred, `end_transfer_func` must call the command
    completion path so that DRQ (data-request) is cleared and the guest cannot ask for
    more bytes. CVE-2015-5154 is a violation of that invariant in ATAPI command
    handling: for certain commands (the disclosed case is **START STOP UNIT**), the
    completion functions are not called correctly, so the **DRQ bit and
    `s->end_transfer_func` remain set**. The guest then reads further bytes from the
    ATAPI data port; the code keeps serving from `s->io_buffer` past `s->data_end` and
    eventually **overflows `io_buffer`** on the host heap — a guest-controlled
    out-of-VM overflow that crosses the guest→host boundary (host code execution as
    the QEMU process).

The device is reachable from an unprivileged guest user whenever the guest has an
emulated **CD-ROM/ATAPI** drive, which is a common default; that is why the bug was a
practical guest-to-host escape and shipped with the QEMU/Xen (Xen 4.5.x and earlier)
device model.

## Walkthrough

Public, already-patched material: Xen Security Advisory 138 / oss-sec post (Kevin
Wolf, Red Hat) and the QEMU `hw/ide/atapi.c` fix. Conceptual path only.

1. Guest has an ATAPI CD-ROM. It issues an ATAPI command (e.g. START STOP UNIT) whose
   handler reaches `end_transfer_func` without correctly invoking command completion.
2. Because completion is skipped, **DRQ stays set** and `s->end_transfer_func` is not
   cleared — the device still advertises "more PIO data available."
3. The guest keeps reading the ATAPI data register. Each read advances past
   `s->data_end`, then past the end of `s->io_buffer`, returning/handling adjacent
   host heap bytes and corrupting host heap state.
4. With host-heap grooming the overflow can be steered into allocator metadata or
   function pointers in the QEMU process → host control-flow hijack.

!!! warning
    Historical, patched issue documented for the bug class. No exploit offsets or host
    heap layout are provided — illustrative only.

??? example "Root cause and the fix (per XSA-138 / oss-sec)"
    ```
    Cause: if end_transfer_func is called because enough data has been read/written
    for the current PIO transfer but fails to correctly call the command-completion
    functions, the DRQ bit and s->end_transfer_func remain set; the guest can then
    access bytes in s->io_buffer beyond s->data_end and eventually overflow io_buffer
    (observed with ATAPI START STOP UNIT).

    Fix: add explicit array-bounds checks before accessing the buffer instead of
    relying on end_transfer_func to behave correctly.
    ```

Expected observable on a vulnerable build: QEMU heap corruption / crash after a guest
issues the offending ATAPI sequence against an emulated CD-ROM.

## Detection

- Host side: QEMU crashes / heap-corruption aborts (or ASan reports in
  `hw/ide/atapi.c`) correlated with ATAPI activity from a guest with a CD-ROM.
- Behavioral: a guest driving ATAPI commands (e.g. repeated START STOP UNIT plus
  oversized PIO reads) in a pattern no normal optical-media driver produces.

## Mitigation

- Apply the QEMU/Xen fix for CVE-2015-5154 / XSA-138 (explicit `io_buffer` bounds
  checks in the ATAPI PIO path).
- Remove the emulated CD-ROM/ATAPI drive from guests that do not need it to drop the
  attack surface entirely.
- Defense-in-depth: deprivilege/sandbox the device model (seccomp, SELinux/sVirt) so
  heap corruption is contained rather than full host control.

## References

- Xen Security Advisory 138 (CVE-2015-5154) — oss-sec: https://seclists.org/oss-sec/2015/q3/212
- NVD — CVE-2015-5154: https://nvd.nist.gov/vuln/detail/CVE-2015-5154
