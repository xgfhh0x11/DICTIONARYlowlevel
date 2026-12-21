# QEMU ide_atapi_cmd_reply_end out-of-bounds read

> A guest-triggerable out-of-bounds read (CVE-2020-29443) in QEMU's ATAPI emulation where `ide_atapi_cmd_reply_end()` in `hw/ide/atapi.c` uses an unvalidated buffer index, reading past `io_buffer` and leaking adjacent host process memory to the guest.

## Mechanism

!!! note
    In QEMU's ATAPI PIO path, `ide_atapi_cmd_reply_end()` returns reply data to the
    guest from the IDE channel's `io_buffer`, advancing through it using an index/byte
    count that is partly driven by guest-visible state (e.g. the byte-count limit and
    the transfer position). The isolation invariant is that this index must stay
    within the bounds of the allocated `io_buffer` before any byte is handed back to
    the guest. CVE-2020-29443 is a missing validation: a **buffer index is not
    validated**, so `ide_atapi_cmd_reply_end()` reads beyond the end of `io_buffer`.
    The out-of-bounds bytes are returned to the guest, so host-process memory adjacent
    to the buffer leaks **across the guest→host boundary** — an information-disclosure
    primitive (and a potential aid to defeating host ASLR), reachable by any guest with
    an emulated ATAPI/CD-ROM device.

Unlike the CVE-2015-5154 ATAPI *write/overflow* bug, this is a pure **read** past the
buffer: lower impact (info leak / minor DoS) but the same root pattern — trusting a
guest-influenced index without a bounds check in the ATAPI reply path.

## Walkthrough

Public, already-disclosed/patched material: NVD record for CVE-2020-29443 and the
`hw/ide/atapi.c` fix. Conceptual path only.

1. Guest has an emulated ATAPI/CD-ROM. It issues ATAPI commands and reads reply data
   through the PIO data register, which is served by `ide_atapi_cmd_reply_end()`.
2. The reply index used to walk `io_buffer` is derived from guest-controllable state
   and, pre-patch, is not bounds-checked against the buffer's size.
3. By arranging that index to point past `s->data_end` / the end of `io_buffer`, the
   guest causes `ide_atapi_cmd_reply_end()` to read out-of-bounds host bytes and
   return them as ATAPI reply data — leaking adjacent QEMU heap contents into the
   guest.

!!! warning
    Historical, patched issue documented for the bug class. This entry stays
    conceptual; no offsets or host layout are provided.

??? example "Root cause (per NVD CVE-2020-29443)"
    ```
    ide_atapi_cmd_reply_end in hw/ide/atapi.c in QEMU 5.1.0 allows out-of-bounds
    read access because a buffer index is not validated.

    Fix: validate the buffer index / clamp the reply length to the io_buffer bounds
    before returning bytes to the guest.
    ```

Expected observable on a vulnerable build: guest receiving ATAPI reply bytes that do
not correspond to media contents (leaked host memory), or an OOB-read abort under ASan.

## Detection

- Host side: AddressSanitizer out-of-bounds-read reports in `ide_atapi_cmd_reply_end`
  / `hw/ide/atapi.c`; QEMU aborts on instrumented builds correlated with ATAPI reads.
- Behavioral: ATAPI reply reads whose byte-count limits / indices are set to values a
  normal optical-media driver would never request.

## Mitigation

- Apply the QEMU fix for CVE-2020-29443 (validate the reply buffer index / clamp the
  reply length against the `io_buffer` size in `ide_atapi_cmd_reply_end()`).
- Remove the emulated CD-ROM/ATAPI drive from guests that do not require it.
- Defense-in-depth: deprivilege/sandbox the device model (seccomp, SELinux/sVirt) and
  treat leaked-pointer mitigations (host ASLR) as one layer, not the only one.

## References

- NVD — CVE-2020-29443: https://nvd.nist.gov/vuln/detail/CVE-2020-29443
