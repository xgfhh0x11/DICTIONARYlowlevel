# QEMU USB usb_process_one out-of-bounds R/W (setup_len) VM escape

> QEMU's USB core assigned a guest-controlled `setup_len` before validating it, so a malformed USB SETUP packet could drive `do_token_in` / `do_token_out` to read or write past the 4096-byte `data_buf`, enabling host memory corruption and a full VM escape (CVE-2020-14364).

## Mechanism

!!! note "Isolation invariant: a guest length field must be validated before it gates host buffer access"
    USB control transfers carry an 8-byte SETUP packet whose `wLength` field tells the device how many data bytes follow. QEMU's USB core stores those bytes in a fixed buffer `USBDevice->data_buf[4096]` and tracks progress with `USBDevice->setup_len`. The invariant is: `setup_len` must never exceed `sizeof(data_buf)`, because later data-stage handlers (`do_token_in`, `do_token_out`, reached from `usb_process_one`) copy `setup_len` bytes to/from `data_buf`.

    In the vulnerable code, `do_token_setup()` / `do_parameter()` computed `s->setup_len = (s->setup_buf[7] << 8) | s->setup_buf[6]` and **assigned it to the struct field, then checked `if (s->setup_len > sizeof(s->data_buf))`**. Even though the check existed, on some paths the out-of-range value had already been committed to `s->setup_len` and could be consumed by the data stage before being neutralized, so `do_token_in/out` advanced an index up to a **guest-chosen** value larger than 4096. That is an out-of-bounds read and write of host heap memory adjacent to `data_buf`. Because `data_buf` lives in the host QEMU process, a guest fully controls an OOB R/W primitive in host memory — the basis for a VM escape (arbitrary code execution as the QEMU process, root if QEMU runs as root).

## Walkthrough

Based on the oss-security disclosure (Gerd Hoffmann's `0001-usb-fix-setup-len-init.patch`) and the openEuler writeup. Prerequisite: the VM has at least one USB device attached.

1. Guest issues a USB control transfer whose SETUP stage encodes a `wLength` larger than 4096 (e.g. `0xffff`) in `setup_buf[6..7]`.

2. `do_token_setup()` computes and assigns `s->setup_len` from those bytes. The data stage (`usb_process_one` → `do_token_in` / `do_token_out`) then uses `setup_len` to index `data_buf`.

3. With `setup_len > sizeof(data_buf)`, the copy walks past the 4096-byte buffer — OOB read on IN, OOB write on OUT — into adjacent host heap.

    ??? example "Conceptual shape of the fix (validate into a local, then commit)"
        ```c
        /* hw/usb/core.c — direction of the upstream fix */
        int len = (s->setup_buf[7] << 8) | s->setup_buf[6];
        if (len > sizeof(s->data_buf)) {
            /* reject before it can gate data_buf access */
            s->setup_len = 0;
            s->setup_state = SETUP_STATE_ACK;
            return;
        }
        s->setup_len = len;   /* only assigned once known-good */
        ```
        The fix validates the length in a local variable and clamps `setup_len`/`setup_state` on overflow so the data-stage handlers can never index past `data_buf`.

4. Observable result: on the unpatched core, OOB access corrupts host heap. A crafted layout turns the controlled OOB write into an exploitation primitive; minimally it crashes QEMU (DoS), at worst it yields host code execution (escape).

!!! warning "Historical / patched — no weaponized chain here"
    This entry documents the bug class and the public reproduction path only. It deliberately does not provide heap-grooming, leak, or control-flow-hijack steps. Use only against patched lab systems for authorized research/defense.

## Detection

- **Crash signature:** QEMU SIGSEGV or heap corruption (glibc "malloc(): corrupted" / ASan heap-buffer-overflow on `data_buf`) triggered by guest USB control transfers points directly at this class.
- **ASan/Valgrind:** building QEMU with AddressSanitizer flags the OOB read/write on `data_buf` immediately during fuzzing or testing.
- **Fuzzing:** USB control-transfer fuzzing that mutates the SETUP `wLength` field reproduces it; structured device fuzzing harnesses cover this path (see ../hypervisor/snapshot-based-greybox-hypervisor-fuzzing.md).
- **Guest telemetry:** repeated control transfers declaring oversized `wLength` (well beyond 4096) is anomalous and observable at the device model.

## Mitigation

- **Patch:** update to QEMU 5.2.0 or later carrying Gerd Hoffmann's `usb: fix setup_len init` fix, which validates the SETUP length before it can gate `data_buf` access.
- **Reduce surface:** do not attach USB controllers/devices to untrusted guests unless required; the bug needs at least one USB device present.
- **Drop host privilege:** never run QEMU as root — run as a dedicated unprivileged uid so an escape lands in a low-privilege context, not root.
- **Confinement:** enable seccomp (`-sandbox on`), sVirt/SELinux, and namespacing so a corrupted QEMU process is tightly contained, limiting blast radius of any escape.

## References

- [oss-security: CVE-2020-14364 out-of-bounds r/w while processing usb packets](https://www.openwall.com/lists/oss-security/2020/08/24/3)
- [openEuler analysis — CVE-2020-14364 QEMU USB array out-of-range](https://www.openeuler.org/en/blog/lijiajie128/2020-09-01-CVE-2020-14364-QEMU-USB-array-out-of-range.html)
- [NSFOCUS — QEMU VM escape (CVE-2020-14364) threat alert](https://nsfocusglobal.com/qemu-vm-escape-vulnerability-cve-2020-14364-threat-alert/)
