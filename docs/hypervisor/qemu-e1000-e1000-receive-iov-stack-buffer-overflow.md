# QEMU e1000 e1000_receive_iov stack buffer overflow (loopback)

> CVE-2025-12464: after short-frame padding was centralised in QEMU's net core, the e1000 device's loopback receive path in `e1000_receive_iov()` could still process an under-length frame, overrunning the on-stack minimum-frame buffer and crashing the QEMU host process.

## Mechanism

!!! note
    A QEMU NIC model emulates the device-to-host DMA receive path entirely inside the
    host QEMU process. When the guest driver puts the e1000 into **loopback mode**
    (a normal, documented diagnostic feature configured through the device's MAC/RCTL
    registers), transmitted frames are fed straight back into the receive routine
    `e1000_receive_iov()` *without* traversing the host network backend. The Ethernet
    isolation invariant QEMU relies on is: **every frame handed to the device receive
    path is at least the minimum Ethernet frame length (60 bytes), because short
    frames are padded before they reach the device.** Historically each NIC model did
    its own padding; a refactor moved that padding into the shared net core code.
    The e1000 loopback path bypasses that core padding, so it could be reached with a
    *short* (sub-minimum) frame. `e1000_receive_iov()` copies the frame into a fixed
    on-stack buffer sized for a minimum-length frame; a frame whose length math
    underflows/exceeds that buffer writes past it. Because the overrun lands on the
    QEMU **host** stack, a guest-controlled condition corrupts host memory — it crosses
    the guest→host isolation boundary (here realised as a denial of service / process
    crash, per the advisory).

## Walkthrough

Public, already-patched material (CVE-2025-12464, fixed upstream by Peter Maydell,
Oct 2025). Conceptual reproduction path only — no weaponized chain:

1. Guest loads the e1000 driver and programs the device into **loopback** via its
   registers (RCTL loopback bits), a configuration reachable from an ordinary guest.
2. Guest transmits a frame **shorter than the 60-byte Ethernet minimum**. In loopback
   the frame is routed directly to `e1000_receive_iov()` and never passes through the
   net-core padding that the refactor now relies on.
3. The receive routine assembles the frame into a fixed-size stack buffer intended for
   a padded minimum frame; the mismatched length lets the copy write past the buffer's
   end — a CWE-121 stack-based buffer overflow on the QEMU host stack.

```text
guest (loopback short frame)  -->  e1000_receive_iov()  -->  on-stack min-frame buffer
                                   (no net-core padding applied)      ^ overrun
```

The upstream fix restores correct handling of short frames on the e1000 loopback path
so the device no longer copies an under-length frame into the fixed buffer.

??? example "Observable effect on an unpatched build"
    On a build without the fix, the malicious short loopback frame produces a QEMU
    process crash (SIGSEGV / stack-smashing abort, e.g. `*** stack smashing detected ***`
    when built with `-fstack-protector`). A normal guest never emits sub-minimum
    loopback frames, so the path is not exercised in benign operation.

!!! warning
    Historical, fixed bug (CVE-2025-12464, CVSS ~6.2, local/guest attacker, availability
    impact). The disclosed impact is a host-side DoS. No offsets, grooming recipe, or
    end-to-end host code-execution chain is provided here — only the disclosed structure.

## Detection

- Host-side crash signatures originating in `e1000_receive_iov()`: stack-protector
  aborts (`stack smashing detected`) or ASan stack-buffer-overflow reports in the
  e1000 receive path.
- Audit/monitor for guests that enable e1000 **loopback mode** and emit sub-minimum
  frames — anomalous for production workloads.
- Fuzzing the e1000 receive path with short/loopback frames (QEMU's `qtest`/`--fuzz`
  net harness) reproduces this class before deployment.

## Mitigation

- Update to a QEMU build carrying the CVE-2025-12464 fix (upstream Oct 2025) or the
  distro backport (Red Hat, SUSE, Debian, Fedora advisories).
- Prefer `virtio-net` over the legacy `e1000` model where guest compatibility allows,
  reducing exposure to legacy NIC emulation bugs.
- Run QEMU unprivileged under libvirt with sVirt/SELinux and seccomp so a crash in the
  QEMU process is contained rather than yielding host control.

## References

- [GitHub Advisory GHSA-59fq-gggw-pqjr — CVE-2025-12464](https://github.com/advisories/GHSA-59fq-gggw-pqjr)
- [Red Hat Bugzilla 2408845 — CVE-2025-12464 e1000 stack overflow via short frames in loopback](https://bugzilla.redhat.com/show_bug.cgi?id=2408845)
- [SUSE — CVE-2025-12464](https://www.suse.com/security/cve/CVE-2025-12464.html)
- Related: [e1000e DMA reentrancy UAF](qemu-e1000e-dma-reentrancy-use-after-free.md), [MMIO/PIO callback memory corruption](qemu-device-emulation-mmio-pio-callback-memory-corruption.md)
