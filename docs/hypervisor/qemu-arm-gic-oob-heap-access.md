# QEMU ARM GIC OOB heap access (CVE-2021-20221)

> An unmasked SGI interrupt ID in QEMU's emulated ARM Generic Interrupt Controller lets a privileged guest index a fixed-size host array out of bounds, crashing the QEMU process.

## Mechanism

!!! note "Why the boundary breaks"
    On aarch64, QEMU emulates the ARM Generic Interrupt Controller (GIC) in the
    host process when the in-kernel irqchip is not used. Writing to the
    `GICD_SGIR` distributor register forwards a **Software Generated Interrupt**;
    per the ARM spec the interrupt-ID field is only valid in the range 0–15
    (4 bits). The flaw: the value was masked with a **10-bit** mask
    (`value & 0x3ff`, allowing 0–1023) instead of **4 bits** (`value & 0xf`),
    then used to index GIC state arrays sized for 16 SGIs (e.g. a
    `uint8_t[16][8]` table). A guest-supplied ID above 15 therefore drives an
    **out-of-bounds heap access** in host memory. The violated invariant is the
    classic one: *a guest-controlled value must be range-constrained to the
    emulated register's defined width before it is used as a host array index.*
    Impact is denial of service — the privileged guest user crashes QEMU.
    See [../primitive/out-of-bounds-write.md](../primitive/out-of-bounds-write.md).

## Walkthrough

Conceptual reconstruction from the public CVE/Bugzilla and the upstream fix;
logical steps only.

1. The host runs an aarch64 guest whose GIC is **emulated in QEMU userspace**
   (the affected configuration is `kernel-irqchip=off`; the default
   `kernel-irqchip=on` uses the in-kernel GIC and is not affected).
2. A privileged guest actor writes to the distributor's `GICD_SGIR` register
   with an SGI **interrupt ID greater than 15**.
3. The model masks the ID with too many bits and uses it as an index into the
   16-entry SGI state arrays, so the host reads/writes **past the array bound**,
   typically faulting and aborting the QEMU process.

??? example "Advisory description"
    > "An out-of-bounds heap buffer access issue was found in the ARM Generic
    > Interrupt Controller emulator of QEMU ... The issue occurs because while
    > writing an interrupt ID to the controller memory area, it is not masked to
    > be 4 bits wide." — NVD CVE-2021-20221

## Detection

- **Host crash signal:** QEMU process abort/segfault on aarch64 guests using an
  emulated GIC, correlated with guest interrupt-controller programming.
- **Sanitizer:** ASan-instrumented QEMU flags a heap-buffer-overflow in the GIC
  distributor write path when an out-of-range SGI ID is supplied.
- **Configuration audit:** Inventory which aarch64 guests run with
  `kernel-irqchip=off` — only those reach the vulnerable userspace GIC code.

## Mitigation

- **Patch:** Apply the upstream QEMU fix
  (commit `edfe2eb4360cde4ed5d95bda7777edcb3510f76a`), which masks the SGI
  interrupt ID to 4 bits (`irq = value & 0xf`) per the ARM specification.
- **Configuration hardening:** Use the default `kernel-irqchip=on` (in-kernel
  GIC) where available; that path does not exercise the flawed userspace code.
- **Sandboxing:** Run QEMU with seccomp (`-sandbox on`) and svirt/SELinux
  confinement so the crash blast radius stays inside the confined device-model
  process.

## References

- [NVD — CVE-2021-20221](https://nvd.nist.gov/vuln/detail/CVE-2021-20221)
- [Red Hat Bugzilla #1924601](https://bugzilla.redhat.com/show_bug.cgi?id=1924601)
- [Upstream QEMU fix commit edfe2eb4](https://gitlab.com/qemu-project/qemu/-/commit/edfe2eb4360cde4ed5d95bda7777edcb3510f76a)
- [oss-security disclosure (2021-02-05)](http://www.openwall.com/lists/oss-security/2021/02/05/1)
