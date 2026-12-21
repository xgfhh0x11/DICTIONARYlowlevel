# Mali Utgard rooting (CVE-2025-25180)

> Cheap, long-lived Android devices still ship the legacy Arm Mali Utgard (Mali-400/450) GPU driver, whose "forever-day" GPU memory-management bugs let an unprivileged app map kernel pages into the GPU and use a Pixel-Processor write job (or a UAF on freed `mali_alloc`/`ion_buffer` objects) to corrupt kernel memory and gain root.

## Mechanism

!!! note "A legacy GPU that can be told to write to physical memory it shouldn't"
    "Utgard" is Arm's first-generation Mali architecture (Mali-400 MP, Mali-450
    MP4), still found on budget SoCs (e.g. MediaTek MT6580/MT6582/MT8127, HiSilicon
    Kirin 620, Samsung Exynos 3470) and Android 4.4–8.1 era devices that no longer
    receive updates. Its kernel driver predates modern GPU-driver hardening.

    The public Mali Utgard rooting research (the *RIPMaliUtgard* / DistrictCon
    "Junkyard" work) centers on two classes of GPU memory-management flaw:

    1. **Arbitrary physical-memory mapping to the GPU.** On the proprietary driver
       variant, an unprivileged process can drive the driver to map *arbitrary
       physical pages — including kernel pages — into the GPU address space*, then
       issue a **Pixel Processor (PP) job** whose only purpose is to *write* to
       that mapped memory. The invariant broken is the most basic one: a GPU job
       from an untrusted app must never be able to address physical memory outside
       the buffers the app legitimately owns. With kernel pages GPU-mapped and a
       PP write primitive, the attacker overwrites kernel function pointers / data.

    2. **Use-after-free on the open-source driver.** On the open-source variants,
       freed `mali_alloc` GPU allocation objects (and associated `ion_buffer`
       structures) are reused, giving a UAF that is groomed by replacing the freed
       object with attacker-controlled data — classic spray-and-replace into a GPU
       allocation slab — to forge a controlled pointer.

    Both paths converge on the same outcome: a **data-only** corruption of kernel
    memory (overwriting `file_operations`-style handler pointers, credentials, or
    SELinux state) that escalates to **root**, with JOP/ROP chains only where a
    PXN/SELinux barrier must be stepped around. Because the write happens through
    the GPU (or via a forged object), no classic stack/heap overflow is needed.

!!! warning "CVE-ID caveat — verify before citing"
    The public Mali Utgard rooting research (RIPMaliUtgard, presented at
    DistrictCon) describes these as **"forever-day" bugs and does not itself
    assign a CVE**. Independently, the authoritative **CVE-2025-25180** record at
    NVD/CVE.org maps to **Imagination Technologies *Graphics DDK* (PowerVR)** —
    *"non-privileged ... improper GPU system calls to subvert GPU HW to write to
    arbitrary physical memory pages"* (CWE-823, Use of Out-of-range Pointer
    Offset) — **not** to Arm Mali Utgard. Treat the exact `CVE-2025-25180 ⇄ Mali
    Utgard` mapping as **unconfirmed**: the *technique* (untrusted GPU job writing
    arbitrary physical pages → root) is real and identical in spirit across both
    vendors, but the CVE identifier and the Mali-Utgard label come from different
    sources. This note is marked **unverified** for that reason.

## Walkthrough

Both primitives are reached from an unprivileged Android binary pushed to the
device (no special permission beyond GPU device-node access).

```bash
# Cross-compile with the Android NDK and deploy to a test device you own.
$ aarch64-linux-android-clang root_utgard.c -o root_utgard      # 64-bit (e.g. Kirin 620)
# or armv7a-linux-androideabi-clang ...                          # 32-bit (MT6580 etc.)
$ adb push root_utgard /data/local/tmp/
$ adb shell /data/local/tmp/root_utgard
```

??? example "Conceptual flow: arbitrary GPU mapping + PP write (proprietary driver)"
    ```text
    1. open the Mali Utgard device node and set up a GPU memory session.
    2. Abuse the buggy memory-mapping ioctl path to map a *kernel* physical
       page into the GPU's address space (the driver fails to validate the
       physical range against what the caller owns).
    3. Submit a Pixel Processor (PP) job configured to WRITE a chosen value to
       the GPU virtual address that now aliases the kernel page.
    4. Target a kernel function-pointer table (e.g. an fops handler) or the
       caller's cred struct; trigger the overwritten path to run controlled
       code or flip uid/SELinux -> root.
    ```

??? example "Conceptual flow: mali_alloc / ion_buffer UAF (open-source driver)"
    ```text
    1. Allocate then free a GPU allocation so a mali_alloc / ion_buffer object
       is released back to its slab.
    2. Spray replacement objects (e.g. via add_key payloads) to refill the
       freed slot with attacker-controlled bytes -> dangling pointer now points
       at controlled data.
    3. Use the forged object to obtain a controlled write, then pivot through a
       JOP chain to bypass PXN/SELinux on hardened kernels -> root.
    ```

!!! warning "Authorized targets only"
    These are real rooting exploits for shipping consumer devices. Run them only
    on hardware you own or are explicitly authorized to test. Many affected
    devices are end-of-life and will never be patched.

## Detection

- **Affected surface.** Any device still shipping the **Mali Utgard** (Mali-400 /
  Mali-450) kernel driver — predominantly EOL budget Android (4.4–8.1) on
  MT6580/MT6582/MT8127, Kirin 620, Exynos 3470.
- **Behavioral.** An unprivileged binary opening the Mali Utgard device node and
  issuing memory-mapping ioctls that reference physical ranges it does not own,
  or rapid alloc/free churn of GPU buffers followed by `add_key`/keyring sprays
  (slab-refill grooming), is the signature.

## Mitigation

- **Vendor driver update** is the only true fix; for EOL Utgard devices that is
  usually unavailable, so the practical mitigation is to **stop using the device
  for sensitive workloads** or restrict app installation.
- Defense in depth on platforms that allow it: deny GPU device-node access from
  untrusted app domains, and validate every GPU physical-mapping request against
  the caller's owned buffers (reject kernel/non-owned physical ranges).

## References

- [lr-m/RIPMaliUtgard — Exploits for forever-day bugs in the Arm Mali Utgard GPU kernel driver (DistrictCon Junkyard)](https://github.com/lr-m/RIPMaliUtgard)
- [NVD — CVE-2025-25180 (records Imagination Technologies Graphics DDK; verify Mali-Utgard mapping)](https://nvd.nist.gov/vuln/detail/CVE-2025-25180)
- [Arm — Mali Utgard GPU Kernel Drivers (downloads)](https://developer.arm.com/downloads/-/mali-drivers/utgard-kernel)
