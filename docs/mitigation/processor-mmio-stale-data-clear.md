# Processor MMIO Stale Data clear

> Intel's mitigation for Processor MMIO Stale Data (SBDR/SBDS/DRPW/SRBDS-update): a microcode-enhanced `VERW` overwrites the CPU fill buffers, and the kernel issues that clear on transitions to less-privileged domains so MMIO reads cannot sample stale uncore data.

## Mechanism

!!! note "Why it works"
    When a core reads or writes MMIO, the transaction is routed through the
    **uncore** — logic shared by all physical cores. Several uncore/core buffers
    (fill buffers, sideband and primary response buffers) can retain **stale data**
    from earlier operations and *propagate* it back where an attacker can sample
    it. Intel groups these under **Processor MMIO Stale Data** (INTEL-SA-00615):

    - **SBDR — Shared Buffers Data Read** (CVE-2022-21123): stale data is read
      directly into architectural, software-visible state.
    - **SBDS — Shared Buffers Data Sampling** (CVE-2022-21125): data leaks from
      the fill buffer after a propagator moves it through the uncore.
    - **DRPW — Device Register Partial Write** (CVE-2022-21166): an MMIO write
      smaller than the register size mishandles the partial write, exposing fill-
      buffer data on FBSDP-affected parts.
    - **SRBDS update** (CVE-2022-21127): an update to the Special Register Data
      Sampling mitigation covering the same buffer-clear path.

    The fix reuses the **MDS/TAA buffer-overwrite primitive**: the otherwise
    obsolete `VERW` instruction, *with a microcode update present*, performs an
    `MD_CLEAR` operation that **overwrites the CPU fill-buffer values**. The
    invariant: if every transition from a more-privileged to a less-privileged
    domain ends with the shared buffers scrubbed, an MMIO sampler downstream finds
    only zeroed/overwritten bytes, not a previous victim's data. Because the
    underlying buffers are the same ones MDS and TAA sample, the MMIO mitigation
    is layered on the existing `VERW`-based clear rather than a new mechanism.

## Walkthrough

This is CPU/kernel infrastructure; you query and configure it.

**1. Read the vulnerability/mitigation status.** The kernel exposes a sysfs file:

```text
$ cat /sys/devices/system/cpu/vulnerabilities/mmio_stale_data
Mitigation: Clear CPU buffers; SMT vulnerable
```

Other states include `Vulnerable`, `Not affected`, and
`Mitigation: Clear CPU buffers; SMT disabled`.

**2. Confirm the microcode actually provides the clear.** The `VERW` overwrite
only scrubs buffers when `IA32_ARCH_CAPABILITIES` reports `MD_CLEAR` (bit 17 /
`FB_CLEAR` for the MMIO case). Without enumerated microcode support, `VERW`
reverts to its architectural (segment-check) behavior and clears nothing — the
status string then reflects an incomplete mitigation.

**3. Tune via kernel command line.** The mitigation is controlled by
`mmio_stale_data=`:

```text
mmio_stale_data=full        # clear buffers on return to userspace and VM entry
mmio_stale_data=full,nosmt  # full clear, and disable SMT
mmio_stale_data=off         # disable the mitigation
```

`full` arms the buffer clear on transitions to user space and on VM entry; the
`nosmt` variant additionally disables SMT because a sibling hyperthread can sample
the shared buffers in the window before the clear.

**4. Interaction with existing clears.** On CPUs already affected by
[MDS](mds-buffer-clear.md) or TSX Asynchronous Abort (TAA), the
kernel's existing `VERW` on the same transition already overwrites the buffers,
so no *additional* clear is added for MMIO; the MMIO-specific clear matters mainly
on parts affected by MMIO Stale Data but **not** by MDS/TAA.

!!! warning "Microcode is mandatory"
    The clear is purely a property of the microcode-augmented `VERW`. On a kernel
    new enough to issue the clear but running on un-updated microcode, the kernel
    cannot overwrite the buffers and reports a degraded status — patching the
    kernel alone is insufficient.

## Detection

There is no runtime IOC for the leak itself; verification is configuration-level.
Read `/sys/devices/system/cpu/vulnerabilities/mmio_stale_data` and the sibling
`mds`, `tsx_async_abort`, and `srbds` files, confirm an up-to-date microcode
package, and audit the kernel command line for an unintended `mmio_stale_data=off`
or a global `mitigations=off`.

## Mitigation

(*Residual risk / bypass.*) With **SMT enabled**, a co-resident sibling thread can
sample the shared buffers in the interval before the cross-domain `VERW`, so the
status honestly reports `SMT vulnerable`; only `nosmt` closes that. Disabling the
mitigation (`mmio_stale_data=off`/`mitigations=off`) or running stale microcode
re-opens the channel. The clear shares the buffer-overwrite mechanism of
[MDS](mds-buffer-clear.md), TSX Asynchronous Abort (TAA), and the
broader [microcode-mitigations](microcode-mitigations.md) family; gaps in any of
those (e.g. variants the installed microcode does not enumerate) translate into
residual MMIO exposure. Related fill-buffer sampling: see
microarchitectural-data-sampling-uncacheable-memory.

## References

- The Linux Kernel. *Processor MMIO Stale Data Vulnerabilities*
  (`Documentation/admin-guide/hw-vuln/processor_mmio_stale_data.rst`). —
  <https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/processor_mmio_stale_data.html>
- Intel. *Processor MMIO Stale Data Vulnerabilities* (advisory guidance,
  INTEL-SA-00615). —
  <https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/processor-mmio-stale-data-vulnerabilities.html>
- Intel Security Center. *INTEL-SA-00615.* —
  <https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00615.html>
