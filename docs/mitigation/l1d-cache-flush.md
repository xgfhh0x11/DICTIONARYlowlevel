# L1D cache flush (L1TF)

> Evict the L1 data cache before crossing a trust boundary (chiefly on VMENTER) so a malicious guest or sibling thread cannot use L1 Terminal Fault / Foreshadow to read whatever the host left in L1D.

## Mechanism

!!! note "Why it works"
    L1 Terminal Fault (L1TF, CVE-2018-3615/3620/3646; "Foreshadow") is a transient
    fault: when a paging-structure entry is *not present* (or otherwise faults),
    some Intel CPUs still speculatively forward the data that happens to sit in the
    **L1 data cache** at the physical address formed from the PTE's frame bits,
    *before* the terminal fault is raised. An attacker who can shape PTEs — a guest
    controlling its own EPT-translated PTEs, or a sibling SMT thread — can thereby
    read any line currently resident in L1D, including host/hypervisor secrets.

    There are two complementary defenses:

    - **PTE inversion** (always on, zero cost): the kernel ensures "the address
      bits of PTEs, which are not marked present, never point to cacheable physical
      memory," so a not-present user PTE can't be steered at secret physical lines.
    - **L1D flush** for the virtualization case: "To make sure that a guest cannot
      attack data which is present in the L1D the hypervisor flushes the L1D before
      entering the guest." Once L1D is empty, the L1TF transient load resolves to
      nothing useful.

    Invariant: *if the L1D holds no secret at boundary-crossing time, an L1TF
    forward of L1D contents leaks nothing.*

## Walkthrough

**1. Read the L1TF status.** The sysfs file summarizes PTE inversion plus the VMX
flush mode and SMT state:

```text
$ cat /sys/devices/system/cpu/vulnerabilities/l1tf
Mitigation: PTE Inversion; VMX: cache flushes, SMT vulnerable
```

**2. Control the KVM L1D flush on VMENTER.** The `kvm-intel.vmentry_l1d_flush=`
parameter takes three modes:

```text
never   - disables the mitigation
cond    - flush only when code between VMEXIT and VMENTER can leak host memory (default)
always  - flush L1D on every VMENTER (maximum protection)
```

Set it at boot, at module load, or at runtime via sysfs:

```text
# boot:        kvm-intel.vmentry_l1d_flush=always
# runtime:
$ echo always > /sys/module/kvm_intel/parameters/vmentry_l1d_flush
```

**3. The non-VMX prctl interface.** For flushing L1D on a context switch out of a
sensitive task, the kernel exposes a per-task opt-in, gated by the `l1d_flush=on`
boot parameter; "a flush of the L1D cache is performed when the task is scheduled
out and the incoming task belongs to a different process." If the CPU has a
hardware L1D-flush, that is used; "software fallback for the mitigation is not
supported."

??? example "Hardware flush primitive"
    Where supported, the flush is the architectural L1D write-back/invalidate
    triggered via the dedicated `IA32_FLUSH_CMD` MSR (the `L1D_FLUSH` command),
    advertised through `IA32_ARCH_CAPABILITIES`. CPUs that report `ARCH_CAP_RDCL_NO`
    in `IA32_ARCH_CAPABILITIES` are not affected by Meltdown/L1TF and need no flush.

!!! warning "Flushing alone does not cover SMT"
    L1D flush does nothing for "tasks belonging to different processes which are
    concurrently executing on sibling threads of a physical CPU core when SMT is
    enabled" — a sibling can refill/observe L1D between flush and use. Full L1TF
    protection in VMX therefore also requires disabling SMT or strict core
    scheduling. The performance cost of flushing ranges "1% to 50%" depending on
    VMEXIT frequency.

## Detection

Operational only: the `l1tf` (and related `mds`) vulnerabilities files and the
`/sys/module/kvm_intel/parameters/vmentry_l1d_flush` value report current state.

## Mitigation

(*Residual risk.*) Even with `always` flushing, concurrent SMT siblings remain
exposed; production guidance pairs L1D flush with SMT disabled or core scheduling.
PTE inversion handles the user-space (non-VMX) vector but not cross-guest L1D
exposure, which is precisely what the VMENTER flush addresses.

## References

- Linux kernel docs. *L1TF - L1 Terminal Fault.* —
  <https://docs.kernel.org/admin-guide/hw-vuln/l1tf.html>
- Linux kernel docs. *L1D Flushing.* —
  <https://docs.kernel.org/admin-guide/hw-vuln/l1d_flush.html>
