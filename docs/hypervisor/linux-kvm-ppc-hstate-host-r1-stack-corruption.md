# Linux KVM PPC HSTATE_HOST_R1 stack corruption (CVE-2020-8834)
> CVE-2020-8834: on POWER8 Book3S HV KVM, the host stack pointer slot `HSTATE_HOST_R1` is reused by both the HV entry path and the transactional-memory save/restore helpers, so guest TM activity corrupts the host stack and panics L0.

## Mechanism

!!! note "Bug class: aliased per-CPU storage of a critical register (host r1)"
    The boundary at risk is **guest kernel -> L0 host kernel** on ppc64 (Book3S
    HV). KVM stashes the **host stack pointer (`r1`)** into the per-vCPU/per-CPU
    `HSTATE_HOST_R1` slot across a guest entry so it can be restored on exit.
    The invariant broken is exclusivity: that one slot must hold exactly one
    live value for the duration it is needed.

    Two independent code paths write `HSTATE_HOST_R1`:

    - `kvmppc_hv_entry` (the main HV guest-entry sequence), and
    - the transactional-memory helpers `kvmppc_save_tm` / `kvmppc_restore_tm`.

    When a guest exercises **transactional memory** (TM), the TM helpers
    overwrite `HSTATE_HOST_R1` while the entry path still expects its own value
    there. On the way back out, the host restores the wrong `r1`, so it resumes
    on a **corrupted/incorrect stack** — an
    [out-of-bounds-write](../primitive/out-of-bounds-write.md)-class corruption
    of host kernel state. The documented impact is a host-kernel panic (DoS)
    triggerable by code running in a guest's kernel space.

## Walkthrough

High-level reproduction shape drawn from the public oss-security post and
Ubuntu/Launchpad reports (POWER8 host, Book3S HV KVM, TM available):

1. A guest runs on a POWER8 host under Book3S HV KVM where transactional memory
   is exposed.
2. Guest kernel-mode code drives a TM sequence (or fake-suspend handling) that
   causes KVM to invoke `kvmppc_save_tm` / `kvmppc_restore_tm`.
3. Those helpers clobber `HSTATE_HOST_R1`, which `kvmppc_hv_entry` is also using
   to hold the host stack pointer.
4. On guest exit the host restores the wrong `r1` and continues on a corrupted
   stack, leading to an L0 panic.

The fix gives the TM helpers their own scratch storage (e.g. `HSTATE_SCRATCH2`)
and passes the guest MSR explicitly so the host `r1` slot is never aliased.

??? example "Representative shape of the fix"
    ```asm
    ; TM save/restore must NOT reuse HSTATE_HOST_R1; use a distinct scratch slot
    std     r1, HSTATE_SCRATCH2(r13)   ; was overwriting HSTATE_HOST_R1
    ```

!!! warning "Illustrative fragment"
    Conceptual representation of the patch intent, not a verbatim copy. See the
    cited commits for the exact assembly.

## Detection

- POWER8 hosts running **Book3S HV KVM**: watch for host-kernel **panics whose
  backtrace passes through TM save/restore or HV entry/exit** code, especially
  correlated with guests using transactional memory.
- Crashes tied to specific tenants that exercise TM instructions in guest
  kernel space.
- Hosts on kernels before 4.18 (vuln introduced across 4.8 and 4.17) on POWER8
  are presumptively exposed.

## Mitigation

- **Fixed upstream** in Linux 4.18; the strictly necessary commit is
  `6f597c6b63b6` ("KVM: PPC: Book3S PR: Add guest MSR parameter for
  kvmppc_save_tm()/kvmppc_restore_tm()"), with companions `7b0e827c6970` and
  `009c872a8bc4`. Apply your distribution's patched kernel (Ubuntu USN-4318-1,
  openSUSE-SU-2020:0543-1).
- Where transactional memory is not required for guests, disabling TM exposure
  removes the trigger.
- This flaw is **POWER8/Book3S-HV specific**; x86 hosts are unaffected.

## References

- [NVD: CVE-2020-8834](https://nvd.nist.gov/vuln/detail/CVE-2020-8834)
- [oss-security: CVE-2020-8834 HSTATE_HOST_R1 vulnerability](https://www.openwall.com/lists/oss-security/2020/04/06/2)
- [Ubuntu USN-4318-1 / Launchpad bug 1867717](https://bugs.launchpad.net/ubuntu/+source/linux/+bug/1867717)
- [SUSE CVE-2020-8834](https://www.suse.com/security/cve/CVE-2020-8834.html)
