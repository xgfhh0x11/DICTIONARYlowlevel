# Linux KVM SEV-ES VMGEXIT string-IO OOB (CVE-2021-4093)
> CVE-2021-4093: a SEV-ES guest can craft a VMGEXIT for a string I/O instruction (`ins`/`outs`, exit reason `SVM_EXIT_IOIO`) whose count/size exceeds the single-page `pio_data` buffer, driving an out-of-bounds read/write in the L0 host kernel.

## Mechanism

!!! note "Bug class: guest-controlled length vs. a fixed-size host I/O buffer"
    The boundary at risk is **encrypted SEV-ES guest -> L0 host kernel**. With
    SEV-ES the guest register state is encrypted, so the guest must hand
    emulated-instruction data to the host explicitly through the GHCB via a
    **VMGEXIT**. For string port I/O, KVM copies data between the guest GHCB
    buffer and the per-vCPU `vcpu->arch.pio_data` buffer.

    The broken invariant: `pio_data` is **one page**, but the string-I/O
    emulation derived the transfer size from **guest-controlled** repeat count
    and access size without bounding it against that page. A malicious VMGEXIT
    advertising an oversized count therefore makes the host `memcpy` walk past
    the buffer — a host-side
    [out-of-bounds-write](../primitive/out-of-bounds-write.md) (and read). Unlike
    ordinary I/O emulation, SEV-ES routes this entirely through the
    guest-supplied GHCB, so the guest fully controls the parameters.

    Because the corruption lands in kernel allocations adjacent to `pio_data`,
    the documented worst case escalates from host crash toward a potential
    guest-to-host escape. See
    [severity-code-injection-attacks-against-encrypted-vms](severity-code-injection-attacks-against-encrypted-vms.md).

## Walkthrough

High-level reproduction shape drawn from the public Red Hat Bugzilla and the
upstream SEV-ES string-I/O fix series (AMD host, SEV-ES guest):

1. A SEV-ES guest executes a string I/O instruction (`ins`/`outs`) and exits via
   `SVM_EXIT_IOIO`, supplying the operation through the GHCB in a VMGEXIT.
2. The guest advertises a **repeat count / access size larger than one page**.
3. The host string-I/O handler (`kvm_sev_es_string_io` /`sev_es_string_io`)
   copies that many bytes into/out of the single-page `pio_data` buffer.
4. The unbounded `memcpy` reads/writes **past** `pio_data`, corrupting adjacent
   host kernel memory.

The fix bounds each transfer to the buffer and, where the GHCB data is larger,
processes it in **multiple page-sized passes** rather than one oversized copy.

??? example "Representative shape of the fix (arch/x86/kvm/svm/sev.c)"
    ```c
    /* Never copy more than the pio_data page at once; iterate in passes
     * sized to the buffer instead of trusting the guest-supplied count. */
    while (count) {
            unsigned int n = min(count, PIO_DATA_CAPACITY);
            /* ... copy n elements, advance, repeat ... */
            count -= n;
    }
    ```

!!! warning "Illustrative fragment"
    Conceptual representation of the multi-pass fix intent, not a verbatim copy.
    Consult the cited Red Hat Bugzilla / upstream commits for exact code.

## Detection

- AMD hosts running **SEV-ES guests**: watch for KASAN out-of-bounds splats or
  host oops whose backtrace passes through SVM string-I/O / `SVM_EXIT_IOIO`
  handling.
- Anomalous VMGEXIT string-I/O requests with very large repeat counts are the
  triggering signal; instrument/limit GHCB-driven I/O sizes where possible.
- Crashes correlated with a specific confidential-computing tenant exercising
  port I/O.
- Run debug/canary hosts with KASAN to surface this OOB class pre-exploitation.

## Mitigation

- **Fixed upstream** in the SEV-ES string-I/O hardening series (Linux 5.15;
  backported to 5.14.16). Apply your distribution's patched kernel
  (Red Hat Bugzilla 2028584 tracks the fixes; Ubuntu shipped updates).
- Restrict which tenants may run **SEV-ES** guests until patched; the surface
  exists only for SEV-ES VMs.
- Keep `/dev/kvm` access limited to trusted workloads.

## References

- [NVD: CVE-2021-4093](https://nvd.nist.gov/vuln/detail/CVE-2021-4093)
- [Red Hat Bugzilla 2028584 (CVE-2021-4093)](https://bugzilla.redhat.com/show_bug.cgi?id=2028584)
- [LKML: KVM: SEV-ES: fixes for string I/O emulation](https://lkml.iu.edu/2110.1/06032.html)
- [Google Project Zero issue 2222](https://bugs.chromium.org/p/project-zero/issues/detail?id=2222)
