# VirtualBox Core DoS (CVE-2021-2442)

> A local, high-privileged guest can drive an integer-underflow/out-of-bounds read in the VirtualBox host NAT path, hanging or repeatably crashing VirtualBox (denial of service).

## Mechanism

!!! note "Bug class / invariant"
    VirtualBox emulates guest devices and networking in the host VMM process. The invariant is
    that **guest-controlled inputs to host-side emulation (here, the NAT networking code) must be
    validated before driving sizes or offsets**.

    CVE-2021-2442 is an availability-only flaw (NVD: no CWE assigned; conceptually an integer
    underflow feeding an out-of-bounds read, CWE-191/CWE-125). Inadequate validation of
    guest-supplied data lets a length/index computation go wrong, so the host emulator reads
    outside the intended object and faults.

The conceptual root cause is the emulator trust gap: a missing bounds/consistency check on a
guest value turns benign network handling into an
[out-of-bounds read](../primitive/access-of-uninitialized-pointer.md)-class fault that crashes
the host VMM. The companion **CVE-2021-2475** is the same Core component, also DoS-only.

## Walkthrough

!!! warning "Conceptual only"
    High-level model from NVD and public reporting (SentinelLabs / Max Van Amerongen). No exploit
    is provided; impact is limited to crash/hang.

1. **Reach the host NAT/emulation path.** A privileged guest user drives the emulated networking
   code with crafted input.
2. **Trigger the bad length.** A guest-controlled value underflows or escapes its expected range,
   producing an oversized/negative size used in a read.
3. **Fault the host.** The out-of-range read crashes or hangs the VirtualBox process —
   "repeatable crash (complete DOS)" per the advisory; public reporting notes it can also DoS
   other VirtualBox VMs.

## Detection

!!! note "Host / telemetry signals"
    - **VirtualBox process crashes/hangs:** repeated `VirtualBoxVM`/`VBoxHeadless` faults or hangs
      tied to one VM; collect crash dumps.
    - **Host logs:** VBox.log entries showing assertion failures or guru meditations correlated
      with guest network bursts.
    - **EDR:** alert on abnormal termination/restart loops of the VMM process.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the Oracle patch.** Fixed in VirtualBox **6.1.24** (Oracle Critical Patch Update,
      July 2021); CVE-2021-2475 fixed in **6.1.28** (October 2021 CPU).
    - **Keep VirtualBox current** via Oracle Critical Patch Updates.
    - **Reduce exposure:** prefer non-NAT networking modes where feasible, and only run trusted
      guests.
    - **Run VMs least-privilege** on the host so a VMM crash is contained.

## References

- [NVD — CVE-2021-2442](https://nvd.nist.gov/vuln/detail/CVE-2021-2442)
- [NVD — CVE-2021-2475](https://nvd.nist.gov/vuln/detail/CVE-2021-2475)
- [The Hacker News — Researchers Detail Privilege Escalation Bugs Reported in Oracle VirtualBox](https://thehackernews.com/2021/11/researchers-detail-privilege-escalation.html)
