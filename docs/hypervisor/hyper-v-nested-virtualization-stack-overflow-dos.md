# Hyper-V nested virtualization stack overflow DoS

> CVE-2020-0890: a guest-triggerable denial of service in Hyper-V's nested-virtualization path. With nested virt enabled, a malicious guest can supply an unvalidated VP Assist Page and execute `vmlaunch`, faulting the hypervisor (`hvix64.exe`) and bugchecking the host (HYPERVISOR_ERROR). Patched September 2020.

## Mechanism

!!! note "Bug class and boundary"
    **Component:** the **hypervisor** itself, `hvix64.exe`, in its nested-virtualization (L1) handling of guest VMX operations. The flaw is in how the hypervisor processes the VP Assist Page overlay during `vmlaunch` emulation.

    **Trust boundary:** **L1 guest → host hypervisor**. When a guest is granted virtualization extensions (nested virt), it can run its own VMX/`vmlaunch` sequence. The hypervisor emulates this on behalf of the guest. A fault in that emulation path executes in hypervisor context, so a guest-side trigger crashes the whole host.

    **Vuln class:** missing validation of guest-controlled data (a null/zeroed overlay page) leading to a null-pointer dereference in hypervisor context — i.e., a guest-to-host **denial of service**, not code execution. (The hvinternals write-up frames the root cause as the hypervisor not verifying VP Assist Page content before `vmlaunch`; the item title's "stack overflow" framing is an alias — the publicly documented root cause is an unvalidated-overlay null-deref, so treat "stack overflow" as unverified for this CVE.)

## Walkthrough

Conceptual reproduction path from the public hvinternals analysis (a working DoS PoC was published by the researcher; the steps below are the documented trigger, illustrative):

1. The host operator enables nested virtualization for the guest: `Set-VMProcessor -VMName <VMName> -ExposeVirtualizationExtensions $true`.
2. A malicious driver inside the guest enables VMX and sets up a VMXON region.
3. The driver allocates a VP Assist Page **filled with zeros** and writes that page's PFN to the `HV_X64_MSR_VP_ASSIST_PAGE` MSR (`0x40000073`).
4. The driver executes `vmclear` then `vmlaunch`.
5. During `vmlaunch` emulation the hypervisor dereferences the overlay page contents **without validating them**; with the page effectively null/zeroed it reads at a null-based offset and faults.

!!! warning "Illustrative only"
    The fragment is the documented trigger shape, not a full driver. It only causes a host crash (DoS). Exact crash offset is from the public write-up's specific build and may differ across versions.

??? example "Trigger shape and crash site (illustrative)"
    ```text
    Guest (nested virt enabled), inside a kernel driver:
      1. enable VMX, set up VMXON region
      2. alloc VP Assist Page (zeroed)
      3. wrmsr HV_X64_MSR_VP_ASSIST_PAGE (0x40000073) = PFN(zeroed page)
      4. vmclear ; vmlaunch

    Hypervisor (hvix64.exe) emulating vmlaunch dereferences the overlay
    without validating contents; documented crash instruction:
      cmp byte ptr [rdx+49h], al     ; with rdx = 0 -> access at offset 0x49
    Result: HYPERVISOR_ERROR bugcheck; host reboots (even if auto-reboot is off).
    ```

6. **Impact:** the host OS bugchecks with `HYPERVISOR_ERROR` and reboots — a full host DoS triggered from inside a guest.
7. **Patch:** the September 2020 security update adds validation of the VP Assist Page contents before `vmlaunch` proceeds. (A secondary issue noted: overlay-page initialization could leave stale data because guest-provided values were not copied into the hypervisor's overlay buffer.)

**Affected (per hvinternals):** Windows Server 2019, Windows 10 builds from ~1803 through the August 2020 updates, and Insider preview builds up to 10.0.20206.1000.

## Detection

- **Patch state:** confirm the September 2020 cumulative update is installed on Hyper-V hosts (`Get-HotFix`, `winver`); validate against the MSRC advisory's affected-build list.
- **Host crash signature:** repeated `HYPERVISOR_ERROR` bugchecks / unexpected host reboots are the primary signal. Collect and analyze host crash dumps; a faulting `hvix64.exe` site in nested-virt handling is indicative.
- **Configuration audit:** enumerate which VMs have `ExposeVirtualizationExtensions = $true` (`Get-VMProcessor`); untrusted guests with nested virt enabled are the only ones that can reach this path.
- **Guest behavior:** correlate host reboots with a specific guest loading an unusual kernel driver or performing VMX operations.

## Mitigation

- **Apply the September 2020 security update** — the authoritative fix that validates VP Assist Page contents.
- **Disable nested virtualization for untrusted VMs:** the simplest mitigation per the public analysis — `Set-VMProcessor -VMName <VMName> -ExposeVirtualizationExtensions $false`. Only enable nested virt for guests you trust and that genuinely need it.
- **Defense-in-depth:** restrict who can run kernel drivers in guests; monitor host bugchecks and the nested-virt configuration audit above.

## References

- [Hyper-V Internals — Windows Hyper-V DoS in nested virtualization component (CVE-2020-0890)](https://hvinternals.blogspot.com/2020/09/hyper-v-nested-virtualization-dos.html)
- [gerhart01/hyperv_local_dos_poc — CVE-2020-0890 PoC](https://github.com/gerhart01/hyperv_local_dos_poc)
- [NVD — CVE-2020-0890](https://nvd.nist.gov/vuln/detail/CVE-2020-0890)
