# EPT Remapping (alternate-p2m view switching)

> Maintain multiple Extended Page Tables for one guest and hot-swap the active one to present *different* physical memory views — the basis of stealthy hypervisor-assisted hooking (and a tool for VM introspection / evasion).

## Mechanism

!!! note "Why it works"
    With Intel VT-x, a guest physical address (GPA) is translated to a host
    physical address (HPA) by the **Extended Page Tables (EPT)**, pointed to by
    the **EPTP** field in the VMCS. The guest cannot see or modify EPT — it lives
    entirely in the hypervisor. Crucially, the EPTP is *just a VMCS field*: if the
    hypervisor keeps **several** EPTs and rewrites EPTP, the guest's view of
    physical memory changes atomically on the next VM-entry.

    EPT entries carry **independent** read / write / **execute** permissions per
    GPA. So you can build two views of the same guest frame:

    - **View A (execute):** EPTP→ a frame containing your *hooked/patched* code,
      mapped `--X` (executable, not readable).
    - **View B (read):** EPTP→ the *original, unmodified* code, mapped `R--`.

    An instruction fetch uses View A (runs your hook); a data read of the same GPA
    triggers an EPT violation that the hypervisor handles by switching to View B,
    so any integrity check **reads the pristine bytes**. The hook is invisible to
    in-guest memory scanners. Xen implements exactly this as **altp2m**
    (alternate p2m), where "p2m" is the GPA→HPA layer; it lets a guest/monitor
    manage multiple physical "views" and swap them by changing the active EPT
    index in the VMCS.

This is "remapping" because a single GPA is silently redirected to different HPAs
(or different permissions) depending on the active EPT.

## Walkthrough

!!! warning "Requires VMX root / a hypervisor you control"
    Demonstrated here with Xen + LibVMI/DRAKVUF altp2m. Needs Intel EPT and the
    `altp2m` feature enabled for the domain.

**1. Enable altp2m for the domain.**

```text
# xl.cfg
altp2m = "external"     # allow an external monitor to manage views
hap = 1                 # hardware-assisted paging (EPT) on
```

**2. Create an alternate view and shadow the target page.** Conceptually
(LibVMI-style API):

```c
uint16_t view;
xc_altp2m_create_view(xch, domid, 0, &view);      // new EPT, clone of default
xc_altp2m_switch_to_default_view(xch, domid);

// Allocate a host frame holding the *patched* code (e.g. an int3/hook),
// then remap the guest GFN in `view` to that frame:
xc_altp2m_change_gfn(xch, domid, view, target_gfn, shadow_gfn);

// Restrict permissions so reads trap but exec runs:
xc_altp2m_set_mem_access(xch, domid, view, target_gfn, XENMEM_access_x);
```

**3. Switch the guest onto the hooked view.**

```c
xc_altp2m_switch_to_view(xch, domid, view);   // rewrites EPTP at next VM-entry
```

**4. Handle the EPT violations** (the event-channel loop): on an *execute* in the
shadow page deliver your hook; on a *read/write* to the same GFN, momentarily
flip to a view where the page is the original `R--` frame, single-step, flip back.

```text
[monitor] EPT violation gfn=0x1f4 a2 type=exec  -> stay in hooked view
[monitor] EPT violation gfn=0x1f4 a2 type=read  -> swap to clean view, step, swap back
guest in-memory scanner reads gfn 0x1f4 -> sees ORIGINAL bytes  (hook hidden)
guest executes gfn 0x1f4               -> runs HOOK
```

The same machinery underlies **stealthy VM introspection** (set an exec/RW trap
on a GFN, observe accesses without the guest noticing) and is abused by evasive
malware/cheats to hide patches from anti-cheat/AV running *inside* the guest.

## Detection

- From the guest: a self-integrity check that compares *executed* behavior with
  *read-back* bytes can detect the read/exec split (timing of the extra VM-exits
  may also leak the trap).
- From the host: EPT-violation storms on a single GFN and frequent EPTP switches
  are clear signatures in hypervisor telemetry.

## Mitigation

- Constrain or disable altp2m for untrusted domains; gate `HVMOP_altp2m_*`.
- Guest-side: measure code via a path the hypervisor can't satisfy from a clean
  shadow (e.g. execute-and-hash sequences), or rely on hardware attestation.

## References

- Xen Project. *Stealthy monitoring with Xen altp2m.* —
  <https://xenproject.org/2016/04/13/stealthy-monitoring-with-xen-altp2m/>
- DRAKVUF wiki. *Xen altp2m.* —
  <https://github.com/tklengyel/drakvuf/wiki/Xen-altp2m>
- Intel 64 & IA-32 SDM, Vol. 3C (EPT) —
  <https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html>
