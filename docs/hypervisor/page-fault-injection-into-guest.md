# Page-fault injection into guest (fetch swapped-out pages)

> Forcing a guest OS to bring a swapped-out page back into RAM by **injecting a #PF (vector 14)** into the guest at the right address and process context, so an external introspection engine can then read a page that was on disk and otherwise unreadable from outside the VM.

## Mechanism

!!! note
    [Memory introspection](memory-introspection.md) reads guest RAM by walking the
    guest page tables, but a target virtual page may be **non-present** (swapped out) —
    there is nothing in physical memory to read. The introspection layer cannot
    page it in itself without OS knowledge. The trick: make the *guest OS* do the
    paging by **synthesizing the exact fault the guest would have taken** on a real
    access.

    The hypervisor uses hardware event injection to deliver a **page fault (vector
    14)** with a crafted error code and `CR2` (the faulting address) into the guest.
    The guest's own page-fault handler then walks its page tables, issues the disk
    read, and installs the page — at which point the introspector can read it. The
    invariant exploited: the guest OS faithfully services any architectural #PF it
    sees, so a precisely-formed injected fault is indistinguishable from a genuine
    access fault and triggers the normal swap-in path. Correctness hinges on
    **context**: the #PF must be injected only while the **target process is current**
    (matching `CR3`) and at a safe execution point, or it resolves the wrong mapping
    or crashes the guest.

## Walkthrough

Public reference: Bitdefender HVMI, "Page Fault Injection in Virtual Machines."
Conceptual flow to read a swapped-out user page:

1. Resolve the target GVA; discover via the page-table walk that it is non-present
   (on disk).
2. Wait until the owning process is scheduled (guest `CR3` matches the target).
3. Build the #PF error code (e.g. `0x4` for a user-mode, non-present access — bit 2
   "user", bit 0 clear "non-present") and inject vector 14 with `CR2 = target GVA`
   via VT-x event injection.
4. To know exactly when the page is resident, EPT-protect the relevant page-table
   entries: when the guest writes the new physical address into the PTE, an EPT
   violation fires; decode it to recover the new GPA.
5. Read the now-resident page through SLAT.

??? example "Injection skeleton"
    ```
    if pte_non_present(target_gva) and current_cr3 == target_cr3:
        ept_write_hook(pte_levels(target_gva))   # detect swap-in
        inject_event(vector=14, error_code=0x4, cr2=target_gva)
        # on EPT-violation from PTE write -> extract GPA -> read page
    ```

!!! warning
    Inject only in the correct process context and fault mode. A kernel-mode #PF at
    high IRQL, or a fault for the wrong `CR3`, can bug-check the guest. The PTE-write
    hook plus injection is racy and must be carefully synchronized.

## Detection

- From inside the guest this resembles ordinary demand paging and is hard to
  distinguish; anomalies (faults for addresses the process never touched, or
  unexpected swap-in storms) are the only behavioural tells.

## Mitigation

- This is a *capability of the hypervisor* used legitimately by introspection tools;
  a guest cannot block fault injection from below.
- Confidential-computing memory protection (encrypted/attested guest memory) limits
  what an external party can do with the paged-in data.

## References

- Bitdefender HVMI — "Page Fault Injection in Virtual Machines: Accessing
  Swapped-Out Pages from HVMI." https://bitdefender.github.io/hvmi-blog/2020/12/14/pfinjection.html
