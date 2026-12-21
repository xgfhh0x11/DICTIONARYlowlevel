# Linux KVM VM_PFNMAP RO-check page free (CVE-2021-22543)

> KVM mishandled VM_IO/VM_PFNMAP memory regions, letting it bypass read-only checks and refcount-free pages that remain mapped into the VMM and guest — a path to host memory corruption and privilege escalation.

## Mechanism

!!! note
    To translate a host virtual address (hva) backing guest memory into a page frame number (pfn), KVM normally pins pages via `get_user_pages`. For special VMAs flagged `VM_IO | VM_PFNMAP` (device / remapped memory), `get_user_pages` does not apply, so KVM falls back to a `follow_pfn`-based remap path (`hva_to_pfn_remapped`).

    Two invariants broke on that fallback path:

    1. **RO bypass.** The remap fallback forced the mapping's writable flag to true even when the underlying PFN was read-only, so a region the host intended as read-only could be written through the guest mapping — defeating the RO protection the host relied on.
    2. **Improper page free.** KVM treats a non-`PG_reserved` page as a normal refcounted page and does `kvm_get_pfn` / `put_page` on it. But some special-VMA backing pages (e.g. certain TTM pool tail pages) are *not* set up with the refcount KVM assumes. Putting a reference KVM never legitimately held can drop the count to zero and **free a page that is still mapped** into the VMM and guest, yielding a use-after-free over host memory.

    Because the VMM/guest user controls which memory region is registered and accessed, this crosses the guest-to-host boundary into arbitrary host memory read/write — local privilege escalation, not merely DoS.

## Walkthrough

Per the public Google security-research advisory (GHSA-7wq5-phmq-m584, Sean Christopherson's fix) and the upstream commits, the conceptual chain is:

1. Arrange a guest memory slot backed by an hva that maps a `VM_IO|VM_PFNMAP` region whose underlying PFN is read-only and/or lacks the refcount KVM expects.
2. Fault the guest access so KVM takes the remap fallback (`hva_to_pfn_remapped` via `follow_pfn`); the RO state is lost and the mapping becomes writable.
3. KVM later `put_page`s the special page as if it owned a reference, dropping it to zero and freeing a page that is still live in the VMM/guest address space.
4. The now-freed-but-mapped page becomes a primitive for corrupting reallocated host kernel data.

??? example "The corrective change (conceptual)"
    The fix makes the remap path honor the real protection of the PFN (do not force-writable when the source is read-only) and refuses to take/drop references on pages KVM does not legitimately own — i.e., only refcount-manage pages that are genuinely refcountable, leaving raw device/PFNMAP pages alone. Upstream `mm/gup.c` (`check_vma_flags`) and KVM (`hva_to_pfn_remapped`) were hardened together.

!!! warning
    This is a high-severity local privilege escalation (CVSS 7.8) — controllable host read/write and page UAF, not just a crash. See also [../primitive/use-after-free.md](../primitive/use-after-free.md).

## Detection

- Inventory hosts whose guests can map device/PFNMAP-backed regions (GPU passthrough, DRM/TTM-backed buffers, mediated devices). These expose the vulnerable fallback.
- Kernel logs: with `KASAN`/`page_poison`/`slub_debug` enabled, watch for use-after-free or "bad page state" / refcount-underflow splats whose backtrace includes `hva_to_pfn_remapped`, `follow_pfn`, or `put_page` reached from KVM.
- Look for unexpected guest-initiated writes succeeding to regions the host registered read-only.
- On multi-tenant hosts, correlate host kernel corruption oopses with a single tenant's device-passthrough activity.

## Mitigation

- **Patch.** Apply the kernel updates referenced by GHSA-7wq5-phmq-m584 / CVE-2021-22543 (RO-bypass fix Feb 2021, page-free fix Jun 2021) and distro backports (Debian, Fedora, RHEL).
- **Limit passthrough.** Avoid exposing `VM_IO|VM_PFNMAP`-backed devices (GPU/DRM passthrough, mediated devices) to untrusted guests until patched.
- **Least privilege for the VMM.** Run the VMM unprivileged with seccomp so a UAF is harder to weaponize into full host control.
- Apply vendor errata and reboot to load the fixed KVM module.

## References

- [NVD — CVE-2021-22543](https://nvd.nist.gov/vuln/detail/CVE-2021-22543)
- [Google security-research advisory GHSA-7wq5-phmq-m584 — CVE-2021-22543](https://github.com/google/security-research/security/advisories/GHSA-7wq5-phmq-m584)
