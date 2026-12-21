# Xen Ouroboros hypercall vulnerabilities (Tearing Xen with the Snake)

> Black Hat USA 2016 "Ouroboros" research (Shangcong Luan, Alibaba Cloud) on two Xen x86 PV pagetable fast-path bugs — XSA-148/CVE-2015-7835 (uncontrolled superpages) and XSA-182/CVE-2016-6258 (writable self-referential pagetable) — that give a PV guest arbitrary machine-memory R/W and host escape.

## Mechanism

!!! note
    Xen PV guests manage their own page tables, but Xen validates every update
    and keeps pagetable pages read-only via a per-MFN type+refcount system. The
    isolation invariant is that a guest can never obtain a **writable** mapping
    onto a live pagetable. The `mod_l{1..4}_entry()` update handlers have a
    fast-path that skips full re-validation when an update only changes "safe"
    bits. The Ouroboros talk shows two cases where that assumption is too broad:
    a guest splits an operation across hypercalls so the fast-path flips a bit
    the strict path would have rejected, producing a writable mapping over a
    pagetable. Once the guest can write its own pagetables it can map any machine
    frame — escaping the guest into host memory.

The two bugs:

- **XSA-148 / CVE-2015-7835** — uncontrolled creation of large-page (superpage)
  mappings: the L2 fast-path approves a new entry when disallowed flags are 0,
  present-and-MFN match — but setting `PSE=1` with `W=1` still passes, yielding a
  writable 2 MB mapping that bypasses superpage validation. See
  [XSA-148 PV pagetable fast-path validation](xen-xsa-148-pv-pagetable-fast-path-validation-guest-to-host.md).
- **XSA-182 / CVE-2016-6258** — a self-referential ("Ouroboros") pagetable: Xen's
  linear-pagetable check only permits **read-only** self-references, but the
  fast-path lets an existing read-only self-reference be flipped to read-write
  because present/MFN match. See
  [XSA-182 PV pagetable / Qubes escape](xen-xsa-182-pv-pagetable-qubes-escape.md).

## Walkthrough

Public reference: the Black Hat USA 2016 whitepaper "Exploit Two Xen Hypervisor
Vulnerabilities" and the XSA advisories. Conceptual reproduction path
(illustrative — public material; no weaponized chain):

1. Via a normal hypercall, create a pagetable entry in a permitted state (e.g. a
   read-only self-reference, or a non-PSE entry).
2. Issue a second update that changes only the bit the fast-path treats as safe
   (`W`, or `PSE`+`W`), triggering the permissive fast-path and skipping the
   invariant check.
3. The resulting writable mapping exposes a live pagetable to guest writes, giving
   arbitrary machine-frame read/write.
4. (Post-primitive, conceptual only.) The whitepaper describes locating the
   per-guest hypercall page and the hypervisor hypercall table — both half-unused
   — as targets to redirect a hypercall stub to attacker code, exploiting that
   guest and hypervisor share an address space.

!!! warning
    Historical, patched issues documented for the bug class. Conceptual only — no
    exploit offsets or shellcode.

## Detection

- Monitor PV guests issuing pagetable-update hypercalls (`mmu_update`/`mmuext_op`)
  that toggle only `_PAGE_RW` (or set `PSE`+`W`) on existing high-level entries,
  especially self-referential ones.
- Post-patch, the strict-path rejection ("Attempt to create linear p.t. with write
  perms") is itself an indicator.

## Mitigation

- Apply the XSA-148 and XSA-182 patches (validation tightened so fast-paths
  re-check the superpage and writable-self-reference conditions).
- Prefer HVM/PVH over classic PV for untrusted guests — PV pagetable validation is
  the entire attack surface here.

## References

- S. Luan, "Exploit Two Xen Hypervisor Vulnerabilities" (Ouroboros — Tearing Xen
  Hypervisor With The Snake), Black Hat USA 2016,
  <https://blackhat.com/docs/us-16/materials/us-16-Luan-Ouroboros-Tearing-Xen-Hypervisor-With-The-Snake-wp.pdf>
- Xen Security Advisory 182 (CVE-2016-6258),
  <https://xenbits.xen.org/xsa/advisory-182.html>
