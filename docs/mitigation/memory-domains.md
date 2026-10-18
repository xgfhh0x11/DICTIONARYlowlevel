# Memory Domains (ARM emulated SMAP)

> AArch32 partitions memory into 16 domains; the DACR gives each a 2-bit access type (No access / Client / Manager), letting a kernel fault privileged access to a domain wholesale — a coarse, SMAP-like control.

## Mechanism

!!! note "Why it works"
    On AArch32 (ARMv7-A / ARMv8 AArch32), every short-descriptor translation
    table entry carries a 4-bit **domain** field, assigning the region to one of
    **16 memory domains**. The **Domain Access Control Register (DACR)** is a
    32-bit register holding sixteen 2-bit fields `D0`..`D15`; field `D<n>`
    occupies bits `[2n+1:2n]` and sets the access *type* for domain `n`:

    | Encoding | Type | Behavior |
    | --- | --- | --- |
    | `0b00` | No access | Any access to the domain generates a **Domain fault** |
    | `0b01` | Client | Accesses are checked against the translation-table permission bits |
    | `0b10` | Reserved | Not defined for use |
    | `0b11` | Manager | Accesses are **not** checked against the permission bits |

    The invariant a defender exploits: a *Manager* domain bypasses page
    permission checks entirely, while a *No access* domain faults on any touch
    regardless of the page's own permissions. By placing user pages in one domain
    and kernel pages in another and flipping the DACR field on kernel
    entry/exit, software can deny privileged access to user memory — an
    "emulated SMAP" — and re-grant it only inside an audited window. The check is
    fast because it toggles a whole domain at once rather than re-walking page
    permissions.

## Walkthrough

Domains are an AArch32-only feature (the Long-descriptor / LPAE format drops
them, and AArch64 has no DACR — it uses [PAN](arm-privileged-access-never.md)
instead). You configure and observe them via CP15.

**1. The register layout.** DACR is CP15 c3; each domain owns two bits:

```text
DACR bits:  31  ..             ..   3 2   1 0
            [D15] ... [D2] [D1] [   D0   ]
            each D<n> = 2 bits, value in {00,01,11}
```

**2. Set a domain to No access (deny everything in it).** A conceptual CP15
write that marks domain 0 as No access and domain 1 as Client:

```text
; r0 = (Client<<2) | (NoAccess<<0)  =  (0b01 << 2) | (0b00 << 0) = 0x4
MCR p15, 0, r0, c3, c0, 0      ; write DACR
```

Any subsequent access to a page tagged with domain 0 now raises a **Domain
fault** in the data/prefetch abort handler, *before* the per-page AP bits are
even consulted.

**3. The SMAP-emulation pattern.** Put userspace regions in their own domain;
on kernel entry set that domain to `No access`, and temporarily restore `Client`
only around an explicit `copy_to_user`/`copy_from_user`-style window — the same
shape as x86 `stac`/`clac` or AArch64 PAN's uaccess toggling.

!!! warning "Manager is a footgun, not a feature"
    A domain left at `Manager` (`0b11`) makes *every* page in it bypass its own
    permission bits — read-only and no-execute markings are ignored for
    privileged access. A buggy or over-broad DACR value can therefore silently
    re-enable access to memory you believed was locked down. Treat `Manager`
    domains as a deliberate, narrowly scoped exception.

## Detection

A Domain fault is reported through the AArch32 fault status registers (DFSR /
IFSR) with a Domain-fault status encoding, distinct from a Permission fault.
Distinguishing the two tells a defender whether the abort came from the
coarse domain check or from the per-page AP bits.

## Mitigation

(*Residual risk.*) Domains are coarse: protection is only as good as the domain
*assignment* of each region, and a single `Manager` domain or a mis-scoped
uaccess window reopens access. Domains also do not exist under LPAE/AArch64, so
modern AArch64 kernels rely on [PAN](arm-privileged-access-never.md) /
[PXN](arm-privileged-execute-never.md) and, on x86, on hardware
[SMAP](supervisor-mode-access-prevention.md).

## References

- ARM Architecture Reference Manual (ARMv7-A/R), *VMSA — Memory access control: Domains.* —
  <https://developer.arm.com/documentation/ddi0406/b/System-Level-Architecture/Virtual-Memory-System-Architecture--VMSA-/Memory-access-control/Domains>
- *DACR — Domain Access Control Register* (Jon's Arm Reference). —
  <https://arm.jonpalmisc.com/latest_sysreg/AArch32-dacr>
