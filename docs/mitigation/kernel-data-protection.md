# Kernel Data Protection (KDP)

> Windows virtualization-based-security feature that makes selected kernel/driver data read-only by enforcing the protection in the secure kernel via SLAT, so VTL0 kernel code can never modify it.

## Mechanism

!!! note "Security invariant"
    KDP enforces that designated regions of kernel memory are **read-only to all
    software running in the normal NT kernel (VTL0)** for the lifetime of the
    protection. The read-only property is enforced not by the NT kernel itself —
    which an attacker with a kernel write primitive could undo — but by the **secure
    kernel (VTL1)** through the hypervisor's **Second Level Address Translation
    (SLAT)** page tables. Because VTL0 cannot edit the SLAT entries, even an
    attacker who has achieved arbitrary kernel write cannot flip protected data
    (security configuration, function-pointer tables, policy flags) back to a
    malicious value. This raises the bar by removing **data-only** corruption of
    high-value kernel structures from the attacker's toolkit.

KDP is a *data-integrity* mitigation, complementary to control-flow integrity
(kCFG/KCET) and code integrity (HVCI): CFI protects the forward edge, HVCI keeps
code pages from becoming writable+executable, and KDP keeps chosen *data* immutable.

## Walkthrough

From Microsoft's public introduction of the feature:

1. **VBS foundation.** KDP requires Virtualization-Based Security. Memory placed
   under KDP is verified by the secure kernel (VTL1) and protected with SLAT tables
   maintained by the hypervisor, so no VTL0 (NT-kernel) code can write it.
2. **Static KDP.** A driver marks a section of its own image read-only by calling
   `MmProtectDriverSection`. On success, the memory backing that static section
   becomes read-only for VTL0 and SLAT-protected — ideal for data initialized once
   and never legitimately changed (e.g. security policy, dispatch tables).
3. **Dynamic KDP.** For data not known at image-build time, dynamic KDP lets a
   driver allocate and initialize **read-only memory from a secure pool** managed by
   the secure kernel; once initialized the region is locked read-only to VTL0.
4. **Threat addressed.** Microsoft cites the abuse of signed-but-vulnerable drivers
   that tamper with kernel memory (e.g. flipping integrity flags) as a primary
   target class KDP neutralizes.

??? example "Scope and limits (publicly noted)"
    - **Opt-in coverage.** KDP only protects what a driver explicitly marks; it is
      not a blanket read-only kernel. Unprotected data structures remain writable.
    - **Immutable-only.** It fits data that is genuinely write-once or rarely
      changed; frequently mutated structures cannot be placed under static KDP.
    - **Requires VBS.** With VBS/hypervisor disabled, the SLAT-backed guarantee is
      unavailable.

## Detection

- **Posture:** confirm VBS is enabled (`msinfo32` → *Virtualization-based security*,
  or `Get-CimInstance -ClassName Win32_DeviceGuard`). KDP depends on it.
- **API usage:** drivers using `MmProtectDriverSection` (static) or secure-pool
  read-only allocations (dynamic) indicate KDP adoption.
- **Telemetry:** an attempted VTL0 write to a SLAT-protected page surfaces as an
  access violation / bugcheck rather than a silent modification — that fault is the
  signal that a data-corruption attempt was blocked.

## Mitigation

- **Enable VBS/HVCI** so KDP (and kCFG/KCET) can be enforced; KDP is one pillar of
  the VBS-based hardening set.
- **Adopt KDP in drivers** for write-once security-relevant data: prefer static KDP
  via `MmProtectDriverSection` for image data and dynamic KDP for runtime-allocated
  read-only data.
- **Layer defenses:** combine KDP with **kCFG** (`kernel-control-flow-guard.md`),
  **HVCI** (`hypervisor-protected-code-integrity.md`), **read-only-after-init**
  patterns (`read-only-after-init.md`), and KASLR
  (`kaslr-kernel-heap-aslr.md`) so neither code, control flow, nor key data can be
  corrupted by a single primitive.
- Reduce attacker reach to the hypervisor boundary (vulnerable-driver blocklists,
  HVCI) so the VBS root of trust stays intact.

## References

- [Introducing Kernel Data Protection, a new platform security technology for preventing data corruption — Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2020/07/08/introducing-kernel-data-protection-a-new-security-technology-for-preventing-data-corruption/)
- [Introducing Kernel Data Protection — Microsoft Community Hub](https://techcommunity.microsoft.com/blog/windowsosplatform/introducing-kernel-data-protection-a-new-security-technology-for-preventing-data/1508098)
