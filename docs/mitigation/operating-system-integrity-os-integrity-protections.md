# Operating System Integrity / OS integrity protections

> The layered set of boot-time and runtime defenses (most fully realized on Apple platforms) that keep the OS kernel, drivers, and page tables in a known-good state — so that even an attacker with kernel-level read/write cannot freely modify executable code or mappings.

## Mechanism

!!! note "Why the boundary holds"
    Classic defenses assume the kernel is trusted. *OS integrity* protections
    assume the kernel may be **partially compromised** and still deny the attacker
    the final steps — patching code, flipping page permissions, or forging control
    flow. They split into boot-time guarantees and runtime enforcement, often
    backed by hardware below the kernel's own privilege:

    - **Kernel Integrity Protection (KIP):** after boot, the **memory controller**
      makes kernel/driver code regions immutable — writes to that protected
      physical range are blocked, so attacker writes cannot patch live kernel text.
    - **System Coprocessor Integrity Protection (SCIP):** iBoot loads each
      coprocessor's firmware into a protected region and configures its MMU so no
      executable mapping exists *outside* that region and no writable mapping
      exists *inside* it — W^X for coprocessors.
    - **Page Protection Layer ([PPL](ppl.md)):** a privileged monitor that owns
      page-table and code-signing permission bits, so even kernel code can't make
      attacker pages executable after signature verification. Its successor, the
      **Secure Page Table Monitor ([SPTM](sptm.md))** with the **Trusted Execution
      Monitor ([TXM](txm.md))**, moves page-table control into a domain *more*
      privileged than the kernel.
    - **Fast Permission Restrictions:** per-thread CPU registers that cheaply strip
      execute permission (defending JIT regions) without costly TLB/system work.
    - **Pointer authentication ([PAC](pac.md)):** signs return addresses and
      function pointers so corrupted control-flow data faults on use.

    Together these enforce an invariant: *code is verified before it executes and
    cannot be silently changed afterward, and the structures that grant execute
    rights are governed by a domain the kernel itself cannot override.*

## Walkthrough

High-level, from Apple's Platform Security documentation.

**1. Boot establishes a chain of trust.** Each stage verifies the next; iBoot
loads kernel and coprocessor firmware into protected regions (KIP, SCIP) before
handing off.

**2. Code regions are locked.** Once the kernel is running, its text is made
read-only at the memory controller; coprocessor MMUs enforce W^X.

**3. Runtime permission changes are mediated.** Requests to map a page executable
or alter page tables go through PPL / SPTM rather than raw kernel writes:

```text
kernel wants page X executable
   -> request crosses into PPL/SPTM (higher-privilege monitor)
   -> monitor checks code signature / policy
   -> only then is the executable mapping installed
```

**4. Control flow is signed.** PAC plus Fast Permission Restrictions keep
hijacked pointers and JIT pages from becoming an execution primitive.

??? example "Layering against a kernel R/W attacker"
    The design goal is that obtaining kernel read/write is *necessary but not
    sufficient*: the attacker still faces immutable code (KIP), signed control flow
    (PAC), and a page-table monitor (PPL/SPTM) sitting above kernel privilege.

## Detection

- **Integrity-violation panics / faults.** Attempts to write protected kernel text
  or install disallowed executable mappings surface as KIP/PPL/SPTM violations and
  panic reports — collect and triage these as intrusion signals.
- **Unexpected entitlement / code-signing failures** at runtime can indicate code
  that is trying to load unsigned pages.
- **PAC authentication faults** (crashes on `AUT*` of a corrupted pointer) indicate
  control-flow tampering.
- **Coprocessor / firmware load anomalies** at boot suggest SCIP or chain-of-trust
  tampering. On fleets, watch for devices whose secure-boot / integrity attestation
  state changes.

## Mitigation

- **Keep the protections enabled and current.** These features are delivered and
  hardened through OS/firmware updates; rolling back or jailbreaking disables them.
  Treat integrity-disabled devices as out of policy.
- **Defense in depth.** OS integrity composes with [PAC](pac.md),
  [MTE](memory-tagging-extension.md), and
  [kernel CFI](kernel-control-flow-integrity.md); no single layer is sufficient.
- **Known-bypass caveats.** Boot-chain breaks (e.g.
  checkm8 SecureROM exploit)
  and PPL/page-table data-only attacks have historically undermined specific
  layers, which is why Apple migrated PPL toward the hardware-enforced
  [SPTM](sptm.md)/[TXM](txm.md). On other platforms, comparable goals are met by
  hypervisor-backed code integrity
  ([HVCI](hypervisor-protected-code-integrity.md), [HyperGuard](hyperguard.md),
  [PatchGuard/KPP](kpp.md)).

## References

- [Apple Platform Security — Operating System Integrity](https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web)
- [Project Zero — Examining Pointer Authentication on the iPhone XS](https://projectzero.google/2019/02/examining-pointer-authentication-on.html)
