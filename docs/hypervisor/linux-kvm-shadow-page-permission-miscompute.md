# Linux KVM shadow-page permission miscompute (CVE-2021-38198)

> KVM's shadow MMU reused a shadow page with the wrong inherited access permissions, so a guest protection fault that should have fired was silently missing.

## Mechanism

!!! note
    On a software (shadow) MMU, KVM walks the guest's page tables and builds host-side "shadow" page tables that mirror the guest mapping while enforcing the *effective* access rights of the full walk. Effective permission for a leaf is the logical AND of every ancestor entry's R/W/U-S bits along the walk.

    The invariant that was broken: a shadow page caches the access rights inherited from its parents, so two guest page tables that point at the *same* lower-level table through *different* permission chains must NOT share a single shadow page. The buggy code tracked inherited permission as one scalar (`pt_access`) carried down the walk, effectively using the effective permission of only the last non-leaf entry for all non-leaf entries instead of computing the AND across every level. When the same gfn was reachable via a more-permissive and a less-permissive ancestor chain, KVM could reuse a shadow page minted under the permissive chain for accesses that should have been restricted. The result is a *missing guest protection page fault*: the guest performs an access (e.g., a write to a page that an upper-level entry marks read-only) that the hardware-equivalent walk would have faulted, but the stale shadow page allows it. This crosses the guest's own intra-guest protection boundary inside the hypervisor's MMU.

## Walkthrough

The upstream fix is commit `b1bd5cba3306` ("KVM: X86: MMU: Use the correct inherited permissions to get shadow page"), touching `arch/x86/kvm/mmu/paging_tmpl.h`. Conceptually, from the public commit:

1. Construct guest paging structures where one lower-level page table is referenced by two distinct higher-level entries — one chain granting broad access, the other restricting it (e.g., differing R/W or U/S bits at an intermediate level).
2. Touch a gfn through the permissive chain so KVM allocates a shadow page recording the *combined* (permissive) `pt_access`.
3. Reach the same gfn through the restrictive chain. Because inherited permission was tracked as a single value rather than per level, KVM matched/reused the existing shadow page instead of allocating a distinct one for the stricter chain.
4. The access proceeds without the protection fault the guest's own tables required.

??? example "The corrective change (conceptual)"
    The patch replaces the single `pt_access` scalar with a per-level array (`pt_access[PT_MAX_FULL_LEVELS]`) so the walker accumulates and compares inherited permissions at each level. Shadow-page lookup then distinguishes chains with different ancestor permissions, forcing a separate shadow page when the inherited rights differ.

!!! warning
    This is an intra-guest correctness/availability bug (a guest mis-enforces its own protections), not a guest-to-host escape. Impact is rated as denial-of-service / incorrect protection behavior. It primarily affects setups using shadow paging rather than hardware two-dimensional paging (EPT/NPT).

## Detection

- Hosts running KVM with shadow MMU active (no EPT/NPT, e.g. `ept=0`/`npt=0`, or nested/emulated MMU paths) are the relevant exposure surface; inventory which guests run without hardware SLAT.
- Watch for guest kernels reporting unexpected memory-corruption oopses, spurious "good" writes to pages the guest marked read-only, or instability that correlates with KVM module version rather than guest workload.
- Kernel telemetry: enable KVM MMU tracepoints (`kvm_mmu_get_page`, `kvm_mmu_sync_page`) and look for anomalous shadow-page reuse across mappings with divergent permissions during fuzzing/validation.
- There is no clean network/host-log IOC; detection is best framed as version inventory plus crash-signal monitoring (`kvm`/`KASAN` lines in `dmesg`).

## Mitigation

- **Patch.** Update to a kernel containing commit `b1bd5cba3306` (Linux 5.12.11 and later, plus distro backports). This is the authoritative fix.
- **Prefer hardware SLAT.** Where the CPU supports it, run guests with EPT (Intel) / NPT (AMD) enabled so KVM does not rely on the shadow MMU permission-inheritance path.
- **Reduce trust in shared kernels.** Treat the guest kernel boundary as defense-in-depth only; a guest mis-enforcing its own page protections can aid in-guest privilege escalation, so keep guest kernels patched too.
- Apply distribution security updates (e.g. the Debian LTS advisories) on long-lived hosts.

## References

- [NVD — CVE-2021-38198](https://nvd.nist.gov/vuln/detail/CVE-2021-38198)
- [torvalds/linux commit b1bd5cba3306 — KVM: X86: MMU: Use the correct inherited permissions to get shadow page](https://github.com/torvalds/linux/commit/b1bd5cba3306691c771d558e94baa73e8b0b96b7)
- [Linux 5.12.11 ChangeLog](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.12.11)
- [Debian LTS announcement (2021/10)](https://lists.debian.org/debian-lts-announce/2021/10/msg00010.html)
