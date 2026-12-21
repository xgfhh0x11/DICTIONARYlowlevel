# VMI-based evasive monitoring (out-of-guest cheating/analysis)

> Running software of interest inside a VM and using virtual-machine introspection from the hypervisor to read and modify guest memory/state entirely out-of-guest — so the in-guest target (anti-cheat, anti-tamper, anti-analysis) sees nothing — exemplified by the "VIC" evasive game-cheating work and by malware-analysis sandboxes.

## Mechanism

!!! note
    The guest/host boundary is asymmetric: the hypervisor can observe and edit all
    guest physical memory and intercept hardware events, but the guest has no
    architectural way to inspect the hypervisor. **VMI-based evasive monitoring**
    weaponizes that asymmetry: the monitor/cheat logic lives in the *host*, reads
    the guest's memory (player coordinates, key material, syscall arguments) and
    optionally writes it back, achieving the same effect as an in-guest agent **but
    with no in-guest code or hooks for a guest-side defender to find**. The "VIC"
    research uses LibVMI against KVM's introspection interface for direct read/write
    of guest memory plus hardware-interrupt access, and shows radar/wall-hack cheats
    that user- and kernel-level anti-cheat did not detect. The invariant a defender
    relies on — "if I control ring 0 in the guest, I can see all tampering" — is
    **false** when the adversary owns the hypervisor. **Bug/abuse class:** this is a
    trust-model gap rather than a memory-safety bug; it is also the engine of
    legitimate out-of-guest analysis. A documented limitation: if guest memory is
    encrypted (e.g. confidential-computing memory encryption), host reads return
    ciphertext, blunting the technique.

Built from [memory introspection](memory-introspection.md),
[guest state reconstruction](guest-state-reconstruction.md), and optionally
[VMI breakpoint injection](vmi-breakpoint-injection.md).

## Walkthrough

Conceptual path (from the VIC paper):

1. Run the target application in a VM on a hypervisor with introspection enabled
   (KVM + LibVMI in VIC).
2. From the host tool, attach via the introspection API to gain direct
   read/write of guest physical memory and event/interrupt access.
3. Locate the data of interest by reconstructing OS/app structures
   (bridging the semantic gap) — e.g. the game's entity list.
4. Read it each frame (for an external overlay/radar) and/or write it (to alter
   guest behavior) without injecting anything into the guest.

Expected: the in-guest anti-cheat/anti-analysis observes an unmodified process and
clean kernel, yet behavior is influenced from outside.

!!! warning
    Conceptual, defensive-framing entry. Documents *why* an in-guest defender can be
    blind to an out-of-guest observer; no game-specific offsets or cheat code given.

## Detection

- In-guest: probe for virtualization (timing/`cpuid` hypervisor leaf, VM-exit
  latency) and refuse to run, or require attestation that no introspection
  interface is active — necessarily incomplete against a hostile hypervisor.
- Server-side: statistical/behavioral detection (impossible reactions, aim
  patterns) is the durable defense, since it does not depend on guest integrity.

## Mitigation

- Move the trust anchor below the hypervisor: hardware confidential computing
  (memory encryption) so host reads see ciphertext, plus remote attestation of the
  platform.
- Server-authoritative game/state design so reading/altering client memory yields
  no advantage.
- For analysis defenders: assume a determined adversary can monitor out-of-guest
  and rely on behavioral signals, not in-guest agents alone.

## References

- [VIC: Evasive Video Game Cheating via Virtual Machine Introspection (arXiv 2502.12322)](https://arxiv.org/abs/2502.12322)
- [VIC paper HTML (LibVMI/KVM introspection, anti-cheat evasion, encryption limitation)](https://arxiv.org/html/2502.12322v1)
