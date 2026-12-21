# CacheWarp (CVE-2023-20592)

> A software-based fault-injection attack in which a malicious hypervisor abuses the `INVD` instruction to drop a guest's dirty cache lines, architecturally reverting SEV-ES/SEV-SNP VM memory to a stale state.

## Mechanism

!!! note "Why dropping dirty cache lines reverts guest memory"
    AMD SEV-ES and SEV-SNP encrypt and integrity-protect guest VM memory so a
    malicious hypervisor cannot read or *write* plaintext. CacheWarp sidesteps
    integrity by never touching DRAM directly: it exploits **improper behavior
    of the `INVD` instruction**, which invalidates the cache **without writing
    modified ("dirty") lines back** to memory. When a guest performs a store,
    the new value lives in a dirty cache line and has not yet reached DRAM. If
    the hypervisor invalidates that line via `INVD`, the write is silently
    discarded and the next read of that address sees the **old (stale)** value
    from DRAM. Architecturally this looks like the store *never happened* — a
    selective state reset at single-store granularity — even though SEV's
    encryption/integrity machinery is untouched. AMD describes it as the
    `INVD` instruction being able to "affect cache line write-back behavior of
    the CPU leading to a potential loss of guest virtual machine memory
    integrity." It is a hardware bug, not a transient-execution side channel.

## Walkthrough

The paper composes the bug into two named primitives:

- **DropForge** — selectively *drop* a chosen modified cache line, reverting one
  store to its stale value (an attacker-controlled write rollback).
- **TimeWarp** — revert **return addresses on the stack**, redirecting a
  victim's control flow to an earlier/old continuation.

On affected CPUs the hypervisor first enables `INVD` by clearing the relevant
bit in the AMD `HWCR` MSR (`0xc0010015`):

```sh
# From the CacheWarp PoC: enable INVD via MSR 0xC0010015
sudo bash -c 'modprobe msr; \
  CUR=$(rdmsr 0xc0010015); \
  ENABLED=$(printf "%x" $((0x$CUR & ~16))); \
  wrmsr -a 0xc0010015 0x$ENABLED'
```

With `INVD` available, the malicious hypervisor single-steps or intercepts the
guest, then invalidates the cache at the moment a security-relevant store is
dirty:

??? example "Demonstrated end-to-end attacks"
    - **OpenSSH authentication bypass (TimeWarp):** revert the return address so
      the authentication routine returns onto an already-authenticated path,
      logging the attacker in without valid credentials.
    - **`sudo` privilege escalation (DropForge):** revert the variable holding
      the result of authentication so a failed check is rolled back to a
      "success" state, yielding root inside the guest.
    - **RSA-CRT key recovery:** "blind" cache-line dropping during the modular
      exponentiation induces a faulty signature from which the private key is
      recovered — without single-stepping.

!!! warning "Integrity, not confidentiality, is the broken property"
    CacheWarp does not read guest secrets directly; it breaks **memory
    integrity** by erasing chosen writes. The danger is that
    confidential-computing guests assume the hypervisor cannot alter their
    state — CacheWarp violates that assumption and turns into RCE / privilege
    escalation inside the VM.

## Mitigation

- **Affected:** AMD EPYC 1st–3rd generation (Zen 1–Zen 3) with SEV-ES/SEV-SNP.
- **3rd-gen EPYC (SEV-SNP):** apply AMD's **hot-loadable microcode patch and
  updated firmware** (per CVE-2023-20592 / AMD bulletin).
- **1st/2nd-gen EPYC:** **no mitigation** — SEV and SEV-ES lack the necessary
  guest-memory-integrity protection, so these generations remain exposed.
- 4th-gen EPYC (Zen 4) is reported unaffected.

## References

- [CacheWarp official site](https://cachewarpattack.com/)
- [cispa/CacheWarp PoC (GitHub)](https://github.com/cispa/CacheWarp)
- [AMD Security Bulletin AMD-SB-3005: INVD Instruction Security Vulnerability](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3005.html)
- ["CacheWarp: Software-based Fault Injection using Selective State Reset" (USENIX Security 2024)](https://github.com/cispa/CacheWarp)
