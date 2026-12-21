# WeSee: Malicious #VC Interrupts Break SEV-SNP (CVE-2024-25743)

> An untrusted hypervisor injects spurious #VC exceptions (vector 29) into an AMD SEV-SNP confidential VM; the guest's #VC handler trusts attacker-controlled GHCB data and is coerced into leaking or writing VM state (WeSee / Ahoi, AMD-SB-3008).

## Mechanism

!!! note
    Under AMD SEV-SNP, the guest is cryptographically protected from a malicious
    hypervisor, but it still needs a channel to request services. That channel is
    the **#VC (VMM Communication) exception, vector 29**, handled in the guest by
    a `#VC` handler that copies the needed registers/memory into the
    **GHCB (Guest-Hypervisor Communication Block)** — an *unprotected, shared*
    page — and later copies results back into the guest context.

    The violated invariant is that **a #VC must correspond to an instruction the
    guest actually executed**. SEV-SNP does not stop the hypervisor from raising
    #VC at an arbitrary point: "the hypervisor can inject a malicious #VC into a
    CPU that is executing a SEV-SNP VM at any time," and the handler "lacks
    validation that an instruction actually triggered the exception." Combined
    with a hypervisor-chosen `exit_reason`, each injected #VC tricks the handler
    into emulating an operation that either writes attacker-controlled data into
    the VM or leaks VM data out through the shared GHCB. This is the same
    malicious-interrupt / #VC-injection class as
    [Heckler](heckler-breaking-confidential-vms-with-malicious-interrupts.md).

## Walkthrough

High-level, conceptual reproduction from the public paper and AMD bulletin
(WeSee, USENIX Security / IEEE S&P 2024; AMD-SB-3008). No exploit, offsets, or
gadgets are provided.

1. The hypervisor injects interrupt 29 (#VC) into the running CVM at a chosen
   moment and supplies a chosen `exit_reason`.
2. The guest #VC handler emulates the implied instruction, exchanging register
   and memory values with the hypervisor via the shared GHCB.
3. By chaining injections with crafted exit reasons, the attacker builds
   primitives: skip instructions; read/write a register (e.g. via a vmmcall-like
   reason that exposes/overwrites `rax`); and read/write kernel memory (via
   mmio-style reasons that let the hypervisor control the effective pointer).
4. With memory read/write the attacker flips page-table permissions to make
   kernel `.text` writable and injects code. Published case studies leak NGINX
   kernel-TLS session keys, disable firewall rules, and inject into a network
   receive path to spawn a root shell.

!!! warning
    Patched / mitigated in the Linux guest kernel (a hotfix hardens the #VC
    handling for the demonstrated cases). Documented for the bug class — this is
    a guest-side trust failure in confidential computing, not a turnkey exploit.

??? example "Why detection is hard"
    The malicious signal is the *injection of #VC itself*, which originates from
    the untrusted hypervisor — outside the guest's trust boundary. Defenders
    must look for anomalies the guest can still observe, since the host cannot be
    trusted to report honestly.

## Detection

- Guest-side: anomalous #VC frequency or #VC raised at program points where the
  guest executed no instruction that should fault — unexpected `exit_reason`
  values reaching the handler are a red flag.
- Attestation: an SEV-SNP attestation report that does not match the expected
  measured kernel/initramfs (including the #VC-hardening patch level) indicates
  an unpatched, exposed guest.
- Workload anomalies consistent with the case studies: unexplained TLS key
  exposure, silent firewall-rule changes, or unexpected privileged processes
  (e.g. a shell bound to a network port) spawned from kernel context.

## Mitigation

- Apply the **Linux guest kernel** hardening for #VC handling that mitigates the
  WeSee case-study attacks (tracked alongside CVE-2024-25742 / CVE-2024-25743 /
  CVE-2024-25744, AMD bulletin **AMD-SB-3008**).
- AMD's position: it characterizes these as issues in the third-party software
  (guest OS) implementations of SEV-SNP rather than the hardware, so keeping the
  guest kernel patched is the primary defense.
- Verify the deployed guest image via SEV-SNP **attestation** so a tenant can
  confirm it is running a patched kernel before provisioning secrets.

## References

- [WeSee project page (Ahoi Attacks)](https://ahoi-attacks.github.io/wesee/)
- [WeSee paper (arXiv 2404.03526)](https://arxiv.org/pdf/2404.03526)
- [WeSee at USENIX Security 2024 (slides)](https://www.usenix.org/system/files/usenixsecurity24_slides-schluter.pdf)
- [AMD-SB-3008: Disrupting AMD SEV-SNP on Linux With Interrupts](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3008.html)
- [Red Hat Bugzilla 2270836 (CVE-2024-25742 / CVE-2024-25743)](https://bugzilla.redhat.com/show_bug.cgi?id=2270836)
