# Hypervisor Memory Introspection (HVMI external engine)

> Bitdefender's open-source out-of-guest introspection engine (libintrocore) that inspects and protects guest kernel/driver memory from below the VM using EPT, integrated into Xen/KVM/napoca.

## Mechanism

!!! note
    HVMI runs the security logic **outside** the guest and never trusts the guest
    kernel — it reasons over raw guest RAM as seen by the hypervisor. The enabling
    invariant is hardware second-level address translation: Intel **EPT** (or AMD
    RVI) lets the host both *read* any guest-physical page and *restrict* its
    access rights independently of the guest's own page tables. By marking a
    protected guest-physical page non-writable (or non-executable) in EPT, any
    guest attempt to modify it triggers an **EPT violation** VM-exit that the
    hypervisor routes to the introspection engine. The engine decides verdict on
    real, semantically-reconstructed state — it walks guest page tables and CR3,
    disassembles the faulting instruction (bddisasm) and may emulate it
    (bdshemu) — so a rootkit cannot hide a write by lying about its own mappings.
    Because the engine lives below the guest, malware running even at ring-0
    cannot see or disable it.

## Walkthrough

Grounded in the public HVMI repo (github.com/bitdefender/hvmi, Apache-2.0, now
archived/research) and hvmi.readthedocs.io.

1. **Engine + integrator split.** The core is `libintrocore` (Linux
   `libintrocore.so`, Windows `introcore.dll`) — a self-contained engine with no
   external dependencies. A thin **integrator** (`hvmid` daemon / the `daemon/`
   directory's Xen/KVM example) binds the engine to a specific hypervisor and
   supplies OS abstraction. The hypervisor must expose primitives the engine
   calls, e.g. a **MapPhysicalMemory** to map a guest-physical page into the
   engine's address space, plus query/modify VCPU registers, set EPT access
   rights, and intercept EPT violations, MSR writes, CR writes, and trap
   injection.

2. **Provide guest knowledge (CAMI).** The `cami/` database supplies
   OS-specific layout (struct offsets, exported symbols) so the engine can locate
   the kernel, driver objects, and critical structures after
   [guest CR3/KPGD resolution](guest-cr3-kpgd-resolution.md) and a
   [guest page-table walk](guest-page-table-walk.md).

3. **Arm EPT protections.** The engine asks the HV to restrict EPT rights on
   chosen guest-physical pages (kernel code/IDT/SSDT, driver pages, key data).
   Conceptually:

   ```text
   introcore -> integrator: protect GPA range R as read-only
   integrator -> hypervisor: set EPT.W = 0 for pages in R
   guest writes into R  =>  EPT violation VM-exit  =>  engine.OnEptViolation()
   ```

4. **Verdict on violation.** On the exit the engine reconstructs context
   (see [guest-state-reconstruction](guest-state-reconstruction.md)),
   disassembles/emulates the write, and consults the `exceptions/` whitelist of
   legitimate accessors. Illegitimate modification (rootkit hook, code injection,
   credential theft) is blocked; legitimate ones are allowed and the instruction
   emulated forward. HVMI prefers **integrity** checks over constant interception
   to cut the EPT-exit overhead.

5. **Expected output.** Detections surface as introspection events
   (alert + blocked action) emitted to the integrator; benign activity passes
   through transparently with no guest-visible change.

!!! warning
    The repository was archived (June 2026) and is provided for research/historical
    use. Precise internal interface naming (often called the GLUE/UPPER layer in
    HVMI docs) is layer-specific; treat exact callback signatures as
    version-dependent and confirm against the `include/public/` headers for your
    build.

## Detection

A guest cannot read the engine, but it can infer introspection:

- **Timing:** writes to protected pages incur EPT-violation + emulation latency
  far above a normal store; a guest timing writes to IDT/SSDT/kernel code vs.
  ordinary pages can fingerprint protection.
- **EPT-fault behavior:** self-modifying or page-table-probing code that "works"
  but runs anomalously slow on specific kernel pages hints at write-protection.
- **CPUID/feature probing:** presence of VT-x/EPT plus introspection-style
  intercepts (MSR/CR exits) can be inferred via instruction-timing differentials.

## Mitigation

- This is defensive tooling; "mitigation" is hardening the monitor against
  evasion: normalize/limit timing side channels, protect the *minimum* set of
  pages, and keep the `exceptions/` whitelist tight to avoid false negatives.
- Keep CAMI OS profiles current so struct-offset drift across guest patches does
  not blind the engine.
- Run the integrator (`hvmid`) and engine with least privilege on the host and
  isolate it from guest-reachable surfaces.

## References

- [bitdefender/hvmi (GitHub)](https://github.com/bitdefender/hvmi)
- [HVMI Overview — hvmi.readthedocs.io](https://hvmi.readthedocs.io/en/latest/chapters/1-overview.html)
- [Bitdefender releases landmark open-source HVMI project](https://www.bitdefender.com/en-us/blog/businessinsights/bitdefender-releases-landmark-open-source-software-project-hypervisor-based-memory-introspection)
- [The Bitdefender VM introspection library is now on GitHub (Xen Project)](https://xenproject.org/2015/08/04/the-bitdefender-virtual-machine-introspection-library-is-now-on-github/)
