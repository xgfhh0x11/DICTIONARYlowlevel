# Fallout (store-buffer MDS)

> A Microarchitectural Data Sampling (MDS) attack that leaks recently written data by sampling the CPU store buffer during faulting/assisting loads — Intel's MSBDS, CVE-2018-12126.

## Mechanism

!!! note "Bug class: transient store-to-load forwarding from the store buffer"
    Modern Intel cores hold in-flight writes in a **store buffer** so later
    loads can be served by store-to-load forwarding before the write reaches
    cache. The microarchitectural matching that decides *which* buffered store
    should forward to a load is optimistic: under a faulting or assisting load,
    the core may **transiently forward stale store-buffer data** to a load
    whose address only partially matches (e.g. matching low address bits while
    the full physical address or permission check has not resolved). These
    transient results are never architecturally committed — the faulting
    operation is squashed — but during the speculation window the leaked value
    can be fed into a disclosure gadget (a dependent load that touches a
    cache line chosen by the secret byte). The security boundary crossed is
    that the store buffer is **shared and not partitioned by privilege or
    address space**: data written by the kernel, another process, an enclave,
    or across hyperthread siblings can be sampled by an unprivileged attacker.
    Unlike Meltdown (which reads a specific address), MDS *samples* whatever
    happens to be flowing through the buffer — the attacker cannot directly
    choose the address, only repeat and filter. Fallout is the store-buffer
    member of the MDS family alongside RIDL (fill/load-port buffers) and
    ZombieLoad.

## Walkthrough

The mdsattacks.com site and the Fallout paper (Canella et al., CCS 2019)
describe the leak conceptually.

??? example "High-level reproduction (from the public paper)"
    1. **Victim writes a secret.** Any privileged transition that stores secret
       bytes (e.g. kernel handling of syscall data) populates the store buffer.
    2. **Attacker issues a faulting/assisting load** whose low address bits
       collide with the buffered store, so the core transiently forwards the
       stale store-buffer byte.
    3. **Encode into a cache side channel.** The transient value indexes into a
       Flush+Reload probe array: `tmp = probe[leaked_byte * 4096]`.
    4. **Recover via timing.** After the architectural fault is handled, the
       attacker times the probe array; the fast (cached) line reveals the byte.
    5. **Repeat and align.** Because MDS samples rather than addresses, the
       attacker repeats many times and uses known plaintext / structure to
       reassemble the secret. Fallout additionally showed a **Write Transient
       Forwarding** effect useful for breaking KASLR.

## Detection

!!! warning "No reliable runtime signature; rely on posture, not alerts"
    - **HPC / PMU anomalies** — extremely high rates of `machine_clears`,
      faulting loads, or cache-miss/`mem_load` events from a single thread can
      hint at MDS-style probing, but these are noisy and easily evaded.
    - **Microcode / mitigation telemetry** — verify `MD_CLEAR` capability is
      present (CPUID) and that `VERW` buffer-clearing is actually applied
      (`/sys/devices/system/cpu/vulnerabilities/mds` reporting "Mitigation:
      Clear CPU buffers").
    - **Config drift** — alert if SMT is re-enabled on hosts that require it
      disabled, or if a kernel boots with `mds=off`.

## Mitigation

!!! note "Microcode VERW buffer clear, plus SMT discipline"
    - **Microcode + OS buffer overwrite:** Intel's MDS mitigation adds an
      enhanced `VERW` that overwrites store/fill/load buffers; the OS issues it
      on transitions to less-privileged contexts (kernel→user, VM exit, enclave
      exit). Exposed via the `MD_CLEAR` feature bit (INTEL-SA-00233).
    - **Disable SMT / hyperthreading** where sibling-thread leakage is in scope,
      since buffer clearing alone does not isolate concurrently running siblings.
    - **Newer silicon** (Whiskey Lake and later steppings) includes hardware
      fixes; track per-CPU `mds` status.
    - **Defense in depth:** apply alongside KPTI/L1TF/Spectre mitigations, since
      Fallout was shown to help defeat KASLR.

## References

- [MDS Attacks (mdsattacks.com)](https://mdsattacks.com/)
- [Intel — Microarchitectural Data Sampling (INTEL-SA-00233)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/microarchitectural-data-sampling.html)
- [INTEL-SA-00233 advisory](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00233.html)
- [CVE-2018-12126 (Tenable)](https://www.tenable.com/cve/CVE-2018-12126)
- [Wikipedia — Microarchitectural Data Sampling](https://en.wikipedia.org/wiki/Microarchitectural_Data_Sampling)
