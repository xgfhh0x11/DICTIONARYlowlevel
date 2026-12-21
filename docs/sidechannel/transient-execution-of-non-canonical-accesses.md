# Transient Execution of Non-Canonical Accesses (CVE-2020-12965)

> On AMD Zen+/Zen 2, certain software sequences let loads/stores transiently use only the lower 48 address bits, ignoring the non-canonical fault and briefly accessing a different (canonical) address — a Meltdown-style transient leak.

## Mechanism

!!! note "Bug class / invariant"
    x86-64 virtual addresses must be **canonical** (bits 48–63 sign-extend bit
    47); a non-canonical access faults (#GP) and must not produce architectural
    or persistent microarchitectural effects. The invariant is that an
    out-of-form address never resolves to real data. On affected AMD CPUs, when
    combined with specific instruction sequences, a load/store to a non-canonical
    address can **transiently** be handled using only the lower 48 bits — i.e.
    the high bits are dropped instead of faulting in time, so the access
    transiently targets the corresponding canonical address. Data fetched in that
    transient window can be forwarded to dependent instructions and encoded into
    a microarchitectural channel before the fault is delivered, yielding a
    transient-execution (Meltdown-type) leak / hijacking primitive.

## Walkthrough

High-level, from Musaev & Fetzer (EuroSec 2021; AMD CVE-2020-12965 / advisory):

1. Construct the documented sensitive sequence that triggers transient handling
   of a non-canonical access.
2. Issue a load/store whose high address bits would make it non-canonical; the
   CPU transiently uses the lower 48 bits, accessing the aliased canonical
   address.
3. A dependent transient operation encodes the accessed value into a cache-based
   channel.
4. After the #GP is architecturally delivered and the transient path squashed,
   recover the value via cache-timing (Flush+Reload / Prime+Probe).

## Detection

- Pure transient behavior — no reliable host log signal for the leak itself.
- Detect exploitation harnesses: tight loops generating non-canonical accesses
  (frequent #GP fault handling) paired with cache-timing probes; elevated
  `cache-misses` and fault counts in `perf`/EDR telemetry.
- Confirm the affected microarchitecture (Zen+/Zen 2) and mitigation status.

## Mitigation

- Follow AMD's guidance for CVE-2020-12965: AMD recommended existing
  Spectre-style software practices, in particular inserting an `LFENCE`
  serializing barrier after the relevant loads to prevent the transient window
  from forwarding data.
- Apply OS/microcode updates that ship the recommended serialization in
  sensitive paths.
- General transient-execution hardening (speculation barriers around
  attacker-reachable loads, masking of untrusted indices) reduces exposure.

## References

- [Transient Execution of Non-Canonical Accesses (arXiv 2108.10771)](https://arxiv.org/abs/2108.10771)
- [Paper PDF (AMD NCTE)](https://saidganim.github.io/pdfs/AMD_NCTE.pdf)
