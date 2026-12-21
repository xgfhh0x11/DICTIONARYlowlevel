# Recovering Information on the CVA6 RISC-V CPU via a Baremetal Micro-Architectural Covert Channel

> A Prime+Probe covert/side channel built directly on the L1 data cache of the open-source CVA6 (Ariane) RISC-V core, demonstrated baremetal to recover information from an AES-128 implementation.

## Mechanism

!!! note "Why the boundary breaks"
    The work studies the open-source ETH Zurich / University of Bologna **CVA6**
    (formerly Ariane) RISC-V core — a 6-stage, single-issue, in-order application
    processor. The root cause of the channel is the same invariant that breaks in
    all cache attacks: **competitive access to a shared, limited microarchitectural
    resource**, here the L1 **data cache**, which is *set-associative*. Because two
    contexts that map to the same cache set evict one another's lines, the *presence
    or absence* of an attacker line after the victim runs encodes which sets the
    victim touched — and on table-based AES that maps back to key-dependent indices.

    In the default CVA6 configuration the data cache is **32 KB, 8-way set
    associative, 256 sets, 16-byte lines**, **write-through / no-write-allocate**,
    with a **LFSR-based (pseudo-random) replacement** policy. The physical-address
    decomposition (offset / index / tag) is what lets an attacker craft an eviction
    set that targets specific sets. The pseudo-random replacement and small line
    size add noise, so a central contribution is **noise reduction** to make the
    channel reliable in a realistic extraction scenario.

    Doing this **baremetal** (no OS, in RTL/cycle-accurate simulation) is the point:
    it isolates the pure microarchitectural behavior from OS scheduling noise and
    gives ground-truth visibility into the leak — exactly the altitude a defender
    needs to reason about which RISC-V cache configurations are exploitable.

## Walkthrough

The public writeups (and the related Wistoff Prime+Probe replication on CVA6)
describe the standard [Prime+Probe](prime-probe.md) primitive applied to CVA6:

1. **Prime:** the attacker fills target cache sets with its own lines using an
   eviction set derived from the 256-set / 8-way / 16-byte-line geometry.
2. **Victim runs:** an AES-128 encryption executes; its T-table / S-box lookups
   evict attacker lines from sets that depend on key and plaintext bytes.
3. **Probe:** the attacker re-accesses its lines and times each; **slow (missed)
   sets reveal which sets the victim touched**, leaking key-dependent index bits.
4. **Noise reduction + averaging** over many encryptions overcomes the LFSR
   replacement noise to recover AES-128 key material.

```c
// Conceptual Prime+Probe on CVA6 L1D (baremetal, not a turnkey exploit)
prime(eviction_set);          // fill targeted sets (256 sets, 8 ways)
aes128_encrypt(plaintext);    // victim: key/plaintext-dependent table lookups
for (s in sets)               // probe: time re-access of each set
    if (slow(s)) record(s);   // victim evicted us here -> key-dependent index
// aggregate across many runs -> recover key bits
```

??? example "Channel behavior (conceptual)"
    ```text
    set 0x4e : evicted (slow)  -> victim accessed
    set 0x4f : intact (fast)   -> victim did not access
    averaged over N traces -> AES-128 key bytes
    ```

!!! warning
    The result generalizes a finding long known on Intel/ARM to an **open
    RISC-V** core: a conventional set-associative L1D without partitioning leaks,
    regardless of ISA. It informs secure-by-design choices for RISC-V SoCs.

## Detection

- On real silicon/SoC deployments, watch for processes performing **rhythmic
  eviction-then-time loops** over carefully strided buffers (the generic
  Prime+Probe signature) — high L1D miss rates with regular cadence via the
  RISC-V hardware performance monitor (`hpmcounter`) where available.
- Anomalous correlation between a low-trust task's cache behavior and a
  crypto task's activity windows.
- In simulation/bring-up, RTL or model-based cache-event traces directly expose
  the eviction pattern, which is how the channel was characterized.

## Mitigation

- **Cache partitioning / coloring** or way-locking so untrusted code cannot share
  sets with secret-dependent accesses.
- **Constant-time / table-free crypto** (e.g. bitsliced or hardware AES) removes
  the secret-dependent memory access that the channel observes.
- Microarchitectural hardening: randomized/encrypted cache indexing, or scrubbing
  on context switch; the open CVA6 RTL makes such defenses experimentally testable.
- Avoid co-residency of untrusted and sensitive workloads on a shared L1.

## References

- [Recovering Information on the CVA6 RISC-V CPU with a Baremetal Micro-Architectural Covert Channel (IEEE Xplore)](https://ieeexplore.ieee.org/document/9897297/)
- [HAL open archive — Recovering information on a RISC-V CPU with a baremetal micro-architectural covert channel](https://hal.science/hal-04056722)
- [CVA6's Data cache: Structure and Behavior (arXiv:2202.03749)](https://arxiv.org/abs/2202.03749)
