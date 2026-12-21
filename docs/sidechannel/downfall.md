# Downfall (Gather Data Sampling, CVE-2022-40982)

> Abuse the `gather` instruction's reuse of an internal vector buffer to sample data left behind by other contexts on the same physical core.

## Mechanism

!!! note "Why it works"
    On affected Intel cores (roughly Skylake through Tiger Lake, 6th–11th
    generation), the SIMD `gather` instruction — which loads scattered elements
    into a vector register in a single op — is optimized with an internal
    **temporal buffer** shared across the core. Under certain conditions the CPU
    **transiently forwards stale data** from that buffer to dependent
    instructions before the gather is architecturally resolved.

    The leak/transmit/decode invariant:

    - **Leak:** a malicious `gather` transiently obtains data belonging to a
      different security context (another process, kernel, SGX enclave, or a
      sibling SMT thread) that recently passed through the same SIMD register
      file / fill buffer path — *Gather Data Sampling (GDS)*.
    - **Transmit:** the transiently read byte is used to index a probe array,
      encoding the secret into the cache state.
    - **Decode:** the attacker recovers the secret with a cache-timing channel
      such as [Flush+Reload](flush-reload.md).

    A second variant, *Gather Value Injection (GVI)*, combines GDS with
    load-value-injection-style forwarding. Because the leak is *sampling-based*
    (you cannot address a specific location, only observe whatever transits the
    buffer), an attacker replays the gather many times to reassemble a target.

## Walkthrough

The attacker repeatedly issues `gather` and observes transient forwarding into a
Flush+Reload oracle. Conceptually:

```c
// Conceptual GDS loop (transient, requires affected microcode/CPU).
// Real PoC: https://github.com/flowyroll/downfall
flush(probe_array);                 // clear the covert-channel buffer
__m512i v = _mm512_i32gather_epi32(idx, base, 1);   // gather: leaks stale lane
leak = transient_extract_byte(v);   // a transiently-forwarded stale byte
(void)probe_array[leak * 4096];     // encode leaked byte into cache state
// time each line of probe_array -> fastest line index == leaked byte
```

Averaging over many gather repetitions on a co-resident victim (e.g. an AES or
key-handling thread on the sibling logical core) recovers register-resident
secrets such as AES round keys.

??? example "Expected oracle output (conceptual)"
    ```text
    byte 0x41  hits=982   <- recovered 'A'
    byte 0x00  hits=12
    ...
    leak rate ~ hundreds of B/s after averaging
    ```

!!! warning
    Downfall crosses the SMT boundary and SGX boundary; co-tenancy on a shared
    physical core is the threat model that matters in cloud environments.

## Mitigation

- Intel released a **microcode update** (`GDS_MITG`) that blocks transient
  forwarding of gather results, locking the gather data path. Overhead can be
  significant (reported up to ~50%) for gather-heavy workloads.
- Disabling SMT removes the cross-thread variant but not all paths.

## References

- [Downfall: official site / CVE-2022-40982](https://downfallattack.com/)
- [Intel advisory INTEL-SA-00828 — Gather Data Sampling](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00828.html)
