# Microarchitectural Data Sampling

> The MDS umbrella (RIDL / Fallout / ZombieLoad): a family of Intel transient-execution attacks that sample stale, in-flight data from internal CPU buffers — store buffer, line-fill buffer, and load ports — rather than from the caches.

## Mechanism

!!! note "Why it works"
    Classic Meltdown/[L1TF](meltdown-p.md) leak data resident in the **L1 cache**.
    MDS leaks from a layer *below* the cache: the small **internal buffers** that
    hold data **in flight** through the pipeline. When a load faults or needs a
    microcode assist, affected Intel cores may **transiently forward whatever
    stale value currently sits in one of these buffers** to dependent instructions
    before the fault retires. The attacker doesn't choose the address — it
    **samples** whatever the buffer happens to hold, then repeats to reconstruct
    secrets.

    Three buffers give the family its leaf variants (each its own note):

    - **Store Buffer** — [MSBDS](microarchitectural-store-buffer-data-sampling.md),
      CVE-2018-12126 (the *Fallout* attack). Holds data for every pending store.
    - **Line Fill Buffer** — [MFBDS](microarchitectural-fill-buffer-data-sampling.md),
      CVE-2018-12130 (core of *RIDL* and *ZombieLoad*). Holds L1D refill data.
    - **Load Ports** — [MLPDS](microarchitectural-load-port-data-sampling.md),
      CVE-2018-12127. Holds data as it enters the core through a load port.
    - **Uncacheable memory** —
      [MDSUM](microarchitectural-data-sampling-uncacheable-memory.md),
      CVE-2019-11091: the same buffers leak even data marked uncacheable, which
      *never enters the caches at all* — see that note.

    The leak/transmit/decode pattern is identical to other transient attacks:
    transiently read a buffer byte, use it to index a probe array, then decode
    with [Flush+Reload](flush-reload.md). RIDL (VU Amsterdam, "Rogue In-Flight
    Data Load") and ZombieLoad (TU Graz) are the public attack names; Intel
    tracks the cluster as **INTEL-SA-00233**.

## Walkthrough

The structure mirrors RIDL/ZombieLoad: a faulting/asserting load samples a buffer
and the value is exfiltrated through a cache covert channel.

??? example "Transient buffer-sampling skeleton (conceptual)"
    ```c
    // probe[256 * 4096] flushed beforehand
    flush(probe);
    TRANSIENT {                          // faulting / assisting load
        uint8_t v = *faulting_ptr;       // forwards a STALE in-flight buffer byte
        (void)probe[v * 4096];           // encode into cache
    }
    // decode: time each probe[i*4096]; the fast line reveals the sampled byte
    uint8_t leaked = reload_index(probe);
    ```

    Because the value is *sampled* (not addressed), real attacks repeat many times
    and filter/align the stream — e.g. ZombieLoad reconstructs strings flowing
    through the fill buffer across the SMT sibling, the user/kernel boundary, VMs,
    and out of SGX enclaves.

## Detection

```console
$ cat /sys/devices/system/cpu/vulnerabilities/mds
Mitigation: Clear CPU buffers; SMT vulnerable
```

Values include `Not affected`, `Vulnerable`,
`Vulnerable: Clear CPU buffers attempted, no microcode`, or
`Mitigation: Clear CPU buffers` with SMT state appended. The "no microcode" case
means the kernel issues `VERW` but the CPU lacks the `MD_CLEAR` semantics that
make it actually overwrite buffers.

## Mitigation

- **Buffer overwrite via `VERW` / `MD_CLEAR`:** updated microcode repurposes the
  `VERW` instruction so it **clears the affected CPU buffers**. The kernel runs it
  **on return to user space and on VM entry**, so no stale secret survives across
  a trust boundary.
- **SMT considerations:** all MDS variants *except MSBDS* can be exploited across
  hyperthreads, so buffer clearing alone does not close the sibling-thread window
  while both threads run. The `mds=` kernel parameter selects `full` (default:
  clear buffers, no auto-SMT change), `full,nosmt` (also disable SMT for complete
  protection), or `off`.
- Disabling SMT (`nosmt`) is the conservative choice for cross-thread MDS.

## References

- [RIDL and Fallout: MDS attacks (mdsattacks.com)](https://mdsattacks.com/)
- [ZombieLoad attack site](https://zombieloadattack.com/)
- [Intel MDS advisory (INTEL-SA-00233)](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00233.html)
- [Linux kernel admin-guide: MDS](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/mds.html)
