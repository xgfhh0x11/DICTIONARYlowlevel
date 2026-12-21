# Microarchitectural Fill Buffer Data Sampling

> MFBDS (CVE-2018-12130): the Line Fill Buffer (LFB) leak at the core of RIDL and ZombieLoad — a faulting/asserting load transiently forwards stale data passing through the fill buffer.

## Mechanism

The Line Fill Buffer (LFB) is the small structure that holds memory data **in flight** between the L1 data cache and the rest of the memory hierarchy: it tracks outstanding L1D misses, refills, and non-temporal/uncacheable transfers. MFBDS is the [MDS](microarchitectural-data-sampling.md) leaf that samples this buffer. When a load faults or needs a microcode assist, affected Intel cores may transiently forward whatever stale value currently sits in an LFB entry to dependent instructions before the architectural fault retires.

!!! note "Why it works"
    The attacker does **not** choose the address — MFBDS *samples* whatever the
    LFB happens to hold. Because the LFB is shared across the pipeline (and
    between SMT siblings), the leaked bytes can belong to **another hyperthread,
    the kernel, another VM, or an SGX enclave**. This is precisely the buffer that
    makes RIDL ("Rogue In-Flight Data Load", VU Amsterdam) and ZombieLoad
    (TU Graz) so powerful: a single faulting load, repeated and aligned, can
    reconstruct secrets such as keys or strings flowing through L1D refills —
    without ever knowing where in memory they live.

## Walkthrough

The leak/transmit/decode pattern is identical to other transient attacks: a faulting load samples the LFB, and the value is exfiltrated through a [Flush+Reload](flush-reload.md) cache covert channel.

1. **Open a transient window.** Issue a load that faults (e.g. a non-present or supervisor page) or that triggers a microcode assist; the fault is suppressed long enough by speculation.
2. **Sample the LFB.** During the window the core forwards a *stale in-flight* byte from a fill-buffer entry rather than the real (faulting) value.
3. **Encode.** Use the sampled byte to index a flushed probe array, caching one line.
4. **Decode.** After the window collapses, time each probe line with `rdtscp`; the fast line reveals the sampled byte.
5. **Repeat & align.** Because the value is sampled, real attacks loop many times and filter the stream (ZombieLoad reconstructs strings flowing through the fill buffer across the SMT sibling, the user/kernel boundary, VMs, and out of SGX).

??? example "Transient fill-buffer sampling skeleton (conceptual)"
    ```c
    // probe[256 * 4096] flushed beforehand
    flush(probe);
    TRANSIENT {                          // faulting / assisting load
        uint8_t v = *faulting_ptr;       // forwards a STALE LFB byte, not *faulting_ptr
        (void)probe[v * 4096];           // encode into cache
    }
    // decode: time each probe[i*4096]; the fast line reveals the sampled byte
    uint8_t leaked = reload_index(probe);
    ```

## Detection

```console
$ cat /sys/devices/system/cpu/vulnerabilities/mds
Mitigation: Clear CPU buffers; SMT vulnerable
```

MFBDS has no dedicated sysfs file — it is reported under the shared `mds` node (and, for the TSX path, under `tsx_async_abort`). Values include `Not affected`, `Vulnerable`, `Vulnerable: Clear CPU buffers attempted, no microcode`, or `Mitigation: Clear CPU buffers` with an SMT suffix.

## Mitigation

- **Buffer overwrite via `VERW` / `MD_CLEAR`:** updated microcode repurposes the `VERW` instruction so it **overwrites the affected CPU buffers** (including the LFB). The kernel runs it **on return to user space and on VM entry**, so no stale fill-buffer secret survives across a trust boundary.
- **SMT considerations:** unlike MSBDS, MFBDS **can be exploited across hyperthreads** — the LFB is shared by SMT siblings, so buffer clearing alone does not close the cross-thread window while both threads run. `mds=full,nosmt` (or disabling SMT in BIOS) is the conservative choice for high-assurance hosts.
- Microcode without the `MD_CLEAR` bit makes `VERW` a no-op for buffer clearing; the kernel then reports the "no microcode" state.

## References

- [RIDL: Rogue In-Flight Data Load (mdsattacks.com)](https://mdsattacks.com/)
- [ZombieLoad attack site](https://zombieloadattack.com/)
- [Linux kernel admin-guide: MDS (CVE-2018-12130, MFBDS)](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/mds.html)
