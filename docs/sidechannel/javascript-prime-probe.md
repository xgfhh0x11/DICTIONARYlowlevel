# JavaScript Prime+Probe

> Running a last-level-cache Prime+Probe side channel entirely from sandboxed JavaScript in a web browser, with no native code and no knowledge of physical addresses.

## Mechanism
!!! note "Why it works"
    Prime+Probe does not need to share memory with the victim — it only needs to contend for the same cache sets. The last-level cache (LLC) is physically indexed and shared across all cores, so any code touching memory that maps to a given set competes for that set's lines. JavaScript cannot see physical addresses or issue `clflush`, but it does not have to: a large typed array (e.g. an `ArrayBuffer`) is backed by a contiguous span of physical pages, and the low bits of the virtual address that select the cache set are preserved within a page. By walking the array at the right stride, JS can assemble an *eviction set* — a group of addresses that collectively fill one cache set — and then time its own accesses. If a victim (another process, user, or VM on the same host) touches memory mapping to that set between the prime and the probe, it evicts one of the attacker's lines, and the slow re-access on probe reveals the activity. The only hard requirement is a timer precise enough to distinguish an LLC hit from a DRAM miss.

## Walkthrough
The attack proceeds in three conceptual stages: timer, eviction-set construction, and the prime/probe loop.

1. **Obtain a high-resolution timer.** The original work used `performance.now()`, which at the time exposed sub-microsecond resolution. After this paper, browsers coarsened `performance.now()` and added jitter; researchers (and Google's leaky.page) reconstructed fine timers using a counting thread on a `SharedArrayBuffer`.

```javascript
// High-resolution timer via a counter incremented in a Web Worker.
// The main thread reads a shared counter as a clock proxy.
const sab = new SharedArrayBuffer(8);
const clock = new Uint32Array(sab);
// worker.js runs: while (true) counter[0]++;
function timeAccess(probe) {
  const t0 = Atomics.load(clock, 0);
  probe();                       // touch the address under test
  return Atomics.load(clock, 0) - t0;
}
```

2. **Build an LLC eviction set without physical addresses.** Allocate one large buffer, then group offsets that share the same set-index bits. Because page-offset bits are identical between virtual and physical addresses, addresses spaced by the LLC *way size* land in the same set.

```javascript
const buf = new Uint8Array(LLC_SIZE * 2);   // larger than the LLC
// Collect addresses one set-stride apart until accessing them all
// reliably evicts a target line (test-and-grow the candidate set).
```

3. **Prime, yield, probe.** Read every line of the eviction set (prime), let the victim run, then re-read and time. A slow probe means the set was evicted.

```javascript
prime(evictionSet);            // fill the target set with our lines
busyWaitOrYield();             // give the victim time to run
const t = timeAccess(() => probe(evictionSet));
record(t > THRESHOLD ? "victim-active" : "idle");
```

??? example "Illustrative output of a per-set occupancy trace"
    ```
    set 1492  probe=58   idle
    set 1492  probe=61   idle
    set 1492  probe=240  victim-active   <- eviction observed
    set 1492  probe=233  victim-active
    set 1492  probe=57   idle
    ```
    Oren et al. used such traces to build a system-wide activity logger that inferred mouse movement and network activity from cache occupancy patterns.

!!! warning "Caveats"
    The technique infers *activity and occupancy*, not arbitrary secrets by itself; recovering specific data requires a victim with a known, cache-observable memory-access pattern. Modern browsers have removed or degraded the timing primitives this attack relied on — see Mitigation.

## Detection
- Watch for pages that spin up worker threads doing tight counting loops on a `SharedArrayBuffer` (a hallmark of timer reconstruction).
- Hardware performance counters (LLC misses, cache references) on the host show anomalous, structured eviction patterns; HPC-based detectors have been proposed for cache attacks generally.
- Browser telemetry: sustained high CPU on a backgrounded tab combined with large `ArrayBuffer` allocations sized near the LLC is a soft signal.

## Mitigation
- **Remove the timer.** Browsers coarsened `performance.now()` resolution and added jitter, and gated `SharedArrayBuffer` (the basis of counting-thread timers) behind cross-origin isolation (COOP + COEP).
- **Site Isolation** puts cross-site documents in separate processes, reducing what a malicious page shares with sensitive content, and is the core mitigation Google deployed alongside the leaky.page Spectre PoC.
- Server operators can send `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` to opt into isolation and reduce exposure of their data to such pages.
- Hardware/OS cache partitioning (e.g. Intel CAT) limits cross-domain eviction but is not generally available to browser sandboxes.

## References
- [Oren, Kemerlis, Sethumadhavan, Keromytis — "The Spy in the Sandbox: Practical Cache Attacks in JavaScript and their Implications" (CCS 2015), arXiv:1502.07373](https://arxiv.org/abs/1502.07373)
- [Google — leaky.page Spectre proof-of-concept](https://leaky.page/)
- See also [Prime+Probe](prime-probe.md), [cache eviction set construction](../arch/cache-eviction-set-construction.md), and [Spectre](spectre.md).
