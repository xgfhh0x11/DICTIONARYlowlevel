# StackRot expand_downwards UAF (CVE-2023-3269)

> Stack expansion replaces a maple-tree node under only the mmap *read* lock, leaving RCU readers with a dangling reference to a freed VMA node — a use-after-free-by-RCU usable for local privilege escalation on Linux 6.1–6.4.

## Mechanism

!!! note
    In Linux 6.1 the per-process VMA index was migrated from the red-black tree
    to the **maple tree**. The maple tree is an RCU-safe B-tree: writers are
    expected to hold the mmap *write* lock, while lockless readers may walk it
    under RCU. The StackRot invariant that breaks is that **a node-replacing
    write must be serialized against readers by the write lock**. Stack growth
    (`expand_downwards()` / `expand_stack()`) mutated a VMA's start address —
    and could collapse the gap between two VMAs, forcing the maple tree to
    *replace* (not update-in-place) a node — while the caller held only the
    **read** lock. The old node is handed to `ma_free_rcu()` and freed after a
    grace period, but a concurrent reader that obtained a pointer to that node
    under the read lock (outside any RCU critical section) can dereference it
    after it is freed: a use-after-free-by-RCU (UAFBR).

The boundary crossed is memory safety of kernel heap state reachable by an
unprivileged process: almost every kernel config builds with a growable stack,
so the bug is broadly reachable with minimal capabilities.

## Walkthrough

High-level, drawn from the public StackRot advisory and the upstream fix:

1. A growable (typically `MAP_GROWSDOWN`/main) stack VMA sits adjacent to
   another VMA with a gap between them.
2. One thread faults below the stack, driving `expand_downwards()`. When the
   new lower bound erases the inter-VMA gap, the write path
   (`mas_wr_modify → mas_wr_node_store → mas_replace`) allocates a fresh node
   and queues the old node for `ma_free_rcu()`.
3. A second thread concurrently walks the VMA tree (e.g. via a path that calls
   `find_vma_prev()` → `mas_walk()`) holding only the read lock, caching a
   pointer into the about-to-be-freed node.
4. After the RCU grace period frees the old node, step 3's stale pointer is a
   dangling reference. Reclaiming that slab object with attacker-controlled
   data turns the UAFBR into a corrupted VMA / kernel object.

!!! warning
    The original disclosure deliberately withheld a weaponized exploit. UAFBR
    bugs were previously assumed impractical; StackRot is notable as the first
    public demonstration that they are exploitable, but the chain from the
    dangling node to a usable read/write primitive is non-trivial and is not
    reproduced here.

## Detection

- Kernel logs / crash telemetry: KASAN "use-after-free" reports referencing
  maple-tree functions (`mas_*`, `mt_*`) or VMA walk paths; oopses during
  `expand_downwards`/`find_vma_prev` on a busy multithreaded process.
- Anomalous local processes that aggressively fault stack memory while a
  sibling thread iterates `/proc/self/maps`-style VMA walks in a tight race
  loop — a heap-grooming + race pattern.
- EDR: unprivileged process crashing the kernel (panic/soft-lockup) followed by
  a privilege change of a child process is a strong post-exploitation signal.
- Running on the affected window (6.1–6.4) without the July 2023 stable fix is
  itself an exposure indicator for fleet scanning.

## Mitigation

- **Patch**: fixed in 6.5 and backported to stable 6.1.37, 6.3.11, 6.4.1
  (early July 2023). The fix reworks stack expansion to take the write lock /
  avoid lockless node replacement on the growth path. Update the kernel.
- Where patching lags, reduce local attack surface: restrict untrusted local
  code execution and containerize.
- Defense-in-depth allocator hardening (`SLAB_FREELIST_RANDOM`,
  `init_on_free`, KASAN in test fleets) raises exploitation cost for UAF-class
  bugs generally; see [slab-freelist-randomization](../mitigation/slab-freelist-randomization.md).

## References

- [StackRot disclosure (lrh2000/StackRot, GitHub)](https://github.com/lrh2000/StackRot)
- [oss-security: StackRot (CVE-2023-3269)](https://www.openwall.com/lists/oss-security/2023/07/05/1)
- [BleepingComputer: New StackRot Linux kernel flaw allows privilege escalation](https://www.bleepingcomputer.com/news/security/new-stackrot-linux-kernel-flaw-allows-privilege-escalation/)
