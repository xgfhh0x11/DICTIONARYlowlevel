# Intel Cache Allocation Technology

> Intel RDT feature that partitions shared LLC (and L2) capacity per Class of Service via capacity bitmasks, used defensively to isolate a victim's cache footprint and blunt contention- and eviction-based side channels.

## Mechanism

!!! note "Why it works"
    Many cross-core attacks (Prime+Probe, eviction-set side channels, cache
    contention covert channels) rely on attacker and victim **sharing the same
    last-level cache sets**: the attacker evicts victim lines and times the
    refill. Cache Allocation Technology (CAT) attacks the shared-resource
    assumption by letting software hand each workload a restricted slice of cache
    ways, so an attacker's accesses can be confined to ways that do not overlap
    the victim's.

    - CAT assigns every logical CPU / thread a **Class of Service (CLOS / COS)**
      through the `IA32_PQR_ASSOC` MSR (the OS rewrites the CLOS field on context
      switch).
    - Each CLOS has a **capacity bitmask (CBM)** held in a block of MSRs —
      `IA32_L3_MASK_n` for CLOS *n* on L3 (and an L2 analogue). A set bit means
      "this CLOS may allocate into that portion (way) of the cache."
    - Intel hardware requires the CBM to be a **single contiguous run of 1s**:
      `0x3`, `0x6`, `0xC` are legal; `0x5`, `0x9`, `0xA` are not. Two CLOS with
      **non-overlapping** masks get isolated cache; overlapping masks share.
    - Code/Data Prioritization (CDP) optionally splits a CLOS into separate code
      (`L3CODE`) and data (`L3DATA`) masks.

    Defensive invariant: *if the victim and the potential attacker run in CLOS
    with disjoint CBMs, the attacker cannot install eviction sets in the victim's
    cache ways* — removing the shared-state primitive that contention and
    Prime+Probe channels need. (CAT only controls *allocation*, so it is a
    coarse, capacity-level isolation, not a guarantee against every channel.)

## Walkthrough

**1. Mount the Linux resctrl interface** (kernel ≥ 4.10 exposes L3/L2 CAT here):

```text
# mount -t resctrl resctrl /sys/fs/resctrl
# optional: -o cdp (L3 code/data split), -o cdpl2 (L2 split)
```

**2. Read the hardware limits** for L3:

```text
# cat /sys/fs/resctrl/info/L3/cbm_mask
7ff
# cat /sys/fs/resctrl/info/L3/min_cbm_bits
1
# cat /sys/fs/resctrl/info/L3/num_closids
16
# cat /sys/fs/resctrl/info/L3/shareable_bits
7ff
```

**3. Create two isolated control groups** and give them *disjoint* contiguous
masks (here an 11-way L3 on socket 0 split into low and high ways):

```text
# mkdir /sys/fs/resctrl/victim /sys/fs/resctrl/untrusted
# echo "L3:0=00f" > /sys/fs/resctrl/victim/schemata       # ways 0-3
# echo "L3:0=7c0" > /sys/fs/resctrl/untrusted/schemata    # ways 6-10
```

`0x00f` and `0x7c0` share no set bits, so the two groups allocate into different
LLC ways. (Both masks are contiguous runs of 1s, satisfying the hardware rule.)

**4. Bind tasks (and/or CPUs) to each group:**

```text
# echo $VICTIM_PID    > /sys/fs/resctrl/victim/tasks
# echo $UNTRUSTED_PID > /sys/fs/resctrl/untrusted/tasks
# echo 2-3            > /sys/fs/resctrl/untrusted/cpus_list
```

The kernel programs `IA32_PQR_ASSOC` for those threads/CPUs; from now on the
untrusted task can only evict lines in ways 6-10, which the victim never uses.

!!! warning "Coarse, way-granular, and not a full side-channel fix"
    CAT isolates at **way granularity** and only governs *allocation* — shared
    lines already present, inclusive-cache back-invalidations, prefetchers,
    Flush+Reload on shared read-only pages, and channels outside the LLC are not
    addressed. Way partitioning also reduces effective cache for each group, a
    performance trade-off. Treat CAT as defense-in-depth that removes the
    *contention/eviction* primitive, not as a complete mitigation.

## Detection

Cache-partitioning misconfiguration or tampering is observable through resctrl:
a group's `schemata` and the per-CLOS `IA32_L3_MASK_n` values define the active
partition; an unexpectedly broad or overlapping CBM (or a task moved back into the
default CLOS 0) signals lost isolation. Monitoring groups (`mon_data`) expose
`llc_occupancy`, revealing whether a workload's footprint stays within its ways.

## References

- The Linux Kernel. *User Interface for Resource Control feature (resctrl).* —
  <https://www.kernel.org/doc/Documentation/x86/resctrl.rst>
- Intel. *Usage Models for Cache Allocation Technology in the Intel Xeon
  Processor E5 v4 Family.* —
  <https://www.intel.com/content/www/us/en/developer/articles/technical/cache-allocation-technology-usage-models.html>
- LWN.net. *Intel Cache Allocation Technology.* —
  <https://lwn.net/Articles/703657/>
