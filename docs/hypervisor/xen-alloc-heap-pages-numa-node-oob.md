# Xen alloc_heap_pages NUMA node OOB (CVE-2017-14316)

> A missing upper-bound check on a guest-influenced NUMA node argument in `alloc_heap_pages()` lets an out-of-bounds array access reach beyond the heap free-list arrays, enabling hypervisor compromise.

## Mechanism

!!! note "Bug class / invariant"
    `alloc_heap_pages()` selects a per-NUMA-node free list indexed by a `node`
    value. The code guarded only the sentinel `NUMA_NO_NODE` case but **failed to
    reject `node >= MAX_NUMNODES`**. The invariant violated is the classic array
    bounds invariant: an attacker-influenced index must be validated against the
    array's upper bound before use. With an over-range node, indexing into the
    node free-list / metadata arrays reads and operates on out-of-bounds memory,
    which can be steered toward arbitrary code execution within Xen.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-231.

1. A guest reaches a hypercall path whose memory-allocation request carries a
   NUMA node selector at or above `MAX_NUMNODES`.
2. `alloc_heap_pages()` indexes its per-node structures with the unchecked value.
3. The out-of-bounds access corrupts adjacent hypervisor data, providing a
   primitive that (under the right heap layout) leads to execution in Xen context.

## Detection

- Hypercalls requesting allocation with implausible/over-range NUMA node ids.
- Hypervisor crashes or memory-management assertions tied to a single domain.
- Host telemetry: unexpected Xen page allocator faults.

## Mitigation

- **Apply the XSA-231 patch** (all branches: 4.5–4.9 and unstable received fixes)
  which validates `node < MAX_NUMNODES`. No standalone workaround exists.
- Defense in depth: only grant memory/NUMA-affecting controls to trusted toolstack
  components.

## References

- [Xen Security Advisory XSA-231](https://xenbits.xen.org/xsa/advisory-231.html)
- [NVD: CVE-2017-14316](https://nvd.nist.gov/vuln/detail/CVE-2017-14316)
