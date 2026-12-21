# Nested hypercall pairing

> An L1->L0 hypercall by which a guest hypervisor asks the real host to **co-schedule** two of its threads together onto the two SMT contexts of one physical core — used to accelerate nested virtualization (the SVt technique) by keeping an L2 vCPU and its emulation helper hardware-adjacent.

## Mechanism

!!! note
    Nested virtualization is slow partly because L2 exits bounce through L0 and L1
    emulation, and because L0's scheduler is unaware of the L1/L2 relationship. The
    **SVt (Secure Virtualized Threads)** approach uses SMT: it runs two cooperating
    threads on the two hardware contexts of a single physical core so that L2
    execution and the work that services its exits stay on the same core, sharing
    caches and TLBs.

    The host scheduler does not know which two threads belong together, so L1
    **"pairs" them by issuing a hypercall to L0**. That hypercall is the coordination
    primitive: it tells L0 "schedule these two contexts together on one core, and
    whenever an L2 vCPU migrates to a new physical CPU, move both as a unit." The
    invariant being exploited is *locality*: by pairing, the cross-layer transition
    cost (cache/TLB thrash, lost cycles from independent L0 and L1 scheduling) is
    minimized. Like any guest-reachable hypercall it is also **attack surface** — L0
    must validate the pairing request (which contexts, ownership) before acting.

## Walkthrough

Public reference: "Using SMT to Accelerate Nested Virtualization" (SVt, ISCA 2019).
Conceptual flow:

1. L1 identifies a pair of threads to co-run (e.g. an L2 vCPU thread and its
   sibling/helper).
2. L1 issues the **pairing hypercall to L0**, naming the two contexts.
3. L0 validates ownership and schedules the pair onto the two SMT contexts of one
   physical core; on rescheduling an L2 vCPU, it relocates the pair together.
4. The paired threads now share core-local cache/TLB state, cutting nested-virt
   overhead.

Expected observable: reduced nested-virtualization overhead and fewer cross-core
context switches under the paired schedule versus default independent scheduling.

!!! warning
    Pairing is a performance enlightenment, not an isolation boundary. Co-residency
    on one physical core *increases* shared-microarchitecture exposure (SMT side
    channels), so the security trade-off must be considered alongside the speedup.
    L0 must reject pairing requests for contexts the caller does not own.

## Detection

- L0-side: pairing hypercalls and the resulting co-scheduling are visible to the
  host scheduler; unexpected pairing requests are anomalous.

## Mitigation

- L0 validates the pairing hypercall (ownership/scope) before honoring it.
- Where SMT side-channel exposure is unacceptable, disable pairing / SMT for
  sensitive tenants.

## References

- L. Vilanova et al., "Using SMT to Accelerate Nested Virtualization" (ISCA 2019).
  https://www.doc.ic.ac.uk/~lvilanov/publications/files/isca19_svt.pdf
