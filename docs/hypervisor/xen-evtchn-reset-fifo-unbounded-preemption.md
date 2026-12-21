# Xen evtchn_reset FIFO unbounded preemption (CVE-2020-25601)

> `evtchn_reset()`/`evtchn_destroy()` lack preemption points when tearing down many FIFO event channels, letting a guest monopolize a CPU for an almost unbounded time — a system-wide DoS.

## Mechanism

!!! note "Bug class / invariant"
    Long-running hypervisor operations on guest-controlled quantities must yield
    via Xen's hypercall-continuation/preemption mechanism so they don't starve
    other domains. The FIFO event-channel teardown loops in `evtchn_reset()` and
    `evtchn_destroy()` iterate over *all* of a guest's channels **without
    preemption checkpoints**. The invariant violated is that **no single hypercall
    may consume unbounded CPU**. By creating very many channels and then resetting,
    a guest forces an extremely long non-preemptible loop, degrading the whole host.

## Walkthrough

!!! warning "Conceptual only"
    High-level reconstruction from XSA-344.

1. A guest allocates a large number of FIFO event channels.
2. It invokes `EVTCHNOP_reset` (or triggers domain destruction).
3. The teardown iterates all channels in one shot, holding the CPU and causing
   DoS for co-resident domains.

## Detection

- Guests allocating unusually large numbers of event channels then resetting.
- CPU-time spikes / scheduling starvation attributable to one domain's evtchn ops.
- Watchdog warnings about long-running hypercalls.

## Mitigation

- **Apply the XSA-344 patch** (Xen 4.10–4.14/unstable) which adds preemption
  checkpoints to the teardown loops.
- Configuration: cap channels per guest (e.g. `max_event_channels=256`).

## References

- [Xen Security Advisory XSA-344](https://xenbits.xen.org/xsa/advisory-344.html)
- [NVD: CVE-2020-25601](https://nvd.nist.gov/vuln/detail/CVE-2020-25601)
