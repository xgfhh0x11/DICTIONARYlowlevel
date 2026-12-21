# Xen PV hypercalls (event channel / shared-memory ABI)

> The Xen paravirtual ABI: a hypercall page of transfer stubs, event channels as virtual interrupts, grant tables as shared-memory capabilities, and the shared-info page — the substrate every split PV driver and most Xen XSAs build on.

## Mechanism

!!! note
    A Xen PV (or PVH/HVM-with-PV-extensions) guest talks to the hypervisor
    through **hypercalls** invoked via a Xen-provided **hypercall page**: Xen
    writes 32-byte transfer stubs into a guest RAM page indexed by hypercall
    number, and the guest calls `hypercall_page + N*32`. The page abstracts the
    mode-specific transfer instruction (32-bit PV `INT 0x82`; 64-bit PV
    `SYSCALL`; Intel HVM `VMCALL`; AMD HVM `VMMCALL`). The communication
    substrate is shared memory: the **shared-info page** (event bitmaps + wall
    clock + per-VCPU info), **event channels** (virtual IRQs), and **grant
    tables** (capabilities to share pages cross-domain). The security invariant
    is that Xen validates every hypercall argument and every grant/pagetable
    operation before acting — most Xen XSAs are validation failures here.

## Walkthrough

From the Xen public headers and hypercall-ABI docs.

Register ABI (x86-64): hypercall index in **RAX**; arguments in **RDI, RSI, RDX,
R10, R8**; result in **RAX**. (x86-32: index in EAX; args EBX, ECX, EDX, ESI,
EDI.) Example hypercall numbers from `xen.h`:

```
__HYPERVISOR_mmu_update        = 1
__HYPERVISOR_multicall         = 13
__HYPERVISOR_grant_table_op    = 20
__HYPERVISOR_mmuext_op         = 26
__HYPERVISOR_event_channel_op  = 32
```

Event channels (`HYPERVISOR_event_channel_op`, `event_channel.h`) — "the Xen
equivalent of a hardware interrupt": a single bit of state whose 0→1 transition
on an unmasked channel raises an upcall. Sub-ops include:

```
EVTCHNOP_alloc_unbound  = 0
EVTCHNOP_bind_interdomain = 1
EVTCHNOP_bind_virq      = 2
EVTCHNOP_bind_pirq      = 3
EVTCHNOP_bind_ipi       = 4
EVTCHNOP_send           = 5
EVTCHNOP_close          = 6
EVTCHNOP_bind_vcpu      = 8
EVTCHNOP_status         = 9
```

Two ABIs exist: 2-level and FIFO (priorities 0 highest – 15 lowest).

??? example "shared_info / vcpu_info and grant entries"
    `struct shared_info` holds `vcpu_info[]`, the event bitmaps
    `evtchn_pending[]` / `evtchn_mask[]`, and wall-clock fields. Each
    `vcpu_info` has `evtchn_upcall_pending`, `evtchn_upcall_mask` (non-zero
    mask blocks upcall delivery), and `evtchn_pending_sel` (per-VCPU selector
    word for fast pending-channel scanning).

    A `grant_ref_t` indexes a domain's grant table and "acts as a capability
    which the grantee can use to perform operations on the granter's memory".
    `struct grant_entry_v1 = { flags, domid, frame }`; type via `GTF_type_mask`
    (`GTF_invalid`, `GTF_permit_access`, `GTF_accept_transfer`, `GTF_transitive`),
    with `GTF_readonly` restricting the grantee. Granting order: write `domid`,
    write `frame`, barrier, then write `flags`. Ops under
    `HYPERVISOR_grant_table_op`: `GNTTABOP_map_grant_ref` (returns a
    `grant_handle_t`), `GNTTABOP_unmap_grant_ref`, `GNTTABOP_setup_table`,
    `GNTTABOP_copy`, `GNTTABOP_transfer`.

Split PV drivers use this: front/back ends share a ring buffer via grants and
signal via event channels.

## Detection

- Grant references are capabilities; stale/over-broad grants and read-only→
  writable transitions are recurring XSA themes — audit unusual grant-map/unmap
  and pagetable-update patterns (see
  [Xen Ouroboros hypercall vulnerabilities](xen-ouroboros-hypercall-vulnerabilities.md)).

## Mitigation

- Not a vulnerability; the hardening posture is rigorous hypercall-argument and
  grant/pagetable validation in the hypervisor, and minimizing PV exposure for
  untrusted guests (prefer PVH/HVM).

## References

- "Hypercall ABI" (Xen documentation),
  <https://xenbits.xen.org/docs/unstable/guest-guide/x86/hypercall-abi.html>
- Xen public header `event_channel.h`,
  <https://xenbits.xen.org/docs/4.18-testing/hypercall/x86_64/include,public,event_channel.h.html>
- Xen public header `grant_table.h`,
  <https://xenbits.xen.org/docs/4.18-testing/hypercall/x86_64/include,public,grant_table.h.html>
- Xen public header `xen.h`,
  <https://xenbits.xen.org/docs/4.18-testing/hypercall/x86_64/include,public,xen.h.html>
