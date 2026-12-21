# VMFUNC EPTP switching

> Intel VM function 0 (EPTP switching): in-guest, non-root code executes `VMFUNC` with EAX=0 and ECX=index to load a different EPT pointer from an EPTP-list, changing its guest-physical→host-physical view without a VM-exit — the fast primitive behind dual-view EPT stealth hooks (and a boundary the VMM must scope carefully).

## Mechanism

!!! note
    EPTP switching is VM function 0. When enabled, software in VMX non-root
    operation can run `VMFUNC` to load a new EPT pointer (EPTP), establishing a
    different EPT paging hierarchy — i.e. a different guest-physical→host-physical
    mapping ("view") — **without transferring control to the VMM**. The guest only
    sees an EPTP **index** (0-511); the VMM owns the **EPTP-list** (a 4 KB page of
    up to 512 candidate EPTPs) and the mapping from index to real EPTP. Enabling it
    requires three controls set by the VMM: "activate secondary controls"
    (primary bit 31), "enable VM functions" (secondary bit 13), and "EPTP
    switching" (VM-function-control bit 0), plus a valid `EPTP_LIST_ADDRESS`. The
    invariant: every EPTP the VMM places in the list must itself be a safe view —
    switching is unprivileged for the guest, so the guest can select *any* listed
    view at will. **Use/abuse:** defensive tooling uses two views (e.g. an
    execute-only "hook" page vs. a read/write "original" page) and `VMFUNC` to flip
    between them cheaply for stealth hooks; the same primitive, if the VMM lists an
    over-permissive view, lets guest code reach memory it should not.

Enables [EPT split](ept-split.md) and
[EPT-based stealth hooking](ept-based-stealth-hooking.md) without the exit cost of
[EPT-switch single-step](ept-switch-single-step.md).

## Walkthrough

Conceptual usage (from the Intel SDM EPTP-switching section):

VMM setup (root mode):
```
; secondary exec controls: bit 31 (activate) and bit 13 (enable VM functions)
; VM-function controls: bit 0 (EPTP switching)
; EPTP_LIST_ADDRESS -> page of EPTPs: [0]=normal view, [1]=hook view, ...
```

Guest invocation (non-root, no VM-exit):
```asm
xor   ecx, ecx
inc   ecx            ; ECX = 1  -> select EPTP list entry 1 (hook view)
xor   eax, eax       ; EAX = 0  -> EPTP switching VM function
vmfunc
; ...execute under the hook view...
xor   ecx, ecx       ; ECX = 0  -> back to entry 0 (original view)
vmfunc
```

Expected: the active EPT view changes between the two `VMFUNC`s with no exit; an
invalid EAX or out-of-range/blocked index instead faults (#UD / VM-exit) per config.

!!! warning
    Conceptual. The security of the feature is entirely in *which* EPTPs the VMM
    lists; this entry does not provide a VMM with an over-permissive view.

## Detection

- VMM side: only list minimal, intended views; log/limit EPTP-list contents.
- Convertible EPT violations / `#VE` can be used to observe view-related faults.

## Mitigation

- Never place an over-permissive EPTP (e.g. one mapping host/VMM memory) in the
  list; treat the list as guest-reachable.
- Keep VM functions disabled for guests that don't need them.
- Pair execute-only hook views with [SLAT-based W^X](slat-based-w-x-enforcement.md).

## References

- [Intel SDM Vol. 3 §25.5.5.3 — EPTP Switching (VM function 0)](https://xem.github.io/minix86/manual/intel-x86-and-64-manual-vol3/o_fe12b1e2a880e0ce-1088.html)
- [Intel SDM Vol. 3 — Convertible EPT violations / VM functions context](https://xem.github.io/minix86/manual/intel-x86-and-64-manual-vol3/o_fe12b1e2a880e0ce-1089.html)
