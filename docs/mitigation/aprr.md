# APRR (Access Protection Re-mapping Register)

> Apple's custom A11+ hardware feature that indirects page-table permission bits through a per-core register, letting whole groups of pages flip permissions atomically — the basis for fast W^X enforcement of WebKit's JIT region and for the kernel's PPL.

## Mechanism

!!! note "The invariant"
    Normally a page's access permissions live directly in its page-table entry (PTE):
    the `AP[2:1]` bits plus `PXN`/`UXN` decide read/write/execute. Changing the
    effective permission of many pages therefore means walking and rewriting many PTEs
    and shooting down the TLB — slow, and global. APRR adds a layer of indirection: on
    A11 and later, the permission bits in the PTE are reinterpreted as an **index** into
    a CPU register (the APRR register) whose fields hold the *actual* permissions. Flip
    one field in that register and **every page mapped with that index changes
    permission at once**, atomically and **per-core**, without touching a single PTE or
    flushing the TLB. (It is conceptually close to Intel's Memory Protection Keys: a
    small register gates a class of pages.)

This buys two things Apple relies on:

- **Fast per-thread / per-core W^X for the JIT.** WebKit's JIT region can be mapped
  with permissive PTEs, but APRR keeps it effectively `r-x`; a short, hardened *unlock*
  routine flips the APRR field for the JIT index to writable only while emitting code,
  then flips it back to executable — so the region is never simultaneously W and X from
  the thread's view.
- **A cheap toggle for PPL.** On A12+, Apple's Page Protection Layer (the software
  layer that monopolizes page-table writes) uses APRR-style remapping to make the page
  tables writable only inside PPL code and read-only everywhere else.

!!! warning "APRR is not a security boundary by itself"
    APRR is configurable from the same privilege level it is meant to constrain, so on
    its own it provides no boundary. Its security comes from being combined with KTRR
    (which makes the relevant code/registers immutable after lock) and from PPL gating
    who may change it. KTRR is the backstop: regardless of APRR register state, a page
    can never be made both writable and executable for EL1.

## Walkthrough

APRR is accessed through Apple-specific system registers (the `s3_*` IMPLEMENTATION
DEFINED encodings); there is one mapping register for EL0 and one for EL1, plus mask
registers used for the JIT toggle. The remapping index is built from the PTE bits:

```
index = function(AP[2:1], PXN, UXN)        // 4-bit index per page
perm  = APRRx_EL1[ index ]                  // 4-bit field -> effective r/w/x
```

The JIT lifecycle in WebKit, conceptually:

```c
// pseudo: emit machine code into the JIT region under W^X
jit_unlock();           // flip APRR field for JIT index -> rw-  (this core only)
memcpy(jit_ptr, code, len);
jit_lock();             // flip APRR field back            -> r-x
// the region is r-x again before it is ever executed
```

The unlock/lock helpers are deliberately tiny and hardened — the register value being
written is reloaded from a fixed source and compared, so an attacker can't redirect
control flow into the middle of the sequence to leave the region writable.

??? example "Reading an APRR register from a kernel debug context"
    With an EL1 debug primitive you can sample the live mapping register and watch it
    change across a JIT operation:

    ```
    // illustrative — Apple IMPLEMENTATION DEFINED encoding
    mrs  x0, s3_6_c15_c1_5      // read APRR mapping register
    // ... observe the JIT-index field toggle rw- <-> r-x around code emission
    ```

    The exact encodings and field layouts are device/SoC-specific; the observable
    invariant is that the *PTE bits stay constant* while the *effective permission*
    changes — proof the permission lives in the register, not the page table.

## Detection

- A JIT region whose PTEs never change yet whose effective permission flips between
  emit and execute is the fingerprint of APRR-based W^X (vs. classic per-PTE remap).
- On A12+, page-table pages being writable only inside PPL trampolines indicates the
  APRR/PPL coupling.

## Mitigation

APRR strengthens W^X but is only as strong as the code allowed to write its registers.
Public research (Project Zero's JITSploitation series, Siguza's APRR notes) shows that
the meaningful attacks target the *unlock routine* or the surrounding control flow
rather than the register semantics. APRR is therefore deployed alongside `pac` /
`pointer-authentication` (to harden the control flow that reaches the toggle), KTRR /
`amcc-rorgn` (immutable kernel text), and PPL.

## References

- [APRR — Siguza's Blog](https://blog.siguza.net/APRR/)
- [A survey of recent iOS kernel exploits — Project Zero](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [JITSploitation III: Subverting Control Flow — Project Zero](https://googleprojectzero.blogspot.com/2020/09/jitsploitation-three.html)
