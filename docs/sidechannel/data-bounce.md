# Data Bounce

> Tests whether a virtual address is valid by checking if a stored value is transiently forwarded back through the store buffer, breaking KASLR (Fallout, Canella et al.).

## Mechanism

The store buffer forwards a just-written value to a subsequent load to the same address (store-to-load forwarding). **Write Transient Forwarding (WTF)** is the flaw that this forwarding occurs *transiently* even for loads that should fault — but only when the address has a valid translation.

!!! note
    Data Bounce exploits this: store a known value to a target address, then load from it. If the address is **valid/translatable**, the stored value is forwarded and the transient load encodes it into a cache covert channel; if the address is **invalid**, no forwarding/cache effect occurs. The invariant is simply *forwarding-success ⇔ address-valid*, which maps which kernel addresses are backed and reveals the randomized kernel base.

## Walkthrough

1. **Store.** For a candidate kernel virtual address, store a marker value to it inside the transient window.
2. **Bounce.** Transiently load from the same address and use the loaded value to index an attacker-owned probe array (cache channel).
3. **Decode.** `FLUSH+RELOAD` the probe array: a hit means the value was forwarded ⇒ the address is valid.
4. **Sweep** the KASLR candidate range to locate the kernel base.

!!! note
    The refinement **Fetch+Bounce** runs Data Bounce twice: success on the first try means the translation was already in the TLB; success only on the second means a valid address whose translation had to be walked first — leaking TLB residency / page-walk state.

VUSec reports Data Bounce as the fastest, most reliable KASLR break on Linux and Windows, native and in VMs, and it still works on CPUs with in-silicon Meltdown patches.

## Detection

Same as the MDS family — heuristic detection of mass faulting-load / transient probing; no clean signal.

## Mitigation

MDS-class microcode plus buffer-clearing (`VERW`/`MD_CLEAR`) on context switch; serializing store-to-load forwarding / validating translation before forwarding. KPTI helps some kernel-leak variants but does not stop the KASLR break on otherwise-Meltdown-patched silicon.

## References

- [Fallout: Leaking Data on Meltdown-resistant CPUs](https://mdsattacks.com/files/fallout.pdf)
