# Meltdown-RW

> Meltdown variant 1.2 (Kiriansky & Waldspurger, "Speculative Buffer Overflows"): transiently bypass the page-table read-only (R/W) bit, allowing a speculative *store* to read-only memory before the #PF retires — used to corrupt code pointers and breach software sandboxes that trust hardware read-only enforcement.

## Mechanism

!!! note "Why it works"
    Page-table entries carry a **read/write (R/W) permission bit**; a store to a
    read-only page architecturally raises a **page fault (#PF)**. Meltdown-RW is
    the read-only-bypass leaf of the Canella et al. taxonomy (the authors of
    *Speculative Buffer Overflows* originally named it **Spectre variant 1.2**,
    but it is **Meltdown-type**, not Spectre — the leak comes from delayed
    exception handling, not branch mistraining).

    The invariant: **the #PF for the R/W-bit violation is handled lazily**. On
    CPUs that do not enforce the read-only protection early in the pipeline, a
    speculative store to read-only memory **commits transiently** — it updates
    microarchitectural state and feeds dependent loads — before the #PF retires
    and squashes the architectural write. As Kiriansky & Waldspurger put it:
    *"speculative stores can overwrite read-only data and code pointers to breach
    sandboxes."*

Unlike confidentiality-focused Meltdown leaks, the primary danger of Meltdown-RW
is **integrity within the transient window**. By transiently writing past the
read-only bit, an attacker can speculatively overwrite return addresses, code
pointers, vtables, or other control data, then steer the *transient* control
flow — bypassing software sandboxes (e.g. language-level or JIT sandboxes) that
rely on hardware-enforced read-only memory as a security boundary. It is the
write-side counterpart to **Spectre 1.1**, which uses speculative *out-of-bounds*
stores to create speculative buffer overflows.

## Walkthrough

```c
// Conceptual Meltdown-RW / variant 1.2. Real PoC: Kiriansky & Waldspurger,
// "Speculative Buffer Overflows" (arXiv:1807.03757).
// 'ro_ptr' points at read-only memory (R/W bit clear). The store would raise #PF.
// Inside the transient window the write is forwarded to dependent transient reads,
// e.g. a hijacked code/return pointer used for further transient gadget execution.
*ro_ptr = attacker_value;        // transient store; #PF pending, not yet retired
foo();                            // transient control flow now follows the planted pointer
```

1. **Aim a speculative store at read-only memory** (a code pointer / return
   address on a read-only page) so the R/W-bit check would raise #PF.
2. **Transiently overwrite** the target before the fault retires.
3. **Chain it:** the planted value redirects subsequent *transient* execution
   (e.g. to a gadget), enabling sandbox escape / further transient-execution
   primitives — defeating defenses that assume read-only memory is immutable.

??? example "Classification / disclosure facts"
    ```text
    Taxonomy leaf : Meltdown-RW  (read-only bypass; #PF, R/W-bit violation)
    Original name : Spectre variant 1.2  (mis-named; actually Meltdown-type)
    Authors       : Kiriansky & Waldspurger, "Speculative Buffer Overflows" (2018)
    Sibling       : Spectre 1.1 — speculative-store buffer overflow (OOB writes)
    Effect        : transient write to read-only pages -> overwrite code/return
                    pointers -> breach sandboxes relying on HW read-only enforcement.
    ```

## Detection

No architectural trace — the transient write never commits. Mitigation is
defensive coding, not runtime detection: audit JITs/sandboxes that treat
read-only mappings as a hard security boundary and that lack speculation
barriers before security-relevant stores.

## Mitigation

- **Serializing barrier (`lfence`) before vulnerable stores** to read-only or
  bounds-checked targets, so the store cannot execute transiently. Kiriansky &
  Waldspurger recommend inserting speculation barriers at the boundaries that
  protect read-only data and code pointers.
- **Do not rely on hardware read-only memory as a sandbox boundary** by itself;
  combine it with software bounds/pointer hardening, since the R/W bit can be
  bypassed transiently.
- **KPTI is irrelevant:** Meltdown-RW operates within the current privilege
  level on read-only mappings — it is not a cross-privilege kernel-memory read,
  so page-table isolation does not address it.

## References

- [Speculative Buffer Overflows: Attacks and Defenses (Kiriansky & Waldspurger, arXiv:1807.03757)](https://arxiv.org/abs/1807.03757)
- [Speculative Buffer Overflows (MIT mirror PDF)](https://people.csail.mit.edu/vlk/spectre11.pdf)
- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://gruss.cc/files/transientsok.pdf)
- [arXiv:1811.05441 — A Systematic Evaluation of Transient Execution Attacks and Defenses](https://arxiv.org/abs/1811.05441)
- [transient.fail — classification tree and proofs-of-concept](https://transient.fail/)
