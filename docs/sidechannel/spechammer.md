# SpecHammer

> SpecHammer uses Rowhammer bit flips to inject attacker-controlled values into a victim's own memory, removing Spectre's usual requirement that attacker and victim share a variable — and breaking taint-tracking defenses.

## Mechanism

!!! note "Bug class: Rowhammer-supplied operands turn benign code into exploitable Spectre gadgets"
    Classic Spectre-v1 (bounds-check bypass) needs an attacker-influenced value — typically a shared index — to steer the victim's speculative load toward secret memory. Many defenses (taint tracking, indexing only attacker-untrusted inputs) rely on the assumption that **the attacker can only influence the victim through legitimately shared inputs**.

    SpecHammer voids that assumption. **Rowhammer** flips bits in DRAM rows the attacker does not own by hammering adjacent aggressor rows. By massaging memory so that a security-relevant victim value (e.g. an array bound, a length, or a pointer used in a speculative gadget) lands in a flippable cell, the attacker writes into the victim's address space *without sharing any variable*. The corrupted value then makes an otherwise-safe conditional branch mispredict in the attacker's favor, and the ensuing transient load leaks secrets through a cache side channel.

    The boundary crossed is twofold: Rowhammer violates **memory integrity/isolation** to plant the operand, and Spectre then violates **speculative confidentiality** to exfiltrate it. Crucially, because the malicious operand arrives via a bit flip rather than program input, taint-tracking sees no tainted data flow and the gadget is no longer "self-evidently" attacker-controlled.

## Walkthrough

??? example "High-level conceptual reproduction (IEEE S&P 2022, Tobah et al.)"
    The public paper composes two known primitives:

    1. **Profile DRAM** to find reliable Rowhammer bit-flip locations (templating).
    2. **Massage memory** so a value the victim uses inside a speculative gadget occupies a flippable cell.
    3. **Hammer** the neighboring aggressor rows to flip that value to one that triggers the misprediction.
    4. **Invoke the victim's Spectre gadget**, which now speculatively reads out-of-bounds because its operand was corrupted.
    5. **Recover the secret** via a cache covert channel (Flush+Reload-style). A second variant widens which gadgets are usable by chaining flips.

    No precise templating offsets or weaponized gadget are reproduced here.

## Detection

!!! warning "Watch for the Rowhammer half — it is the noisier component"
    - **Rowhammer activity:** extremely high row-activation rates / DRAM access patterns to aggressor rows; spikes in correctable/uncorrectable ECC errors; MC error logs. EDR/perf counters for last-level-cache misses and `CLFLUSH`-heavy loops are classic Rowhammer tells (see rowhammer).
    - **Spectre tail:** repetitive mispredicting branches followed by timing-probe loops over a buffer (see flush-reload).
    - **Integrity anomalies:** a security-critical value (bound/length/pointer) changing without any code path writing it is a strong indicator of an induced flip.

## Mitigation

!!! note "Defend both layers; do not rely on taint tracking alone"
    - **Block Rowhammer:** ECC plus on-die refresh mitigations (TRR), increased DRAM refresh rate, and Target Row Refresh; on platforms supporting it, error-detection like memory integrity features raise the bar to plant the operand.
    - **Block Spectre-v1:** insert speculation barriers (`lfence` on x86) or pointer/index masking on bounds-checked loads so a corrupted operand cannot drive an out-of-bounds speculative access (see spectre-pht).
    - **Do not depend on taint tracking** as a sole Spectre defense — SpecHammer's whole point is that the malicious operand has no tainted data-flow provenance.
    - Keep sensitive operands out of attacker-controllable memory neighborhoods (guard rows, isolation) so they cannot be co-located with flippable cells.

## References

- [SpecHammer: Combining Spectre and Rowhammer for New Speculative Attacks (NSF PAR record, IEEE S&P 2022)](https://par.nsf.gov/biblio/10350382-spechammer-combining-spectre-rowhammer-new-speculative-attacks)
- [SpecHammer (IEEE Xplore, DOI 10.1109/SP46214.2022.9833802)](https://ieeexplore.ieee.org/document/9833802/)
