# Single-sided Rowhammer

> Hammering one aggressor row (or two aggressors without controlling victim adjacency) and relying on chance to disturb whatever victim row happens to neighbour it.

## Mechanism

!!! note
    Rowhammer bit flips require many activations of a row physically adjacent to
    the victim. In **single-sided** hammering the attacker repeatedly accesses
    aggressor rows without knowing — or controlling — exactly which victim row
    sits next to them; the disturbance lands on whatever row happens to be
    adjacent to an aggressor. This needs no knowledge of the precise physical row
    layout, but it is less reliable and slower than double-sided hammering,
    because only one side of any given victim is being driven and aggressor/victim
    adjacency is left largely to chance.

The name contrasts with **double-sided** hammering, which sandwiches the victim
between two aggressors (rows N−1 and N+1) to roughly double the disturbance and
greatly improve yield.

## Walkthrough

Google Project Zero's original single-sided loop reads two addresses (picked at
random within a large block) and flushes them each iteration so the reads hit
DRAM, not cache:

```asm
code_loop:
    mov  (%X), %eax       ; read address X
    mov  (%Y), %ebx       ; read address Y
    clflush (%X)          ; force X out of cache
    clflush (%Y)          ; force Y out of cache
    jmp  code_loop
```

Here `X` and `Y` are chosen without ensuring they bracket a specific victim, so
the attacker simply hammers and then scans memory for any flips. On many machines
this is too slow to produce flips in a reasonable time, which is why double-sided
hammering (requiring the same-bank adjacent-row offset) is usually preferred.

## Mitigation

Same as Rowhammer in general: ECC, increased refresh rate, and Target Row
Refresh. Because single-sided hammering produces fewer flips per unit time, even
partial mitigations are comparatively more effective against it than against
double-sided or many-sided patterns.

## References

- [Exploiting the DRAM rowhammer bug to gain kernel privileges (Google Project Zero)](https://projectzero.google/2015/03/exploiting-dram-rowhammer-bug-to-gain.html)
