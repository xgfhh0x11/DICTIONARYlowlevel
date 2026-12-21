# Double-sided Rowhammer

> Hammer the two aggressor rows that *bracket* a victim row (N-1 and N+1), concentrating disturbance on row N to flip its bits far faster and more reliably than single-sided hammering.

## Mechanism

!!! note "Why bracketing the victim helps"
    Rowhammer bit flips arise from repeated activation of an *aggressor* row,
    which leaks charge from physically adjacent rows. The most-affected row is
    the one **immediately next** to an aggressor. If you can place **two**
    aggressors on either side of a target — rows N-1 and N+1 around victim row N
    — then row N receives disturbance from both neighbours at once. This
    "double-sided" arrangement produces more flips, and produces them with far
    fewer activations, than hammering a single neighbour against a distant row
    (single-sided / amplified hammering).

    The catch: to place aggressors at N-1 and N+1 you must know which physical
    addresses land on **adjacent rows of the same bank** — different rows (so
    each access re-activates the row) but the same bank (so they contend on one
    row buffer). That requires the DRAM address mapping, recovered via
    [DRAM bank/row addressing reverse-engineering](dram-bank-row-addressing-reverse-engineering.md).

The hammering loop itself must defeat the CPU cache: reads served from cache
never reach DRAM, so each access is followed by `clflush` (or uses an eviction
set / non-temporal access) to force a real row activation every iteration.

## Walkthrough

**1. The core hammer loop (Seaborn/Dullien).** Two pointers into different rows
of the same bank, each read then flushed, in a tight loop:

```asm
code1a:
  mov (X), %eax     ; activate row containing X
  mov (Y), %ebx     ; activate row containing Y
  clflush (X)       ; evict so next read re-activates
  clflush (Y)
  jmp code1a
```

`X` and `Y` **must map to different rows in the same bank**. Same row → the row
buffer serves both reads with no re-activation; different banks → no sustained
hammering of one row.

**2. Make it double-sided.** Instead of one aggressor plus a distant row, choose
`X` and `Y` so they are the rows *surrounding* a victim row. Project Zero laid
out memory as three equal regions and hammered the outer two:

```text
[ aggressor region ][ victim region ][ aggressor region ]
   256k                 256k             256k
       row N-1            row N             row N+1
```

Both outer reads bracket the middle victim, so flips concentrate in the victim
region.

??? example "Templating run (conceptual output)"
    ```text
    $ ./rowhammer-test --double-sided
    found aggressor pair: 0x... / 0x...  (same bank, rows N-1,N+1)
    hammering 1,000,000 iterations...
    victim region: bit flip at offset 0x1a3c  0xFF -> 0xFE
    flips this pass: 7
    ```

!!! warning "You need the DRAM mapping, not just virtual adjacency"
    Virtually (or even physically) contiguous pages are *not* row-adjacent in the
    same bank — the memory controller's bank/row hash scatters them. Picking `X`
    and `Y` by physical-address arithmetic alone will silently hammer the wrong
    rows or different banks and produce no flips. Recover the mapping first, or
    confirm same-bank adjacency by [row-buffer conflict timing](row-buffer-conflict-timing.md).

!!! warning "clflush is the usual enabler"
    The classic loop depends on `clflush` being available from user space. Where
    it is restricted (e.g. JavaScript, see [rowhammer.js](rowhammer-js.md)) the
    flush is replaced by cache eviction sets, which is slower per activation.

## Mitigation

- **Target Row Refresh (TRR)** and in-DRAM trackers refresh likely victims when
  aggressors are over-activated (bypassed by later many-sided patterns; see
  [TRRespass](trrespass.md), [Blacksmith](blacksmith.md)).
- **ECC** corrects single-bit flips (but multi-bit flips and ECC side effects
  remain exploitable).
- **Increased refresh rate** (e.g. 2x) shortens the window for charge leakage.

## References

- Mark Seaborn, Thomas Dullien. *Exploiting the DRAM rowhammer bug to gain kernel privileges.* Google Project Zero, 2015 — <https://projectzero.google/2015/03/exploiting-dram-rowhammer-bug-to-gain.html>
- Seaborn, Dullien. *Exploiting the DRAM Rowhammer Bug to Gain Kernel Privileges.* Black Hat USA 2015 — <https://blackhat.com/docs/us-15/materials/us-15-Seaborn-Exploiting-The-DRAM-Rowhammer-Bug-To-Gain-Kernel-Privileges.pdf>
- *Row hammer the short summary.* cyber.wtf, 2016 — <https://cyber.wtf/2016/06/27/row-hammer-the-short-summary/>
