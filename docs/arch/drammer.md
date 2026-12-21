# Drammer

> Deterministic Rowhammer privilege escalation on Android/ARM that uses predictable physical-allocator reuse (Phys Feng Shui) to land a page table on a flippable cell — no software bug, no permissions.

## Mechanism

!!! note "Determinism from the allocator, not the hardware"
    Earlier Rowhammer exploits relied on probabilistic memory massaging or
    special features (e.g. `pagemap`, transparent huge pages) that are absent or
    locked down on mobile. Drammer's insight is that the kernel's **physical**
    page allocators behave predictably. On Linux/Android the buddy allocator and
    the Android **ION** contiguous-memory allocator hand back the *last freed*
    region first (LIFO-like reuse). By exhausting a size class and then freeing in
    a controlled order, the attacker can force the allocator to place a chosen
    object at a chosen physical location — this is **Phys Feng Shui**.

    Drammer first *templates* memory to find a cell that reliably flips (a
    "1-to-0" or "0-to-1" location), then massages a **page table page** onto that
    location so a flip changes a page-table entry (PTE). A flipped PTE can be
    made to point the victim's own page table at an attacker-controlled physical
    frame, yielding read/write over kernel page tables and thus root.

Drammer is an instance of the [Flip Feng Shui](flip-feng-shui.md) family applied
locally on mobile, and it depends on the standard hammer loop plus
[double-sided hammering](double-sided-rowhammer.md) on ARM.

## Walkthrough

**1. Profile for bit flips (templating).** Allocate large chunks via ION,
hammer adjacent rows, and record which offsets flip and in which direction.

```text
$ ./drammer
[*] Obtaining contiguous memory via ION...
[*] Hammering, searching for flippable cells...
[+] flip at PA 0x... bit 12  1 -> 0  (usable for PTE)
```

**2. Phys Feng Shui.** Free the templated chunk, then trigger allocation of a
page-table page so the buddy/ION allocator reuses the exact physical frame that
contains the flippable cell.

**3. Land a PTE and hammer.** With a PTE sitting on the vulnerable cell, hammer
again to flip a bit in the PTE's physical-frame-number field, redirecting a
virtual page to an attacker-controlled page table.

??? example "Conceptual exploit flow"
    ```text
    template  -> find flip at offset O, direction D
    release   -> free the chunk containing O
    spray PTs -> force a page-table page onto O
    hammer    -> flip PTE -> point page at our own PT
    result    -> arbitrary physical R/W -> root
    ```

!!! warning "Hardware-dependent, but app-deliverable"
    Drammer needs a phone whose DRAM actually flips, but the exploit itself ships
    as an ordinary app: no root, no special permission, no software CVE. This is
    what made it notable — it weaponised a pure hardware fault deterministically.

## Mitigation

- **Disabling/locking down ION contiguous allocators** removes the deterministic
  placement primitive (Google mitigated some ION exposure post-disclosure).
- **Target Row Refresh / increased refresh** reduce flip availability (later
  bypassed by [many-sided](many-sided-rowhammer.md)/[TRRespass](trrespass.md)).
- **ECC** (rare on mobile) corrects single-bit flips.

## References

- Van der Veen et al. *Drammer: Deterministic Rowhammer Attacks on Mobile Platforms.* CCS 2016 — <https://vvdveen.com/publications/drammer.pdf>
- VUSec. *Drammer: Flip Feng Shui Goes Mobile.* — <https://www.vusec.net/projects/drammer/>
- vusec/drammer (test binary) — <https://github.com/vusec/drammer>
