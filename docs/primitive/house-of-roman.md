# House of Roman

> A leakless heap technique: chain a fastbin attack, a pointer-to-libc relative overwrite, and an unsorted-bin attack — all via partial/relative overwrites — to plant a one-gadget in `__malloc_hook` on a PIE binary with no information leak.

## Mechanism

!!! note "Invariant abused"
    Every relevant pointer the allocator follows (fastbin `fd`, unsorted-bin `bk`, the libc value an unsorted-bin attack writes) shares most of its high bits with a known target because heap and libc objects are page-aligned and live at fixed relative offsets. House of Roman never *learns* a full address; it only overwrites the **low one or two bytes** of an existing pointer ("relative" / "partial pointer overwrite"). Since the high bytes are untouched, the pointer still lands in the right region; only the randomized low bits need brute-forcing. By combining three such partial overwrites, the attacker (1) bends a fastbin `fd` so an allocation returns a chunk overlapping a libc pointer, (2) bends that libc pointer to `__malloc_hook`, and (3) runs an unsorted-bin attack whose `bk`-partial-overwrite makes `main_arena+0x..` land in `__malloc_hook`, then partial-overwrites that to a magic gadget. No address is ever leaked; ASLR is defeated by brute force (~**12 bits** total).

Targets glibc with the **old `__malloc_hook` mechanism, ~2.23–2.25** (the how2heap PoC lives under `glibc_2.23`). Published by **Sanat Sharma (@romanking98)**, DEF CON 26 (2018). It is dead on glibc ≥ 2.34, where the malloc hooks were removed.

## Walkthrough

Requires a **UAF** (or equivalent control of freed-chunk `fd`/`bk`) plus allocate / free / edit primitives and good control over allocation sizes.

1. **Fastbin attack via relative overwrite.**
   Arrange a fastbin (e.g. size `0x70`) whose victim chunk's first qword holds a libc/arena pointer. Use the UAF to make the fastbin `fd` point at that chunk, then **partial-overwrite the contained libc pointer's low bytes toward `__malloc_hook`**. A `0x70` allocation then lands in the vicinity of the hook. (The `0x7f` size value is convenient because it satisfies the fastbin size check while overlapping the hook region.)

   ```c
   /* glibc 2.23, conceptual — see how2heap glibc_2.23/house_of_roman.c */
   /* partially edit fastbin_victim's last byte(s) to retarget the fd */
   edit(fastbin_victim, /* low byte(s) -> &__malloc_hook region */);
   p = malloc(0x60);   /* returns a chunk near __malloc_hook */
   ```

2. **Unsorted-bin attack via relative overwrite of `bk`.**
   Free a chunk into the unsorted bin and **partial-overwrite its `bk`** so it points near `__malloc_hook`. The next unsorted-bin servicing writes `main_arena + 0x..` (a libc address) into `__malloc_hook`, making the hook hold a writable libc pointer.

3. **Drop the magic gadget.**
   Use the edit primitive to **partial-overwrite the libc value now sitting in `__malloc_hook`** to a one-gadget offset. The next `malloc()` jumps to the gadget and spawns a shell.

!!! warning "Order matters: arena is fragile after the unsorted-bin attack"
    The unsorted-bin attack corrupts arena bin pointers, so a later *unrelated* `malloc()` of an unsorted-bin-serviced size can crash. Set up all needed fastbin freelists **before** the unsorted-bin attack, and afterward only request fastbin-serviced sizes until the hook fires.

??? example "Brute-force budget (~12 bits)"
    The partial overwrites only fix the deterministic high bytes; the randomized nibble(s) of the heap/libc offset (≈4 bits to align the fastbin into the hook region) plus the magic-gadget/page entropy (≈8 bits) must be guessed, giving roughly a 1-in-4096 success rate per run. Because the brute force is on a crashing-or-succeeding loop, it is practical against a re-spawning service.

!!! note "`__free_hook` is often a cleaner target"
    The original writeup notes that attacking `__free_hook` instead of `__malloc_hook` gives control of `$rdi` (the freed pointer), so a chunk containing `"/bin/sh"` plus `__free_hook = system` yields `system("/bin/sh")` without needing a magic gadget.

## Detection

- An unsorted-bin chunk whose `bk` points into the libc malloc-state/hook region is anomalous.
- A fastbin `fd` chain crossing from heap into libc indicates a partial-overwrite attack.

## Mitigation

- glibc 2.34 removed `__malloc_hook` / `__free_hook`, killing the final write target.
- glibc 2.29 added the unsorted-bin `bk` integrity check (`corrupted unsorted chunks`) that blocks the classic unsorted-bin attack step.
- tcache and full RELRO change the available primitives on newer targets.

## References

- [house_of_roman.c — shellphish/how2heap (glibc_2.23)](https://github.com/shellphish/how2heap/blob/master/glibc_2.23/house_of_roman.c)
- [House_of_Roman.md — romanking98 (original writeup)](https://gist.github.com/romanking98/9aab2804832c0fb46615f025e8ffb0bc)
- [House of Roman — DEF CON 26 slides (Sanat Sharma)](https://media.defcon.org/DEF%20CON%2026/DEF%20CON%2026%20presentations/Sanat%20Sharma/DEFCON-26-Sanat-Sharma-House-of-Roman-Updated.pdf)
