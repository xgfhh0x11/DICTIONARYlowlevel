# House of Lore

> Corrupt a smallbin chunk's `bk` pointer so `malloc` walks the doubly-linked smallbin into attacker memory and returns a fake chunk at a chosen address.

## Mechanism

!!! note "Invariant abused: smallbin servicing trusts the `bk` chain"
    Small bins are exact-size, FIFO, doubly-linked lists. When `malloc` services
    a request from a smallbin it unlinks the chunk at the tail by following the
    list's `bk` (backward) pointers, taking `victim = last(bin)` and then
    `bin->bk = victim->bk`. Older glibc performed this unlink with no validation,
    so overwriting a queued chunk's `bk` makes the allocator hand back whatever
    address that pointer names — typically a fake chunk on the stack or in a
    global. The technique abuses the **list-traversal trust**, not a size field.

    Hardened glibc added the smallbin partial-unlink check:

    ```c
    if (__glibc_unlikely (bck->fd != victim))
      malloc_printerr ("malloc(): smallbin double linked list corrupted");
    ```

    where `bck = victim->bk`. House of Lore survives this by making the fake
    target's `fd` point back at the genuine previous node, so `victim->bk->fd ==
    victim` holds and the check passes.

## Walkthrough

Reference: shellphish how2heap `house_of_lore.c` (maintained for glibc 2.23
through 2.39). Requires a heap overflow able to overwrite a freed/binned chunk's
`bk`, and a writable target region (stack/global) for the fake chunks.

1. **Build the fake chunk chain in target memory.** Lay out two fake chunks
   (e.g. on the stack) and pre-link them so the corruption-detection check will
   pass once the allocator reaches them:

   ```c
   stack_buffer_1[2] = victim_chunk;        /* fake_1->fd  = victim (passes check) */
   stack_buffer_1[3] = stack_buffer_2;      /* fake_1->bk  = fake_2                */
   stack_buffer_2[2] = stack_buffer_1;      /* fake_2->fd  = fake_1 (reciprocal)   */
   ```

   The reciprocal `fd`/`bk` links are what satisfy `victim->bk->fd == victim` at
   each unlink step.

2. **Move the victim into a smallbin.**
   - `victim = malloc(0x100)` and keep a reference.
   - `free(victim)` → it lands in the unsorted bin.
   - `malloc(1200)` (a larger request) forces a sweep of the unsorted bin, which
     sorts `victim` into its exact-size **smallbin**.

3. **Corrupt the smallbin `bk`.** Overwrite `victim->bk` so it points at
   `stack_buffer_1` (the head of the fake chain):

   ```c
   victim[1] = (uintptr_t) stack_buffer_1;  /* victim->bk = fake_1 */
   ```

4. **Drain the bin.**
   - `malloc(0x100)` returns the real `victim` and advances the list head along
     the corrupted `bk` into the fake chain.
   - `malloc(0x100)` again now returns a pointer **inside the fake chunk**
     (i.e. attacker-chosen stack memory).

   ??? example "Result"
       ```text
       p = malloc(0x100);   /* p points into stack_buffer_2's user region */
       /* writing through p overwrites a saved return address / local state */
       ```

   !!! warning "Footgun: the size and link fields must be consistent"
       The fake chunks must present a size matching the smallbin being drained and
       the `fd`/`bk` reciprocal links must hold, or the partial-unlink check fires
       with `malloc(): smallbin double linked list corrupted`. Get the size class
       wrong and the chunk is never sorted into the expected bin in step 2.

5. **Escalate.** With `malloc` returning a pointer into controlled memory, write a
   payload there — classically a saved return address for control-flow hijack.

## Detection

- A smallbin `bk` pointing outside any heap arena (e.g. into the stack) is
  anomalous and catchable by allocator instrumentation.
- The `victim->bk->fd != victim` consistency invariant, when enforced, both
  detects and blocks the naive form.

## Mitigation

- The smallbin partial-unlink check (`malloc(): smallbin double linked list
  corrupted`) added in modern glibc forces the attacker to also control the fake
  target's `fd`, raising the bar but not closing the technique when enough memory
  is controlled.
- Pointer-mangling / safe-linking does **not** cover smallbin `fd`/`bk` (those are
  raw pointers), so the primitive remains relevant on current glibc given a
  sufficient write.

## References

- [how2heap — house_of_lore.c (glibc 2.23)](https://github.com/shellphish/how2heap/blob/master/glibc_2.23/house_of_lore.c)
- [how2heap — house_of_lore.c (glibc 2.35)](https://github.com/shellphish/how2heap/blob/master/glibc_2.35/house_of_lore.c)
- [House of Lore — Nightmare (guyinatuxedo)](https://guyinatuxedo.github.io/40-house_of_lore/house_lore_exp/index.html)
- [House of Lore — heap-exploitation (Dhaval Kapil)](https://heap-exploitation.dhavalkapil.com/attacks/house_of_lore)
