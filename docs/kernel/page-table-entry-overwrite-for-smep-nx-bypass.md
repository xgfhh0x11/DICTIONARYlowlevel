# Page Table Entry (PTE) overwrite for SMEP/NX bypass

> Using a kernel read/write primitive to edit page-table entries — flipping the U/S and NX/XD bits — so attacker-controlled pages become executable in kernel context, defeating SMEP and NX.

## Mechanism

!!! note
    SMEP (Supervisor Mode Execution Prevention) and NX/XD (No-eXecute) are
    enforced *per page* by bits inside the page-table entry (PTE) that maps a
    virtual address to a physical frame:

    - **U/S bit** — marks a page as User (`U/S=1`) or Supervisor (`U/S=0`).
      SMEP faults if the CPU, while in supervisor (kernel) mode, executes from a
      page marked User.
    - **NX/XD bit** — when set, instruction fetch from the page faults regardless
      of mode.

    The invariant these bits encode is *"kernel mode may only execute pages the
    OS marked as kernel code, and only pages marked executable."* If an attacker
    already holds a **kernel arbitrary read/write primitive**, they can read and
    rewrite the PTE itself. Clearing the U/S bit relabels an attacker's user page
    as a *supervisor* page (SMEP no longer faults); clearing NX/XD makes it
    *executable*. The protection is bypassed not by breaking the CPU check but by
    **editing the very metadata the check consults** — a generic consequence of
    treating page tables as ordinary writable kernel data once you have R/W.

## Walkthrough

High-level technique, as documented publicly for Windows kernel exploitation
(Connor McGarr) and equally applicable to Linux. Assumes a stable
arbitrary-read and arbitrary-write primitive.

??? example "Conceptual PTE edit (no real offsets)"
    ```c
    // 1. Place shellcode at a known *user* virtual address (uVA).
    // 2. Compute the PTE address for uVA from the PTE base
    //    (self-referencing / MiGetPteAddress-style index math).
    pte_va = pte_base + ((uVA >> SHIFT) & MASK) * 8;

    // 3. Read the current PTE via the read primitive.
    pte = kread64(pte_va);

    // 4. Flip the protection bits:
    pte &= ~NX_BIT;     // clear NX/XD  -> page becomes executable
    pte &= ~US_BIT;     // clear U/S    -> page treated as supervisor (SMEP-safe)

    // 5. Write it back via the write primitive, then redirect
    //    kernel control flow to uVA.
    kwrite64(pte_va, pte);
    ```

- The hard part is **locating the PTE**: it requires knowing the (often
  randomized) page-table base. Public writeups derive it by leaking the relevant
  kernel symbol/offset, then applying the architecture's index arithmetic.
- Once the PTE is patched, the attacker pivots execution (corrupted function
  pointer, ROP stack pivot, etc.) into the now-executable page to run a
  token-stealing / `commit_creds`-style payload.
- This is a *post-primitive* technique: it presupposes
  [arbitrary read](../primitive/arbitrary-read-primitive.md) and
  [arbitrary write](../primitive/arbitrary-write-primitive.md).

## Detection

- **Page-table integrity / W^X violations:** hypervisor-based protections
  (Windows HVCI, Linux pKVM) that enforce W^X on kernel pages will fault or log
  when a page is made both writable and executable — a strong signal.
- **Unexpected executable user-range pages in kernel context:** EDR/telemetry
  that samples page protections may observe a user VA mapped supervisor +
  executable, which is anomalous.
- **Control-flow anomalies:** kernel return/branch into a user-range address is
  abnormal; CET/shadow-stack or PatchGuard-style integrity checks can surface it.
- **Crash residue:** failed PTE edits (wrong base, randomization) often produce
  kernel page-fault panics at odd addresses.

## Mitigation

!!! warning
    Once an attacker has reliable kernel arbitrary read/write, PTE editing is hard
    to stop with the same CPU bits it targets. The durable defenses move the
    enforcement *outside* the writable kernel address space.

- **HVCI / Hypervisor-enforced code integrity & MBEC/RUM:** hardware
  Mode-Based Execution Control validates execute permission in a way independent
  of the in-kernel U/S bit, so flipping U/S alone no longer yields execution.
- **KVA Shadow / KPTI:** separate user and kernel page tables reduce the reach of
  naive user-page relabeling.
- **Randomized PTE/page-table base:** forces an additional leak, raising cost.
- **SMAP** complicates the surrounding primitives (no direct kernel reads of
  user data without `stac`).
- **Reduce the precursor:** the real fix is eliminating the memory-corruption bug
  that yields the R/W primitive in the first place — see
  [use-after-free](../primitive/use-after-free.md) and
  [type confusion](../primitive/type-confusion.md).

## References

- [Leveraging Page Table Entries for Windows Kernel Exploitation — Connor McGarr](https://connormcgarr.github.io/pte-overwrites/)
- [Token Stealing Payloads Revisited & Bypassing SMEP — Connor McGarr](https://connormcgarr.github.io/x64-Kernel-Shellcode-Revisited-and-SMEP-Bypass/)
