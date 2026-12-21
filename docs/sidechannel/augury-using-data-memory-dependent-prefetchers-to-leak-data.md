# Augury: Using Data Memory-Dependent Prefetchers to Leak Data at Rest

> Apple A14/M1 CPUs contain a Data Memory-Dependent Prefetcher (DMP) that reads 64-bit pointer-looking values out of memory and dereferences them; Augury abuses it to leak "data at rest" that the core never architecturally or speculatively accessed.

## Mechanism

!!! note "Why it works"
    Conventional prefetchers predict future accesses from the *addresses* a program
    touches (stride, stream, pointer-history). A **Data Memory-Dependent Prefetcher (DMP)**
    is fundamentally different: it inspects the actual **contents** of memory. When the
    DMP sees a cache line whose 64-bit words look like valid pointers, it speculatively
    **prefetches the pointed-to addresses** — effectively dereferencing data it found in
    memory on its own.

    This breaks a foundational assumption of every prior microarchitectural attack.
    Spectre/Meltdown/MDS all require the secret to be *read into the core* (architecturally
    or transiently). The DMP never needs the core to touch the data: it reads pointer
    values straight out of the memory system and acts on them. So Augury leaks **data at
    rest** — values sitting in memory that were never loaded by the victim. Because the
    leak is driven by a prefetcher, not by speculative execution, **disabling speculation
    would not stop it**.

## Walkthrough

Augury targets an **Array of Pointers (AoP)** access pattern. The DMP learns the pattern
and then "runs ahead," prefetching pointers (and their targets) the program has not reached
yet. The attacker observes that prefetch via cache timing.

1. **Train the DMP on an AoP traversal.** Walk an array of pointers and dereference each:

   ```c
   // arr is an array of pointers; the loop both reads arr[i] and dereferences it
   for (int i = 0; i < N; i++) {
       sum += *arr[i];
   }
   ```

   Once the DMP has observed `*arr[0]`, `*arr[1]`, `*arr[2]` (even speculatively), it
   begins prefetching `*arr[3]`, `*arr[4]`, ... ahead of the program.

2. **Place the secret as a pointer value.** Arrange that an entry the program has *not yet
   reached* contains an attacker-uninspected pointer derived from the victim's data. The
   DMP will dereference it without the core ever loading it.

3. **Probe the cache.** After triggering the DMP, time accesses to a set of candidate
   target lines. A fast (cached) line reveals which address the DMP dereferenced — i.e.,
   the pointer value it found in memory. This is a **prefetch + probe** measurement.

??? example "Two-stage DMP behavior observed by the authors"
    ```text
    Stage 1 (array prefetch):   DMP prefetches arr[i+1], arr[i+2], ... (the pointers themselves)
    Stage 2 (pointer chase):    DMP then dereferences those prefetched pointer values,
                                pulling *arr[i+1], *arr[i+2], ... into cache
    Leak signal:                attacker times candidate target lines; a cache HIT reveals
                                which pointer value the DMP dereferenced (data at rest)
    ```

!!! warning "Scope and limitations"
    - **Confirmed on Apple A14, M1, and M1 Max.** Tested Intel and AMD parts showed no
      evidence of this DMP.
    - The published demonstrations leak **pointer-shaped values** and are framed primarily
      in a **sandbox** threat model (e.g., undermining in-sandbox ASLR). No full end-to-end
      cryptographic key extraction was published with the original work.
    - The DMP only activates for plausible pointer values within mapped regions, so the
      leak is constrained by what the prefetcher is willing to dereference.

## Mitigation

- **Data-Independent Timing / disabling the DMP:** Apple later exposed a Data-Independent
  Timing (DIT) mode; on affected cores the safest path for secret-dependent code is to run
  on a core/mode where the DMP does not act on data, or to avoid the AoP patterns it keys
  on.
- **Avoid pointer-shaped secrets in memory:** mask or encrypt in-memory values so they do
  not resemble valid pointers and will not be dereferenced by the DMP.
- Treat the DMP as a reason that ASLR/pointer-hiding inside a shared address space is not a
  reliable confidentiality boundary on affected Apple silicon.

## References

- [Augury project site — prefetchers.info](https://www.prefetchers.info/)
- [Augury paper PDF (Sanchez Vicarte et al., IEEE S&P 2022)](https://jose-sv.github.io/assets/augury_csaw_for_web.pdf)
- [FPSG-UIUC/augury — artifact repository](https://github.com/FPSG-UIUC/augury)
