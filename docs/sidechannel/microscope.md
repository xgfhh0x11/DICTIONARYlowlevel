# MicroScope

> A microarchitectural replay attack (Skarlatos et al., ISCA 2019, UIUC): an untrusted OS/hypervisor uses page faults to deterministically replay a victim's transient instruction window arbitrarily many times, denoising an otherwise single-shot or noisy side channel into a near-perfect one.

## Mechanism

Most microarchitectural side channels are **noisy**, and many leak only **once** per victim execution (e.g. a secret-dependent floating-point op or branch that runs a single time). MicroScope removes that limitation. Because the OS/hypervisor controls the victim's page tables, the Replayer can clear the **present bit** of a page the victim is about to touch; the resulting page fault squashes the in-flight (transient) instruction window and re-steers the pipeline to the fault handler. The Replayer handles the fault, **re-arms** the trap, and returns — causing the victim to re-execute the *same* speculative window again. Repeat this thousands of times and the attacker gets thousands of independent measurements of a one-shot event.

!!! note "Why it works — the replay invariant"
    The attacker doesn't need a new bug in the channel; MicroScope is an
    **amplifier**. By gating the victim's progress on a fault it controls, the
    Replayer turns a single transient execution into an arbitrarily long sequence
    of *identical* replays. Averaging over those replays drives random noise to
    zero, so a channel that leaks a fraction of a bit per run becomes effectively
    deterministic. Three roles cooperate (all under attacker control except the
    victim):

    - **Replayer** — untrusted OS/hypervisor; toggles the page-table present bit
      to force the fault/replay loop.
    - **Victim** — runs the secret-dependent code (often inside an SGX enclave),
      unaware it is being replayed.
    - **Monitor** — a thread reading the side channel (cache state, **execution-
      port contention**, etc.) once per replay, accumulating signal.

    Crucially the replay is driven by a *handled* fault on an instruction
    **before** the leaky one, so the secret-dependent transient window re-executes
    every iteration without the victim making architectural progress.

## Walkthrough

MicroScope is implemented as a Linux kernel module that installs a page-fault "nuke" channel.

1. **Map the gadget.** Identify the victim instruction window that leaks (e.g. a subnormal-sensitive FP instruction, or a secret-dependent branch) and the page it depends on.
2. **Arm the fault.** The Replayer clears the present bit on a page accessed just *before* the leaky window so the victim faults at a controlled point.
3. **Replay loop.** On each fault: the Monitor primes/reads its side channel (e.g. probes port contention), then the Replayer re-clears the present bit and returns from the handler, forcing another identical transient replay.
4. **Accumulate & decode.** Combine the per-replay measurements; the denoised aggregate reveals the secret (which FP path, which branch direction, which cache set).

??? example "Building / loading the MicroScope kernel module (from the public repo)"
    ```console
    # one-time: pick a device path in microscope_mod.h, then create the char dev
    $ sudo mknod nuke_channel c 1313 0

    # build and load
    $ make
    $ sudo insmod microscope.ko
    $ dmesg | tail            # confirm the module registered the page-fault channel
    $ sudo rmmod microscope   # unload
    ```

    The release targets a patched Ubuntu `4.4.0-101.124` kernel and ships
    `microscope_mod.c/.h` plus `util.c/.h` implementing the page-fault replay
    primitive. (Defensive/educational use only.)

## Detection

Hard from inside the victim: replays are driven by ordinary, handled page faults that the victim cannot see. A host-side anomaly signal is an **unusually high, repetitive minor-page-fault rate** concentrated on the same victim instruction pointer / page, often correlated with a co-resident Monitor thread spinning on a timing loop.

## Mitigation

MicroScope is a **channel amplifier**, not a channel — which is exactly why software mitigation is hard:

- It does not introduce new leakage; it makes **any existing** transient/side channel arbitrarily reliable. Defenses that merely reduce a channel's signal-to-noise ratio (jitter, randomization, single-shot assumptions) are defeated because the attacker can replay until the noise averages out.
- The replay primitive lives in the **OS/hypervisor**, below the victim's privilege — so a victim (including an SGX enclave) cannot prevent or even reliably observe the forced replays.
- Practical defenses are therefore **architectural**: detect/limit suspicious replay loops in hardware, bound how often a faulting instruction window may re-issue, or otherwise make transient windows non-replayable. Follow-up work (e.g. *Jamais Vu*) explores thwarting microarchitectural replay in hardware. As a stopgap, the usual transient-execution hygiene still matters — close the underlying channel (e.g. constant-time code, no secret-dependent port/cache footprint), since MicroScope can only amplify a channel that exists.

## References

- [MicroScope: Enabling Microarchitectural Replay Attacks (Skarlatos et al., ISCA 2019)](https://www.cs.cmu.edu/~dskarlat/publications/top_microscope.pdf)
- [MicroScope kernel module (dskarlatos/MicroScope, GitHub)](https://github.com/dskarlatos/MicroScope)
- [Publication record — Illinois Experts (DOI 10.1145/3307650.3322228)](https://experts.illinois.edu/en/publications/microscope-enabling-microarchitectural-replay-attacks/)
