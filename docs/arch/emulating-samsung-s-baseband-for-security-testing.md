# Emulating Samsung's Baseband for Security Testing (ShannonEE)

> A re-hosting/emulation environment that boots Samsung "Shannon" baseband firmware off-device so its RTOS and protocol stacks can be fuzzed and inspected without a phone or live radio.

## Mechanism

!!! note "Invariant: a baseband is just an ARM SoC running an RTOS — re-host it and the radio becomes optional"
    A cellular baseband is opaque and hard to test on real hardware: it is a separate
    processor with no debugger access, it only runs when fed live RF, and a crash takes the
    whole modem down. The insight behind ShannonEE (Hernandez, Muench et al., Black Hat USA
    2020) is that Shannon firmware is ordinary **ARMv7-R** code running a proprietary
    **RTOS** — so it can be *re-hosted*: loaded into an emulator and executed off-device.

    Re-hosting works only if you satisfy the firmware's environment. The two structural
    requirements are: (1) **peripheral modeling** — the firmware touches memory-mapped
    hardware (UART, timers, mailboxes, interrupt controller); unmodeled reads/writes must be
    intercepted and answered plausibly or the boot stalls; and (2) **RTOS fidelity** — enough
    of the scheduler, timer interrupts, and memory-protection setup must "work" that tasks
    can be created and switched, because the protocol parsers you want to test run as RTOS
    tasks.

    ShannonEE meets this by combining **avatar2** (orchestration / heterogeneous target
    control and memory layout) with **PANDA** (a QEMU-based whole-system engine giving
    instruction-level introspection and record/replay). Once the RTOS reaches a steady state,
    the message-parsing tasks reachable over the air can be driven with attacker-controlled
    input *deterministically and at scale* — which is exactly what fuzzing needs. ShannonEE
    later became **FirmWire**, generalizing the approach to more basebands.

## Walkthrough

Representative workflow from the public talk and the open-source project (illustrative):

1. **Obtain and unpack firmware.** Shannon modem images (`modem.bin`, ~30 MB, 65k+
   functions) are extracted from a Samsung firmware package and parsed with the project's
   tooling to recover the load address and TOC sections:

   ```text
   git clone https://github.com/grant-h/ShannonBaseband
   # parse the Shannon TOC / load segments to memory-map the image
   ```

2. **Boot the firmware in the emulator.** avatar2 lays out the image and PANDA executes from
   the reset vector. Unmodeled peripheral accesses are trapped by Python callbacks that
   return canned values so boot can proceed:

   ```python
   # illustrative peripheral hook (conceptual)
   @panda.cb_mmio_read
   def on_mmio(addr, size):
       return peripheral_model.read(addr, size)   # answer UART/timer/mailbox reads
   ```

   ??? example "Why boot stalls without modeling"
       The RTOS spins on a status register or waits on a timer interrupt that never fires in
       a bare emulator. Modeling the timer (to deliver periodic interrupts) and the
       interrupt controller is what lets the scheduler advance and perform task switches,
       so execution reaches the protocol stack instead of hanging in early init.

3. **Reach and snapshot a parser task.** Once task switching works, execution is driven to a
   message-handling task (e.g. an LTE/5G NAS or call-control codec). PANDA's record/replay or
   a snapshot pins this state as the fuzzing entry point.

4. **Coverage-guided fuzzing.** The talk describes porting **TriforceAFL** (AFL over
   full-system QEMU emulation) so mutated protocol messages are injected at the task entry,
   with QEMU-derived edge coverage feeding AFL's bitmap. Crashes (faults / RTOS assertions)
   are caught by the emulator rather than bricking a phone:

   ```text
   afl-fuzz -i seeds/ -o out/ -- ./shannon_harness @@
   # coverage-guided mutation of NAS / call-control messages
   ```

   This approach mirrors later public baseband re-hosting work — see
   [basesafe-baseband-sanitized-fuzzing-through-emulation.md](basesafe-baseband-sanitized-fuzzing-through-emulation.md),
   [firmwire-transparent-dynamic-analysis-for-cellular-baseband.md](firmwire-transparent-dynamic-analysis-for-cellular-baseband.md),
   and [breaking-band-reverse-engineering-and-exploiting-the.md](breaking-band-reverse-engineering-and-exploiting-the.md).

## Detection

Re-hosting is a *defensive research* method, not an over-the-air attack, so "detection" here
means using the platform to find and triage baseband bugs:

- **Crash triage in emulation.** Faults and RTOS assertion failures surface inside PANDA/QEMU
  with full register and memory state — no JTAG, no bricked modem — enabling root-cause
  analysis of memory-corruption classes in the protocol stack.
- **Coverage tracking** identifies which message handlers were exercised, so untested
  attack surface (reachable parsers) can be prioritized.
- **Differential boot logs.** Comparing emulated boot/console output across firmware versions
  highlights changed or newly added parsers worth re-fuzzing after a vendor update.

## Mitigation

- **Fix the bugs the harness finds.** The intended outcome is feeding crashes back to Samsung
  for patching; coverage-guided emulation makes systematic discovery feasible pre-disclosure.
- **Reduce reachable attack surface.** Disabling unused RATs/features (e.g. VoLTE/Wi-Fi
  calling where operationally acceptable) shrinks the set of network-reachable parsers an
  attacker can hit — the same surface the emulator fuzzes.
- **Defense-in-depth around the baseband.** Treat the modem as untrusted from the AP's
  perspective: enforce the inter-processor boundary (IOMMU/shared-memory validation) so a
  compromised baseband cannot trivially pivot into the application processor.
- **Adopt re-hosting in CI.** Vendors can run emulated, coverage-guided fuzzing continuously
  against new firmware builds to catch regressions before shipping.

## References

- [Grant Hernandez et al. — "Emulating Samsung's Baseband for Security Testing" (Black Hat USA 2020, slides PDF)](https://i.blackhat.com/USA-20/Wednesday/us-20-Hernandez-Emulating-Samsungs-Baseband-For-Security-Testing.pdf)
- [ShannonEE project (now superseded by FirmWire)](https://github.com/grant-h/ShannonEE)
- [ShannonBaseband — scripts/plugins for Samsung Shannon](https://github.com/grant-h/ShannonBaseband)
