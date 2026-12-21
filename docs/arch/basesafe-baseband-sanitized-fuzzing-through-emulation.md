# BaseSAFE: Baseband SAnitized Fuzzing through Emulation

> BaseSAFE rehosts closed-source MediaTek baseband code in Unicorn, drives it with AFL++, and adds a sanitizing drop-in heap allocator to surface heap overflows off-device.

## Mechanism

!!! note
    Cellular basebands are closed-source firmware blobs running on an RTOS
    inside the modem — you cannot easily instrument them, and on-device fuzzing
    is slow, hard to observe, and destructive. **Rehosting** sidesteps this:
    lift just the parser you care about out of the firmware image and run it in
    a CPU emulator on a workstation, where you control memory, can snapshot
    state, and can attach a fuzzer.

    BaseSAFE builds this on the **Unicorn** CPU emulator and connects it to
    **AFL++** so coverage-guided fuzzing drives emulated baseband functions at
    high speed. The key insight for finding *memory-safety* bugs is the
    **sanitizing drop-in heap allocator**: BaseSAFE replaces the baseband's
    internal allocator with its own, instrumented allocator (red-zoned,
    poisoned) so that an out-of-bounds write or use-after-free is detected the
    instant it happens — instead of silently corrupting emulator memory and
    only crashing much later (or not at all). That converts a "the firmware
    kept running" non-event into a clean, attributable crash the fuzzer can
    record.

    Why this matters as a technique: the baseband's parsers run on attacker-
    influenced, network-supplied data (the radio is the trust boundary). A
    rehosted + sanitized harness lets a defender or researcher exercise those
    exact parsers with malformed inputs and catch the heap corruptions that
    would otherwise be remotely exploitable — without a real rogue base
    station or a target handset.

## Walkthrough

Target: MediaTek's **Helio X10 (MT6795)** baseband, a Nucleus RTOS-based
modem. BaseSAFE ships proof-of-concept harnesses fuzzing parsers reachable
from a rogue base station — specifically **NAS EMM** (Mobility Management,
e.g. `ATTACH`/`ACCEPT` decoders) and **ERRC** (LTE RRC, the ASN.1 RRC
decoders). The repository's two example harnesses live under `examples/`.

Build the AFL++ side:

```
./build_afl.sh
```

Single run of a harness against one input (from an example directory):

```
cargo run data/pcch.raw
```

Launch a coverage-guided fuzzing campaign (ERRC example):

```
cd examples/errc
cargo build --release
../../AFLplusplus/afl-fuzz -U -i connections/ -o out/ -m none -- target/release/errc_fuzz @@
```

The `-U` flag puts AFL++ in **Unicorn mode**; `@@` is replaced with the path
to the current input file. Seed inputs ship under each example's `data/` /
`connections/` directories (a large collection of LTE signaling test cases was
released with the paper).

??? example "What the harness does each iteration"
    1. Map the relevant baseband firmware region into Unicorn.
    2. Install the BaseSAFE sanitizing allocator in place of the baseband's
       own heap routines (so every alloc is red-zoned).
    3. Read the AFL++-provided input, place it where the parser expects the
       inbound message, and emulate the decoder function.
    4. If the decoder writes outside an allocation (heap OOB) or touches freed
       memory, the sanitizer faults immediately and AFL++ logs a crash.

Using this setup the authors found **memory corruptions including heap
out-of-bounds writes** in the MediaTek baseband parsers. Reported throughput
is **hundreds of executions per second per core**, ~**15k test cases per
second** in aggregate across cores.

!!! warning
    The harnesses are tied to specific firmware images and offsets for the
    MT6795; rehosting is only as faithful as the slice you emulate, so peripheral
    and RTOS interactions outside the harness are stubbed. For authorized
    research/defensive analysis.

## References

- [BaseSAFE: Baseband SAnitized Fuzzing through Emulation — WiSec '20 (PDF)](https://wisec2020.ins.jku.at/proceedings/wisec20-134.pdf)
- [arXiv:2005.07797 — BaseSAFE](https://arxiv.org/abs/2005.07797)
- [fgsect/BaseSAFE — source, harnesses, and LTE test cases (GitHub)](https://github.com/fgsect/BaseSAFE)
