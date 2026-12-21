# FirmWire: Transparent Dynamic Analysis for Cellular Baseband Firmware

> An open-source, full-system emulation platform (NDSS 2022) that boots Samsung Shannon and MediaTek baseband firmware images for fuzzing, debugging, and root-cause analysis of cellular protocol bugs.

## Mechanism

FirmWire (Hernandez, Muench, Maier, Milburn, Park, Scharnowski, Tucker, Traynor, et al., NDSS 2022) addresses a hard defensive problem: baseband firmware decodes hundreds of message types from three decades of cellular standards over a huge over-the-air attack surface, yet receives little security analysis because the code runs on opaque, proprietary modem cores.

!!! note "The invariant that makes rehosting work: emulate the core, intercept the RTOS"
    A baseband image is firmware for a proprietary ARM modem SoC with no source, no debugger, and tight coupling to real hardware peripherals. FirmWire makes it analyzable by **rehosting** — running the firmware inside a full-system emulator (QEMU/PANDA-based) rather than on silicon. The enabling insight is that the firmware sits on a vendor RTOS (e.g. ShannonOS) with discoverable task and message-passing structures. FirmWire locates these by pattern/symbol analysis, then **transparently models** the missing hardware peripherals just enough to let the firmware boot and reach its protocol parsers. Once booted, it injects messages directly into the modem's internal task queues — bypassing the radio layer entirely — so an analyst can deliver an arbitrary GSM/LTE message to a specific handler. With the core emulated, FirmWire bridges to **AFL++** via TriforceAFL-style hypercalls, turning an un-fuzzable proprietary blob into a coverage-guided fuzzing target. The invariant exploited for analysis (not attack) is determinism: a snapshot taken just before message dispatch can be restored repeatedly, so every fuzz case starts from an identical state and crashes are reproducible.

## Walkthrough

These are the **real, documented** FirmWire commands. The platform is released open-source for defensive research.

Boot a Shannon modem image (auto-detects loader and machine):

```bash
$ ./firmwire.py modem.bin
```

It can fetch and boot a public Shannon image directly by URL:

```bash
$ ./firmwire.py https://github.com/grant-h/ShannonFirmware/raw/master/modem_files/CP_G973FXXU3ASG8_CP13372649_CL16487963_QB24948473_REV01_user_low_ship.tar.md5.lz4
```

Constrain GDB/peripheral ports if needed:

```bash
$ ./firmwire.py --consecutive-ports 10000 modem.bin
```

Coverage-guided fuzzing of a protocol handler with AFL++, restoring a pre-built snapshot so the long modem boot is paid only once:

```bash
$ afl-fuzz -i in -o out -U -- \
    ./firmwire.py --restore-snapshot fuzz_base \
    --fuzz gsm_cc --fuzz-input @@ modem.bin
```

Persistent-mode fuzzing for higher throughput on stateful firmware:

```bash
$ afl-fuzz -i in -o out -U -- \
    ./firmwire.py --restore-snapshot fuzz_base \
    --fuzz gsm_cc --fuzz-input @@ --fuzz-persistent 1000 modem.bin
```

Replay/triage a single crashing input with logging for root-cause analysis:

```bash
$ ./firmwire.py --restore-snapshot fuzz_base \
    --fuzz-triage gsm_cc --fuzz-input ./crash.bin modem.bin
```

??? example "Notes from the documentation"
    ```
    # ./firmwire.py modem.bin auto-recognizes the firmware, unpacks it,
    #   and selects a loader + machine.
    # Snapshots (fuzz_base) are required: modem boot is slow and AFL++
    #   would otherwise time out.
    # Fuzz harnesses (e.g. gsm_cc, GSM Call Control) are built with the
    #   "modkit" and talk to AFL++ via hypercalls.
    # Supported: a subset of Samsung Shannon and MediaTek (MTK) images.
    ```

FirmWire is the safe environment in which to study disclosed baseband bugs such as [exynos-modem-internet-to-baseband-rce-cve-2023-24033.md](exynos-modem-internet-to-baseband-rce-cve-2023-24033.md) and [exynos-modem-internet-to-baseband-rce-cve-2023-26496-cve.md](exynos-modem-internet-to-baseband-rce-cve-2023-26496-cve.md) without touching live networks.

## Detection

FirmWire is a **defensive analysis tool**, not an attack, so "detection" here means using it to *find* baseband vulnerabilities before adversaries do:

- **Coverage-guided fuzzing** of protocol handlers surfaces memory-corruption bugs (the same SDP/IMS parser class as the Exynos CVEs) as reproducible crashes.
- **Snapshot + triage replay** (`--fuzz-triage`) gives deterministic root-cause analysis and lets defenders confirm whether a vendor patch actually closes a crashing input.
- Vendors and researchers can integrate FirmWire harnesses into CI to regression-test baseband images for known bug classes.

## Mitigation

- **Adopt rehosting/fuzzing in the SDLC.** The architectural takeaway is that baseband firmware *can* be fuzzed despite being proprietary; vendors should fuzz protocol parsers (GSM/LTE/IMS message handlers) pre-release.
- **Fix and regression-test** crashes FirmWire finds, prioritizing remotely-reachable parsers.
- **Combine with sanitized emulation** approaches for deeper bug-finding — see [basesafe-baseband-sanitized-fuzzing-through-emulation.md](basesafe-baseband-sanitized-fuzzing-through-emulation.md) and [emulating-samsung-s-baseband-for-security-testing.md](emulating-samsung-s-baseband-for-security-testing.md).

## References

- [FirmWire: Transparent Dynamic Analysis for Cellular Baseband Firmware (NDSS 2022, PDF)](https://www.ndss-symposium.org/wp-content/uploads/2022-136-paper.pdf)
- [FirmWire — official documentation](https://firmwire.github.io/docs/index.html)
- [FirmWire — fuzzing guide](https://firmwire.github.io/docs/fuzzing.html)
- [FirmWire/FirmWire — GitHub repository](https://github.com/FirmWire/FirmWire)
