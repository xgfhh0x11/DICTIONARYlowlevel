# Thunderhammer

> Induce Rowhammer bit flips from a PCIe or Thunderbolt (USB-C) peripheral by streaming precisely timed DMA TLPs into DRAM.

## Mechanism

!!! note
    A malicious PCIe peripheral — or a Thunderbolt device, since Thunderbolt tunnels
    PCIe — issues Memory Read/Write Transaction Layer Packets (TLPs) directly to host
    DRAM via DMA, hammering rows with **no code running on the host CPU**. The
    invariant Thunderhammer establishes: on modern DDR4, triggering flips through PCIe
    requires **precisely timed access patterns tailored to the target**, because the
    memory controller's Read/Write Pending Queues reorder and throttle requests, so a
    naive DMA loop never produces the back-to-back activations Rowhammer needs. The
    authors reverse-engineer the controller's scheduling/throttling, then craft TLP
    flows whose *effective* activation rate at the DRAM is high enough — and this can
    work even with the IOMMU (VT-d) enabled in some configurations.

## Walkthrough

From Dumitru et al. (arXiv:2509.11440, 2025; artifact at github.com/0xADE1A1DE/Thunderhammer).
The device is a **modified ZDMA** board (a pcileech-fpga device) driven by Ulf Frisk's
**pcileech** software, with the TLP transmit loop moved into hardware RTL because the
default USB software loop is too slow.

1. Attach the modified ZDMA via a PCIe slot, or via a Thunderbolt 3 chassis
   (Startech TB31PCIEX16) that tunnels PCIe.
2. Map memory: the host driver writes the DMA region base+size to the device BAR;
   DMA reads enumerate physical memory (standard pcileech capability).
3. Reverse-engineer the memory controller's request scheduling to learn the effective
   per-bank activation cadence.
4. Program the device to loop crafted read/write TLPs in hardware against a
   **many-sided (>= 8 aggressor rows)** pattern, discarding completion packets.
5. Hammer, then dump victim regions and scan for flips.

!!! warning
    Default (double-sided) pcileech could **not** flip DDR4 in their tests; many-sided
    patterns of **at least 8 aggressor rows** were required. Software-looped pcileech
    sends a request ~every **117 ns**; the hardware-looped modified ZDMA reaches a Read
    TLP every **~16.2 ns**, with a stated need of ~50K accesses per aggressor over 50+
    aggressors.

??? example "Repo control commands (from the artifact README)"
    ```
    pcileech.exe tlp -in 2000100180800001000000018701E000 -vvv   # START
    pcileech.exe tlp -in 20001001200003010000000183878000 -vvv   # INTERVAL
    pcileech.exe tlp -in 20001001400003010000000183F14000 -vvv   # END
    pcileech.exe tlp -in FF0000000000000000000000 -vvv -tlpwait 10  # BAR dump via Thunderbolt
    ```
    Demonstrated on a DDR3 target (Mac mini, Thunderbolt 2) and DDR4 targets
    (Gigabyte Z170X / i7-7700). This is an arXiv preprint; treat the venue as not yet
    peer-reviewed.

## Detection

DMA-driven hammering bypasses the cores, so CPU performance-counter detectors do not
see the activations; PCIe-fabric request-rate monitoring is the more plausible signal.

## Mitigation

The Thunderhammer-specific defense is **limiting TLP request rates** of PCIe peripherals
in the Root Complex or switches (noting that rate limits do not necessarily limit
bandwidth via larger payloads). General Rowhammer defenses partly apply: ECC and
Copy-on-Flip reduce but do not eliminate flips; doubling the refresh rate (DDR5 already
moves 64 ms -> 32 ms); and screening DIMMs with tools such as Blacksmith / Rowhammer-test.

## References

- [Thunderhammer: Rowhammer Bitflips via PCIe and Thunderbolt (USB-C) (arXiv:2509.11440)](https://arxiv.org/abs/2509.11440)
- [Thunderhammer artifact repository (GitHub)](https://github.com/0xADE1A1DE/Thunderhammer)
