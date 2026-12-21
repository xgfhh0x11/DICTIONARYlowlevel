# NetCAT (CVE-2019-11184)

> A network-based cache side channel: by abusing Intel DDIO (which lets NICs write into the last-level cache) together with RDMA, a remote attacker can Prime+Probe the LLC and recover SSH keystroke timing without any code on the target.

## Mechanism

!!! note "Bug class / invariant"
    Intel **Data-Direct I/O (DDIO)** is a server performance feature that lets
    PCIe/network devices DMA directly into a portion of the CPU's **last-level
    cache (LLC)** instead of going to DRAM, cutting latency for incoming packets.
    The side-channel invariant: *the LLC is now a resource shared between the CPU
    cores and the network card*, and the **occupancy of that DDIO cache region is
    observable from the network**.

    When a remote peer sends a packet, whether the corresponding buffer is served
    from the DDIO cache region or evicted to DRAM changes the round-trip latency.
    NetCAT turns this into a remote [Prime+Probe](prime-probe.md): the attacker
    fills the DDIO-allocated LLC ways with its own RDMA writes, then measures
    which of its lines were evicted by the victim's network/cache activity.

    The security boundary crossed is the network/compute isolation boundary —
    a host on the same RDMA fabric infers *intra-server* cache state, and from it
    the timing of the victim's keystrokes, **without executing code on the
    target**. This is the network analogue of local cache attacks like
    [Flush+Reload](flush-reload.md), and is related in spirit to remote leakage
    work such as [NetSpectre](netspectre.md).

## Walkthrough

Conceptual reproduction from the VUSec NetCAT project page and the
*NetCAT: Practical Cache Attacks from the Network* (IEEE S&P 2020) paper.

1. **Establish an RDMA channel.** The attacker and victim share an RDMA-capable
   network (common in datacenters). RDMA gives the attacker precise, low-jitter
   control over where its packets land in the server's memory/cache — the
   property NetCAT needs to build an eviction set remotely.

2. **Reverse-engineer the DDIO region.** DDIO by default dedicates a limited
   subset of LLC ways to inbound I/O. The attacker profiles these ways from the
   network to construct a remote eviction set targeting the DDIO portion of the
   LLC.

3. **Remote Prime+Probe.**

   ```text
   prime:  RDMA-write attacker buffers to fill the DDIO LLC ways
   wait:   victim's NIC activity (e.g. an SSH packet) touches the same ways
   probe:  RDMA-read the attacker buffers, time each access
           slow access  -> attacker line evicted -> victim was active
   ```

4. **Recover keystroke timing.** In an interactive SSH session each keypress
   produces a packet; inter-packet arrival times leak typing patterns. NetCAT
   measures these timings purely from cache-occupancy probing and feeds them to a
   [keystroke-timing](keystroke-timing-attack.md)-style classifier to infer
   typed characters.

!!! warning
    This is a catalogue entry. It omits the precise eviction-set construction,
    DDIO way counts, and timing thresholds. Reproduce only against systems you are
    authorized to test.

## Detection

- **RDMA traffic anomalies:** sustained, structured RDMA read/write patterns to a
  small set of addresses (the eviction set) from an untrusted peer, with timing
  measurement behaviour, are the clearest network signal.
- **NIC/fabric telemetry:** unusually high RDMA operation rates or repeated
  probing of the same memory regions; correlate with RoCE/InfiniBand counters.
- **Host-side**, NetCAT runs no code on the victim, so EDR has little to see;
  detection is primarily at the network/fabric layer and via DDIO/PMon
  monitoring of LLC I/O occupancy if available.
- Treat interactive-protocol packet-timing exposure (SSH, RDP) over an RDMA
  segment as a leakage indicator.

## Mitigation

- **Disable DDIO** (or restrict it per-PCIe-port via IIO configuration) on hosts
  exposed to untrusted RDMA peers — Intel's primary guidance.
- **Disable / segment RDMA.** Do not expose RDMA to untrusted networks; isolate
  RDMA fabrics to trusted tenants only.
- **Network segmentation & access control:** Intel recommends limiting direct
  access from untrusted networks when DDIO and RDMA are enabled.
- **Defense-in-depth for keystroke leakage:** add timing noise / batching to
  interactive sessions; the underlying SSH keystroke-timing channel predates
  NetCAT.
- Intel rated CVE-2019-11184 low severity (CVSS ~2.6); coordinated disclosure was
  June 23 2019, public September 10 2019.

## References

- [NetCAT — VUSec project page](https://www.vusec.net/projects/netcat/)
- [NetCAT: Practical Cache Attacks from the Network (S&P 2020 slides PDF)](https://download.vusec.net/slides/netcat_sp20.pdf)
- [The Hacker News — NetCAT](https://thehackernews.com/2019/09/netcat-intel-side-channel.html)
- [BleepingComputer — New NetCAT Attack](https://www.bleepingcomputer.com/news/security/new-netcat-attack-can-leak-sensitive-data-from-intel-cpus/)
