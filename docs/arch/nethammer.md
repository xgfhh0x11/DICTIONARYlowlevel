# Nethammer

> The first fully remote Rowhammer attack: inducing DRAM bit flips on a target by flooding it with crafted network requests, with no attacker code running on the victim.

## Mechanism

!!! note
    Rowhammer needs an aggressor row to be activated thousands of times between
    refreshes, which normally requires the cache to be bypassed (flushes,
    non-temporal stores, or uncached memory). Nethammer's insight is that the
    *victim's own network-handling code* can supply those uncached/flushing
    accesses. Each incoming packet causes the kernel and driver to touch the same
    memory locations (e.g. a packet buffer or a lookup structure); if those
    accesses go to uncached memory, use flush/non-temporal instructions, or are
    served from DRAM because of quality-of-service cache partitioning (Intel CAT),
    a high enough packet rate hammers the corresponding rows from across the
    network.

Nethammer (Lipp, Aga, Schwarz, Gruss, Maurice, Raab, Lamster, 2018) requires no
attacker-controlled code on the target — the attacker only sends packets. The
authors flooded a victim with UDP at up to 500 Mbit/s and observed a bit flip
roughly every 350 ms, provided at least two memory accesses per request reach main
memory. It is the canonical example of the "implicit Rowhammer" model where the
victim is the confused deputy performing the hammering.

## Walkthrough

The attacker side is just a high-rate packet generator aimed at a service whose
per-packet path touches DRAM uncached:

```bash
# Saturate the victim's network path; each packet drives repeated DRAM accesses
# in the victim's receive/handler code (uncached or flushing).
sudo hping3 --udp --flood -p 9999 192.0.2.10
# or a raw UDP blaster sustaining hundreds of Mbit/s
```

The amplification condition (from the paper) is what makes it work:

```text
Requirement: >= 2 memory accesses per network request served from main memory
Trigger via : uncached memory, clflush/non-temporal stores in the handler,
              or cache eviction forced by Intel CAT (cache QoS) partitioning
Observation : ~1 bit flip per ~350 ms at ~500 Mbit/s UDP in the authors' setup
```

Because the flips land in whatever DRAM rows neighbor the hammered buffers, the
attacker generally pairs Nethammer with a way to detect when a flip has corrupted
something exploitable (crashes, altered responses), turning remote bit flips into
denial of service or, with massaging, targeted corruption.

## Detection

Detectable as an abnormal sustained packet flood combined with rising
correctable/uncorrectable ECC error counts or unexplained crashes. DRAM
activation-rate counters and ECC logs are the clearest signals.

## Mitigation

- ECC with scrubbing, TRR/PRAC, and increased refresh rates reduce flips.
- Avoiding uncached / non-temporal / flushing accesses in hot network paths
  removes the hammering primitive.
- Rate limiting and not exposing single-packet-per-DRAM-access handlers to
  untrusted networks raises the cost.

## References

- [Nethammer: Inducing Rowhammer Faults through Network Requests (arXiv:1805.04956)](https://arxiv.org/abs/1805.04956)
- [Nethammer PDF (arXiv)](https://arxiv.org/pdf/1805.04956)
