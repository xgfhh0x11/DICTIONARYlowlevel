# Cachegrab (TrustZone cache attack tool)

> NCC Group's open-source tool for performing and visualizing trace-driven Prime+Probe cache attacks against secure-world software on TrustZone-enabled ARMv8 (AArch64) cores.

## Mechanism

!!! note "Why a shared cache breaks TrustZone isolation"
    On ARMv8 the secure world and the non-secure world commonly **share the
    same physical caches**. TrustZone enforces a security boundary on memory
    *contents*, but not on the *microarchitectural footprint* a secure-world
    computation leaves behind. When secure-world code runs, it evicts and
    refills cache lines; those evictions are observable from the non-secure
    world by measuring which of the attacker's own lines were displaced. A
    privileged non-secure attacker (e.g. kernel/root) can therefore mount a
    classic **Prime+Probe** attack across the world boundary: prime the cache
    with attacker data, invoke the secure-world victim, then probe to learn
    which sets the victim touched. Because the set/line index a victim accesses
    depends on its secret-dependent memory accesses, the cache trace leaks the
    secret. Cachegrab additionally reads ARMv8 **performance counters**
    directly to record cache-refill and branch-misprediction events, turning a
    coarse timing channel into a richer per-invocation trace.

## Walkthrough

Cachegrab is structured as three components:

- a **kernel module** (`module/`) that drives the attack and reads the cache /
  performance-counter state on the device,
- the **Cachegrab server and shim library** (`server/`) that invokes the
  victim code and streams samples, and
- a **client** (`client/`) — a Python module plus GUI — that ingests samples
  through a source → filter → analyzer pipeline to reconstruct and visualize
  traces.

A typical Android deployment rebuilds the kernel with loadable-module support,
loads the module, and forwards the server port back to the analysis host:

```sh
# Rebuild the target kernel with CONFIG_MODULES and CONFIG_MODULE_UNLOAD
insmod cachegrab.ko                 # load the collection module on-device
adb forward tcp:8000 tcp:8000       # expose the Cachegrab server to the host
```

The client then connects to the forwarded port, repeatedly triggers the victim
through the server, and collects a Prime+Probe trace per invocation. Aligning
many traces (trace-driven analysis) reveals secret-dependent access patterns —
NCC Group used this approach to recover an ECDSA key from a secure-world
implementation in the accompanying *Hardware-Backed Heist* research.

!!! warning "Root-level, trusted-network-only research tool"
    The Cachegrab server "allows the attacker to specify arbitrary shell
    commands to invoke the victim code," and those commands run with **root
    privileges** over an HTTP interface. The device under test must be kept on
    a trusted, isolated network. This is offensive research tooling intended
    for evaluating TrustZone implementations on hardware you own.

## Detection

This is an attacker tool; "detection" here means hardening the victim. Secure-world
crypto that branches or indexes memory on secret data will produce a
distinguishable Prime+Probe trace. Evaluate trusted-application code for
secret-dependent cache footprints using exactly this kind of tracing.

## Mitigation

- Implement secure-world cryptography in **constant-time, constant-cache-access**
  form (no secret-dependent branches or table indices).
- Flush or partition shared caches across world switches where the threat model
  warrants it.
- Restrict non-secure access to performance counters that expose secure-world
  cache events.

## References

- [nccgroup/cachegrab (GitHub)](https://github.com/nccgroup/cachegrab)
- [NCC Group: Hardware-Backed Heist — Extracting ECDSA Keys from Qualcomm's TrustZone (PDF)](https://www.nccgroup.com/media/xw4fmndo/_hardwarebackedheist.pdf)
- [34C3: Microarchitectural Attacks on Trusted Execution Environments (media.ccc.de)](https://media.ccc.de/v/34c3-8950-microarchitectural_attacks_on_trusted_execution_environments)
