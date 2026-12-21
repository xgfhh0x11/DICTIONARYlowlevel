# QEMU LSI53C895A SCSI infinite loop (CVE-2019-12068)

> A crafted SCSI script can drive the emulated LSI53C895A controller into an unterminated execution loop, pinning a host CPU and hanging QEMU (guest-to-host DoS).

## Mechanism

!!! note "Bug class: unbounded guest-driven interpreter loop (no progress/termination bound)"
    The LSI53C895A is a scriptable SCSI controller: the guest places a small
    "SCRIPTS" program in memory and the device executes it. QEMU emulates this
    in `lsi_execute_script()`, a loop that fetches the opcode at the script
    pointer `s->dsp`, acts on it, and advances `s->dsp` to the next instruction.

    The **invariant the interpreter must enforce** is *forward progress with a
    bounded total cost per invocation*. The original loop terminated only on
    certain instruction outcomes; **no-op / empty opcodes did not reliably break
    the loop or were not counted toward any limit.** A guest can craft a script
    (or arrange memory) such that the interpreter keeps fetching opcodes that
    neither make meaningful progress nor hit an exit condition.

    Because the whole loop runs synchronously inside the QEMU vCPU/IO thread, an
    unterminated script never yields control: one host CPU spins at 100% and the
    VM (and that QEMU thread) becomes unresponsive. The boundary is crossed
    because **the guest fully authors the program the host blindly interprets**,
    and the host trusted that a legitimate script eventually terminates.

## Walkthrough

Conceptual reproduction based on the upstream patch series.

1. The guest programs the LSI controller to execute a SCRIPTS program whose
   instruction stream does not converge to a terminating opcode (e.g. a run of
   no-op/empty opcodes the old loop neither bounded nor exited on).

2. The guest starts script execution; QEMU enters `lsi_execute_script()`.

??? example "Conceptual loop shape (logical fragments, not an exploit)"
    ```text
    # Emulator side (paraphrased, pre-fix):
    while (true) {
        insn = fetch_opcode(s->dsp);   # read next SCRIPTS opcode
        dispatch(insn);                # some opcodes don't terminate the run
        s->dsp = next(s->dsp);         # advance pointer
        # ...no per-invocation instruction cap -> can spin forever
    }
    ```

3. With an opcode stream that never reaches an exit condition, the loop runs
   indefinitely; the host thread is stuck and the VM hangs.

!!! warning "DoS, not corruption"
    This is purely an availability bug: there is no memory write primitive here.
    The damage is a wedged host thread / CPU exhaustion, which on shared hosts
    can degrade co-tenant VMs.

The fix bounds the interpreter: it introduces an instruction count limit
(`LSI_MAX_INSN`, 10000) and exits the loop once that many instructions —
including no-ops — have been executed, raising an illegal-instruction interrupt
(`LSI_DSTAT_IID`), disconnecting, and halting the script:

```c
/* Conceptual shape of the upstream fix (paraphrased) */
if (insn_processed++ > LSI_MAX_INSN) {   /* LSI_MAX_INSN == 10000 */
    /* treat as illegal: raise DSTAT.IID, disconnect, stop running */
    lsi_script_dma_interrupt(s, LSI_DSTAT_IID);
    break;
}
```

## Detection

!!! note "Host and telemetry signals"
    - **CPU pinning:** a QEMU thread stuck at ~100% CPU with no I/O progress;
      `perf top` / a profiler on the host shows time concentrated in
      `lsi_execute_script` and its dispatch helpers.
    - **Guest hang:** the affected VM stops responding while the QEMU process
      stays alive (distinguishes this from the crash-style DoS CVEs).
    - **Anomaly:** a guest issuing large/looping LSI SCRIPTS activity, or LSI
      DMA from devices that should be idle, is suspicious.
    - **Watchdog:** host-level "VM unresponsive but process running" alerts
      correlated to a single tenant suggest a guest-driven spin loop.

## Mitigation

!!! note "Remediation"
    - **Patch:** upgrade to a QEMU build with the "scsi: lsi: exit infinite loop
      while executing script (CVE-2019-12068)" fix (`LSI_MAX_INSN` cap), or a
      distro backport (Oracle/EulerOS and others shipped it).
    - **Reduce attack surface:** prefer `virtio-scsi`/`virtio-blk` over the
      legacy `lsi53c895a` controller; do not expose the LSI model to guests that
      do not require it.
    - **Resource isolation:** pin/limit QEMU CPU with cgroups (`cpu.max`) so a
      spinning thread cannot starve co-located workloads; supervise for
      hung-VM conditions and restart.
    - **Confinement:** standard `svirt`/seccomp hardening to keep impact scoped
      to the offending instance.

## References

- [Upstream patch: "scsi: lsi: exit infinite loop while executing script (CVE-2019-12068)"](https://lists.gnu.org/archive/html/qemu-devel/2019-08/msg01518.html)
- [Rapid7 — Oracle Linux CVE-2019-12068](https://www.rapid7.com/db/vulnerabilities/oracle_linux-cve-2019-12068/)
- [Tenable EulerOS-SA-2020-1790 (CVE-2019-12068)](https://www.tenable.com/plugins/nessus/138009)
- [Related: QEMU ColdFire FEC infinite loop](qemu-coldfire-fec-infinite-loop.md)
- [Related: QEMU e1000 TX descriptor infinite loop](qemu-e1000-tx-descriptor-infinite-loop.md)
