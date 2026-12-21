# Hyper-V IDE/storage emulator guest-to-host RCE (CVE-2018-0959)

> A guest-to-host RCE in the Hyper-V worker-process emulation path where unvalidated guest-supplied input to a device/instruction emulator corrupts host (parent partition) state.

## Mechanism

!!! note "Bug class / invariant"
    Hyper-V splits a guest into a *child partition* and runs most synthetic-device and
    legacy-device emulation in a **per-VM user-mode worker process** (`vmwp.exe`) inside
    the *parent partition*, backed by kernel components (VID, VMBus, the hypervisor).
    The security invariant is that **the worker process must treat every byte coming from
    the guest as fully untrusted** before acting on it.

    CVE-2018-0959 is an **improper-input-validation** (CWE-20) flaw in that path. When a
    guest drives a legacy/emulated device or triggers an instruction the hypervisor hands
    off to software emulation, the emulator consumes guest-controlled register/descriptor/
    buffer values. If a length, index, or pointer derived from those values is used without
    a bounds or consistency check, the guest crosses the child→parent isolation boundary and
    influences host memory or control flow. The result is code execution in the context that
    services the VM, i.e. a VM escape.

The conceptual root cause is the classic emulator trust gap: software that *re-implements*
hardware behavior must re-derive all the safety checks the real hardware enforces. A missed
check on a guest-supplied size or offset turns a benign-looking I/O into an
[out-of-bounds write](../primitive/out-of-bounds-write.md) or
heap corruption primitive in the host.

## Walkthrough

!!! warning "Conceptual only"
    The steps below are a high-level model drawn from the public advisory and the Black Hat
    USA 2018 talk *"A Dive in to Hyper-V Architecture and Vulnerabilities"* (Bialek, Joly).
    No offsets, gadget chains, or working exploit are provided.

High-level logical flow as described in the public attack-surface model:

1. **Reach the emulator.** A privileged user inside the guest issues I/O (or an instruction)
   that the hypervisor cannot complete in hardware and routes to host-side emulation —
   for legacy storage this is the IDE/ATAPI path serviced by the storage stack and the
   worker process. The relevant register, port, descriptor, and buffer values are all
   attacker-chosen.
2. **Cross the trust boundary.** The host emulator parses the guest request. A field that
   *should* be range-checked (a transfer length, a buffer index, a command parameter) is
   trusted, so a malformed request drives the emulator outside the intended object bounds.
3. **Corrupt host state.** The mis-sized/mis-indexed operation writes or reads host memory
   it should not, corrupting an adjacent allocation or control structure in the worker
   process / supporting kernel component.
4. **Escalate to execution.** With host memory under influence, the attacker shapes the
   corruption into a control-flow hijack, achieving RCE in the partition that owns the VM —
   the textbook guest-to-host escape.

??? example "Why the boundary breaks (illustrative pseudo-logic)"
    ```text
    # HOST-side emulator (conceptual — not real code)
    req = read_request_from_guest()          # fully attacker-controlled
    n   = req.transfer_length                 # guest-supplied size
    # MISSING: validate n against the real buffer / device limits
    memcpy(host_buffer, req.data, n)          # n too large -> OOB write in host
    ```
    The defect is the *absence* of the validation comment line, not any single instruction.

## Detection

!!! note "Host / telemetry signals"
    - **Worker-process crashes:** repeated `vmwp.exe` faults or unexpected restarts tied to
      one VM are a strong anomaly; collect and triage WER/crash dumps from the host.
    - **Hyper-V operational logs:** `Microsoft-Windows-Hyper-V-Worker`, `-Vmms`, and
      `-Hypervisor` channels showing emulation errors, partition resets, or save/restore
      failures correlated to guest I/O bursts.
    - **EDR on the host:** alert on the per-VM worker process performing unexpected actions
      (child process creation, new handles, memory anomalies) — emulators should never spawn
      processes.
    - **Guest behavior:** a guest hammering legacy IDE/ATAPI or other emulated devices with
      malformed commands is suspicious; surface unusual storage/PIO patterns.

## Mitigation

!!! note "Patch & hardening"
    - **Apply the vendor patch.** Microsoft fixed CVE-2018-0959 in the April 2018 updates;
      keeping hosts current is the primary control.
    - **Prefer synthetic/PV devices over emulated legacy devices.** Use Generation 2 VMs
      where possible to shrink the legacy-emulation (IDE/ATAPI) attack surface.
    - **Defense-in-depth on the worker process.** Hyper-V runs per-VM emulation in a
      low-privilege, sandboxed `vmwp.exe`; keep host mitigations (CFG, ACG, etc.) enabled so
      a memory bug is harder to convert into reliable execution.
    - **Isolate / least-privilege the host.** Treat the Hyper-V host as a high-value boundary;
      restrict who can run untrusted guests and limit host management exposure.
    - **Engage the Hyper-V bounty surface** for proactive hardening of the same emulation paths.

## References

- [NVD — CVE-2018-0959](https://nvd.nist.gov/vuln/detail/CVE-2018-0959)
- [Microsoft Support — Hyper-V RCE security update (April 10, 2018)](https://support.microsoft.com/en-us/topic/description-of-the-security-update-for-the-hyper-v-remote-code-execution-vulnerability-in-windows-server-2008-april-10-2018-6d548692-2446-4ca6-ad96-9dbdc1f68e9e)
- [Black Hat USA 2018 — "A Dive in to Hyper-V Architecture and Vulnerabilities" (slides PDF)](https://i.blackhat.com/us-18/Thu-August-9/us-18-Bialek-A-Dive-in-to-Hyper-V-Architecture-and-Vulnerabilities.pdf)
- [Microsoft Hyper-V Bounty Program](https://www.microsoft.com/en-us/msrc/bounty-hyper-v)
