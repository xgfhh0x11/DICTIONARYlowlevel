# Hyper-V IDE emulator guest-to-host escape

> CVE-2018-0959: a guest-to-host escape in Hyper-V's emulated IDE/ATAPI storage controller inside the user-mode VM Worker Process (`vmwp.exe`). Insufficient validation of guest-controlled I/O-port data leads to memory corruption in the host worker process. Detailed publicly by Joe Bialek (MSRC) at Black Hat 2019.

## Mechanism

!!! note "Bug class and boundary"
    **Component:** the emulated IDE storage controller in the **VM Worker Process** (`vmwp.exe`), specifically the storage-emulation code (publicly described as living in the `vmEmulatedStorage.dll` module, handler `IDEControllerDevice::NotifyIoPortWrite`). One `vmwp.exe` runs per VM in the host's root partition.

    **Trust boundary:** **guest partition → host user-mode worker process**. A guest executes privileged I/O-port instructions; those port accesses are intercepted and delivered (via the VID message path) to the host-side device emulator. Corrupting `vmwp.exe` means executing in the context that owns the VM on the host — a genuine guest-to-host VM escape (escape the VM boundary into the root partition's emulation process).

    **Vuln class:** insufficient input validation / missing bounds checking on guest-controlled data reaching the IDE controller's I/O-port write handler, leading to memory corruption. The Black Hat 2019 talk ("Exploiting the Hyper-V IDE Emulator to Escape the Virtual Machine") stresses correctly sanitizing data that arrives through the `WriteIOPort` handler — the legacy emulated-device attack surface is large and historically under-validated.

!!! warning "Same bug class, different stack"
    This is the *same emulated-IDE/ATAPI bug class* seen in other hypervisors (e.g. QEMU IDE/ATAPI issues), but the affected code here is Microsoft's `vmwp.exe` storage emulator — not QEMU. Treat the QEMU IDE notes as a conceptual analogue only.

## Walkthrough

Conceptual reproduction path from the MSRC blog and Bialek's public material (illustrative, not weaponized):

1. The guest issues writes to a legacy IDE controller I/O port (the public example uses an `OUT` to an IDE port such as `0x1f0`) with attacker-controlled data — e.g. delivered from a guest kernel driver.
2. Hyper-V intercepts the port access and forwards it as a VID message to the host. The message is dispatched to the IDE controller's port-write handler in `vmwp.exe`.
3. The handler processes the guest-supplied parameters **without sufficient bounds/validation**, so attacker-controlled values drive an out-of-range memory operation inside the worker process.
4. With careful shaping of the guest-supplied data across the emulated-storage state machine, this memory corruption is steered toward control of `vmwp.exe`.

!!! warning "Illustrative only"
    The fragment below shows only the *trigger surface* — a guest port write reaching the host handler. It is not an exploit; the corruption-to-control steps are intentionally omitted. Exact offsets/state-machine fields beyond the cited public sources are unverified.

??? example "Trigger surface (illustrative)"
    ```asm
    ; Guest side: drive attacker-controlled data into the IDE I/O port.
    ; (From the public description of the trigger; not a full exploit.)
    mov  dx, 0x1f0          ; legacy IDE data/command port range
    mov  eax, 0x41414141    ; attacker-controlled value
    out  dx, eax            ; intercepted -> VID message -> vmwp.exe IDE handler
    ```
    ```text
    Host side (conceptual): IDEControllerDevice::NotifyIoPortWrite in the
    vmEmulatedStorage emulator consumes the guest-supplied parameters with
    insufficient validation -> out-of-bounds / corrupting memory operation
    in the vmwp.exe address space.
    ```

5. **Patch:** Microsoft added proper input validation / bounds checking in the IDE controller handler so guest-supplied I/O-port parameters are sanitized before use (shipped in the corresponding 2018 security update for CVE-2018-0959).

## Detection

- **Patch state:** confirm the security update addressing CVE-2018-0959 is installed; on legacy/long-lived hosts verify the `vmEmulatedStorage`/`vmwp.exe` binaries reflect the patched build.
- **Worker-process integrity:** monitor for `vmwp.exe` crashes or exceptions, especially correlated with a specific guest performing unusual low-level IDE/ATAPI I/O. Per-VM `vmwp.exe` crashes are a strong signal of emulation-layer corruption.
- **Guest behavior:** flag guests issuing anomalous raw IDE port I/O (e.g. via custom kernel drivers) that does not match normal storage-driver patterns.
- **Reduce surface:** where a VM does not need legacy IDE, prefer SCSI/synthetic devices and a Generation 2 VM (no legacy emulated IDE), shrinking this attack surface entirely.

## Mitigation

- **Apply the CVE-2018-0959 security update** — the authoritative fix that adds validation to the IDE controller I/O-port handler.
- **Prefer Generation 2 VMs / synthetic SCSI storage** where possible: Gen 2 VMs drop the legacy emulated IDE controller, removing this emulator from the attack surface. For Gen 1 VMs, treat the emulated IDE/ATAPI path as legacy attack surface.
- **Defense-in-depth:** keep guests untrusted-by-default; isolate multi-tenant hosts; monitor `vmwp.exe` stability and guest I/O behavior as above.

## References

- [MSRC blog — Attacking the VM Worker Process](https://www.microsoft.com/en-us/msrc/blog/2019/09/attacking-the-vm-worker-process)
- [Black Hat USA 2018 — A Dive into Hyper-V Architecture & Vulnerabilities (Joe Bialek & Nicolas Joly, slides)](https://github.com/microsoft/MSRC-Security-Research/blob/master/presentations/2018_08_BlackHatUSA/A%20Dive%20in%20to%20Hyper-V%20Architecture%20and%20Vulnerabilities.pdf)
- [Talk — Exploiting the Hyper-V IDE Emulator to Escape the Virtual Machine (Joe Bialek)](https://www.conferencecast.tv/talk-20274-exploiting-the-hyper-v-ide-emulator-to-escape-the-virtual-machine)
- [awesome-hyper-v-exploitation (resource index)](https://github.com/shogunlab/awesome-hyper-v-exploitation)
