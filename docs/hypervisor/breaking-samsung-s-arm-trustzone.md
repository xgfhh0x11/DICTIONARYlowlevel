# Breaking Samsung's ARM TrustZone (Kinibi monitor-mode code execution)

> A chained privilege escalation from a compromised trustlet, through the Kinibi secure OS, up to EL3/monitor-mode code execution on Samsung devices — exploiting insufficiently validated trustlet command handlers.

## Mechanism

!!! note "Why the boundary breaks"
    ARM TrustZone layers privilege: normal world → **secure userland
    (trustlets)** → **secure OS (Kinibi / Trustonic microkernel)** → **secure
    monitor (EL3, ARM Trusted Firmware)**. Trustlets process untrusted
    normal-world data through MCP/SMC fastcall command handlers, so "the attack
    surface of the whole trustlet amounts to that of the command handlers" —
    which insufficiently validate input. Each layer trusts the one below it, so a
    memory-corruption bug in a trustlet handler is the first link in a chain that
    walks **up** the privilege ladder: trustlet → secure driver → Kinibi kernel →
    EL3. The crossed invariant at each step is that a higher-privileged secure
    component must not be subvertible by data/IPC from the layer it serves.

## Walkthrough

Conceptual escalation chain from the Black Hat USA 2019 (Quarkslab) research;
illustrative, no weaponized exploit.

1. **Trustlet compromise.** Exploit a memory-corruption bug in a trustlet's
   command handler (reachable by sending crafted command buffers from the normal
   world).

2. **Secure-driver compromise.** From the controlled trustlet, exploit IPC
   handlers in a higher-privileged **secure driver** (which exposes additional
   SVCs and memory-mapping primitives).

3. **Kinibi kernel compromise.** Pivot into the Kinibi microkernel, which owns
   the SMC handlers and the Run-Time Manager (RTM) governing IPC/process
   lifecycle.

4. **EL3 / monitor-mode execution.** Modify the SMC handlers registered via the
   ATF runtime-service structures (referenced by OEN) to achieve code execution
   in monitor mode (EL3) — the highest privilege on the SoC.

## Detection

- **Audit:** Trustlet/secure-driver command handlers that copy or dereference
  normal-world data without strict length/type validation are the primary sink;
  fuzz fastcall interfaces.
- **Integrity:** Monitor the integrity of ATF runtime-service / SMC handler
  tables — unexpected modification of EL3 dispatch structures is a strong signal.

## Mitigation

- **Patch:** The issues were reported to Samsung; apply the resulting firmware
  fixes (input validation in trustlet/driver handlers, hardened IPC).
- **Architecture:** Reduce trustlet attack surface and apply privilege
  separation within the secure world (cf. REZONE) so a single trustlet bug does
  not reach EL3.

## References

- [Breaking Samsung's ARM TrustZone — Black Hat USA 2019 slides](https://i.blackhat.com/USA-19/Thursday/us-19-Peterlin-Breaking-Samsungs-ARM-TrustZone.pdf)
- [A Deep Dive Into Samsung's TrustZone (Part 1) — Quarkslab](https://blog.quarkslab.com/a-deep-dive-into-samsungs-trustzone-part-1.html)
