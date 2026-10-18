# PACStack: an Authenticated Call Stack

> A return-address protection that chains a Pointer Authentication Code (PAC) per stack frame, so every return address is cryptographically bound to the entire call history — a software shadow-stack equivalent without dedicated hardware.

## Mechanism

!!! note "Why it works"
    Classic backward-edge defenses either copy return addresses to a separate
    **shadow stack** (extra memory, needs isolation) or sign each return address
    independently with [PAC](pac.md). Independent signing is weak: the modifier
    used for the PAC is reused across frames, so an attacker who can read a valid
    signed return address can *replay* or *transplant* it to another frame.

    PACStack builds an **authenticated call stack (ACS)** instead. The key idea
    is a **chain of MACs**: the PAC computed for frame *N*'s return address uses
    the *previous* frame's authentication token as its modifier. Conceptually:

    ```
    auth_token_N = PAC( return_addr_N , auth_token_{N-1} , secret_key )
    ```

    Because each token depends on the one before it, the running token is a
    cryptographic accumulator over the whole call history. A single forged or
    swapped return address breaks the chain, and the mismatch surfaces at the
    next authenticated return.

    The running token is kept in a **reserved register** (not spilled in a
    forgeable way), and the token bits are **masked** so the value an attacker
    can observe in memory does not reveal the secret accumulator — preventing the
    token from leaking via memory disclosure. This is what makes substitution
    fail: even a return address copied *with* its valid token authenticates
    against the *current* chain position, whose incoming token differs.

## Walkthrough

High-level, drawn from the paper's description of the prologue/epilogue
instrumentation. ARMv8.3-A PAC instructions are used:

**1. Function prologue — extend the chain.** Sign the return address (`x30`)
using the current chained token as the PAC modifier:

```text
; x30 = return address, x_chain = current auth token
PACIA  x30, x_chain        ; auth_token_N folds in return addr + prior token
; store/keep the new token; spill protected x30 as needed
```

**2. Function epilogue — verify and unwind.** Authenticate the return address
against the same chained token before branching:

```text
AUTIA  x30, x_chain        ; recompute & compare; corrupt token -> fault
RET                        ; or BR x30 on success
```

**3. Substitution fails by construction.** An attacker who lifts
`(return_addr, token)` from a deep frame and writes it into a shallower frame
hits a different incoming chain value, so `AUTIA` recomputes a different MAC and
the CPU faults.

??? example "Why a single forgery cascades"
    Tampering with any one frame changes that frame's contribution to the
    accumulator. Every authenticated return *after* that point recomputes a
    token that no longer matches, so the corruption is detected even if the
    immediate frame happened to pass — there is no isolated, independently
    forgeable return address.

## Detection

- **Authentication-failure faults.** A failed `AUTIA`/`AUTIB` produces a
  poisoned pointer; the subsequent branch/dereference faults
  (`SIGSEGV`/`SIGILL` on Linux, a `BRK`/translation fault on bare metal). A
  burst of such faults clustered on return edges is a strong signal of
  backward-edge tampering or a ROP attempt.
- **Crash telemetry.** EDR/host crash reporters that capture faulting
  instruction and fault class can flag PAC-auth failures distinctly from
  ordinary null derefs.
- **Repeated short-lived crashes** of the same protected binary suggest an
  attacker probing for a PAC signing/oracle
  before defeating the chain.

## Mitigation

PACStack *is* a hardening mechanism — deploy it as a backward-edge defense on
ARMv8.3-A+ hardware via the research LLVM toolchain.

- **Deploy alongside, not instead of, other PAC defenses.** Pair with
  forward-edge protection ([PARTS](parts-pointer-integrity-using-arm-pointer-authentication.md)
  or platform `pac-ret`) and with [BTI](arm-branch-target-identification.md) to
  cover indirect calls.
- **Protect the secret state.** Security rests on the PA key and the in-register
  chained token staying confidential; ensure the masking is intact and the
  token is never spilled in a recoverable form.

!!! warning "Known caveats"
    PACStack depends on PA hardware secrecy. Speculative side-channels against
    PAC verification — e.g. PACMAN — can in principle forge a PAC
    without crashing, undermining the chain. Signing/verification gadgets left
    in the address space (PAC signing-gadget bypass)
    are also a residual risk. Reported overhead is small (~3%), but ACS only
    protects the backward edge.

## References

- Liljestrand, Nyman, Gunn, Ekberg, Asokan. *PACStack: an Authenticated Call
  Stack.* USENIX Security 2021. —
  <https://www.usenix.org/conference/usenixsecurity21/presentation/liljestrand>
- PACStack paper (preprint, arXiv:1905.10242). —
  <https://arxiv.org/abs/1905.10242>
- Project page. — <https://pacstack.github.io/>
