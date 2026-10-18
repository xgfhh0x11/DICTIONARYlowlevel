# SRSO mitigation (Speculative Return Stack Overflow)

> SRSO / "Inception" (CVE-2023-20569) lets a non-architectural CALL plant a Return Address Predictor entry that steers a later RET into an attacker-chosen gadget; the Linux mitigation forces every kernel RET to speculate to a controlled "safe return".

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

AMD CPUs (Zen 1–4, families 0x17 and 0x19) predict the target of a `RET`
using a **Return Address Predictor (RAP)** — effectively the Return Stack
Buffer / Return Address Stack. Normally a `CALL` pushes the return target
into this structure and the matching `RET` pops it.

The SRSO flaw is that a **non-architectural CALL** — an instruction the
front end *predicts* to be a CALL even though it is not actually a CALL on
the architectural path — can create an entry in the RAP. A subsequent
`RET` can then be predicted to that attacker-influenced entry. Combined
with Branch Target Buffer (BTB) poisoning, an attacker who can run code on
the host can make a kernel `RET` *speculatively* jump to a disclosure
gadget, leaking privileged memory through a microarchitectural side
channel. This is a local attack: it cannot be mounted remotely or from one
VM against another, and it requires detailed knowledge of the target
layout.

The Linux mitigation re-establishes the invariant that **every kernel
return speculates to a controlled, safe location** rather than to an
attacker-poisoned prediction. It does this by routing returns through
`__x86_return_thunk`, which forces the CPU to mispredict every function
return into a known "safe return" sequence (analogous in spirit to the
return-thunk approach used for Retbleed). On Zen 3/4 the implementation
uses deliberate BTB aliasing between an "untrain" routine
(`srso_alias_untrain_ret()`) and a "safe return" routine
(`srso_alias_safe_ret()`) so that any poisoned RAP/BTB entry is evicted
before a real return can consume it.

Several policy points trade safety against cost:

- **microcode** — apply the extended-IBPB microcode only (hardware-level
  help, no return thunk).
- **safe-ret** (default) — software return-thunk mitigation as above.
- **ibpb** — issue an Indirect Branch Prediction Barrier on privilege
  transitions.
- **ibpb-vmexit** — issue IBPB only on VM exits (protect the host from
  guests).
- **off** — disable the mitigation.

## Walkthrough

Check whether the running CPU is affected and how it is mitigated:

```bash
cat /sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow
```

Example outputs:

```
Mitigation: Safe RET
```

```
Vulnerable: Safe RET not enabled
```

```
Not affected
```

Inspect / set the boot policy via the kernel command line parameter
`spec_rstack_overflow=`:

```bash
grep -o 'spec_rstack_overflow=[a-z-]*' /proc/cmdline
```

Valid values:

```
spec_rstack_overflow=microcode
spec_rstack_overflow=safe-ret      # default
spec_rstack_overflow=ibpb
spec_rstack_overflow=ibpb-vmexit
spec_rstack_overflow=off
```

Confirm the CPU family/model is in the affected range (Zen 1–4 ⇒
family 0x17 or 0x19):

```bash
grep -m1 -E 'cpu family|model name' /proc/cpuinfo
```

Example:

```
cpu family	: 25
model name	: AMD EPYC ... 
```

(family 25 == 0x19 == Zen 3/Zen 4.)

To observe the return-thunk symbols that implement Safe RET on an affected
kernel:

```bash
sudo grep -E 'srso_(alias_)?(untrain|safe)_ret|__x86_return_thunk' /proc/kallsyms
```

(Requires `kptr_restrict=0` to show real addresses — see
[kptr-restrict](kptr-restrict.md).)

## Detection

- `/sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow` is the
  authoritative status string.
- A value of `Vulnerable` or `Vulnerable: Safe RET not enabled` indicates
  the mitigation is missing or disabled.

## Mitigation

- Keep `spec_rstack_overflow=safe-ret` (the default) on affected AMD Zen
  1–4 hardware, and apply the AMD microcode update for the extended IBPB.
- On hypervisor hosts, consider `ibpb-vmexit` to protect the host from
  guests at lower cost than full IBPB.
- Related return/branch speculation defenses:
  [retbleed-return-thunk](retbleed-return-thunk.md),
  [indirect-branch-prediction-barrier](indirect-branch-prediction-barrier.md),
  [retpoline](retpoline.md).

## References

- [Speculative Return Stack Overflow (SRSO) — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/srso.html)
- [AMD: A Note About the Potential Speculative Return Stack Overflow (SRSO) Vulnerability](https://www.amd.com/en/blogs/2024/a-note-about-the-potential-speculative-return-stac.html)
- [Phoronix: AMD Posts New Linux Mitigation Handling For SRSO/Inception](https://www.phoronix.com/news/AMD-New-SRSO-Inception-Linux)
