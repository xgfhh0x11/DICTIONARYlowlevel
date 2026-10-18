# Retbleed return thunk (jmp2ret)

> Retbleed mitigation: replace every `ret` with a `jmp` to a single return thunk that first **untrains** the branch predictor (`UNTRAIN_RET` / `zen_untrain_ret`), so speculative return-target injection (Retbleed, CVE-2022-29900 / CVE-2022-29901) can no longer steer returns to a gadget.

## Mechanism

!!! note "Why it works"
    Retbleed showed that the foundational assumption
    of [retpoline](retpoline.md) — that `ret` is predicted only from the safe
    Return Stack Buffer — is **false** on affected cores. On AMD Zen 1/1+/2 the
    `ret` predictor can be trained through the **BTB**; on certain Intel cores
    (6th–8th Gen) a generic indirect predictor can mispredict returns. An attacker
    who poisons that predictor can make a victim `ret` speculatively jump to a
    chosen gadget — exactly the Spectre v2 primitive, but through returns.

    The fix removes the trainable behavior. Each `ret` is rewritten to
    `jmp __x86_return_thunk`. The thunk routes through `UNTRAIN_RET`, which issues
    a microarchitecture-specific sequence (`zen_untrain_ret` on AMD) that
    **evicts / overwrites** the malicious predictor state, so the subsequent
    "safe return" is predicted to a known-benign location rather than the
    attacker's gadget. The invariant: *before any return commits, the predictor
    entry an attacker could have poisoned has been destroyed*, collapsing the
    speculation window.

## Walkthrough

**1. Returns become jumps to a thunk.** With the mitigation compiled in
(`-mfunction-return=thunk-extern`), the compiler does not emit a bare `ret`;
it emits a jump to the kernel's return thunk, which the kernel can patch:

```text
   ...                        ; function body
   jmp __x86_return_thunk     ; instead of `ret`  (this is the "jmp2ret" path)
```

The thunk performs `UNTRAIN_RET` and then a controlled "safe return"
(`zen_untrain_ret` / `srso_safe_ret` on AMD), forcing the predictor onto a known
path before the architectural return resolves.

**2. Select the mitigation method at boot.** The kernel exposes `retbleed=`:

```text
retbleed=off            # no mitigation
retbleed=auto           # pick based on CPU (default)
retbleed=unret          # force untrained return thunks; effective on AMD f15h-f17h
retbleed=ibpb           # use IBPB instead (flush predictor on entry)
retbleed=unret,nosmt    # also disable SMT where the mitigation needs it
```

`unret` is the return-thunk path described above; it is only effective on
AMD Zen 1/2 family parts. Intel parts generally rely on IBPB / other paths.

**3. Confirm what is active.**

```text
$ cat /sys/devices/system/cpu/vulnerabilities/retbleed
Mitigation: untrained return thunk; SMT disabled
# or, on Intel:
Mitigation: IBRS
```

!!! warning "Expensive"
    The kernel maintainers measured **14%–39%** overhead from the Retbleed
    patches (AMD lower, Intel higher). Because of the cost, a lower-overhead
    alternative — [call depth tracking](call-depth-tracking.md) — was developed to
    keep the RSB from underflowing instead of untraining on every return.

## Detection

The mitigation is observable via the sysfs vulnerabilities file above. A kernel
built with the return thunk shows `jmp __x86_return_thunk` in place of `ret`
in a disassembly of patched functions; `dmesg` reports the selected method at
boot (e.g. `Spectre V2 : ... return thunk`).

## Mitigation

(*Residual risk / bypass.*) Untraining is microarchitecture-specific; a core
whose return prediction is not covered by the `unret` sequence falls back to
IBPB or remains exposed. The closely related
[SRSO / Inception](srso-mitigation.md) attack on Zen showed that return-stack
*overflow* needs its own thunk (`srso_safe_ret`), and call-depth tracking trades
some of the untraining strength for performance.

## References

- ETH Zurich COMSEC. *RETBLEED: Arbitrary Speculative Code Execution with Return
  Instructions (USENIX Security 2022).* —
  <https://comsec.ethz.ch/wp-content/files/retbleed_sec22.pdf>
- LWN. *The "Retbleed" speculative execution vulnerabilities.* —
  <https://lwn.net/Articles/900917/>
