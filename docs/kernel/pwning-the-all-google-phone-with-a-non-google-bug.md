# Pwning the all Google phone with a non-Google bug (CVE-2022-38181)

> An Arm Mali GPU driver use-after-free in JIT memory freeing — reachable from an unprivileged app — chained to root on Pixel 6 (GHSL-2022-054 / CVE-2022-38181).

## Mechanism

!!! note
    The Arm Mali GPU kernel driver supports a special "JIT" (Just-In-Time) class
    of GPU memory whose lifecycle is managed by the kernel via the proper
    `kbase_jit_free` cleanup path. The security invariant is that JIT regions
    marked for kernel-owned lifecycle (`KBASE_REG_NO_USER_FREE`) must only be
    freed through that controlled path.

    The bug: the `KBASE_IOCTL_MEM_FLAGS_CHANGE` ioctl let userspace add the
    `BASE_MEM_DONT_NEED` flag to a JIT region, pushing it onto the driver's
    **eviction list** *without* running the proper JIT cleanup that keeps
    reference counts and state consistent. Under memory pressure the Linux
    shrinker could then reclaim the backing pages while GPU/kernel structures
    still referenced them — a classic
    [use-after-free](../primitive/use-after-free.md): the backing store is freed but live
    references remain. Notably this was a *leftover* of an incompletely patched
    earlier issue, hence "a non-Google bug" in Google's flagship.

## Walkthrough

High-level, from Man Yue Mo / GitHub Security Lab's public writeup. Reachable from
an unprivileged Android app holding a render-node FD.

??? example "Conceptual trigger (representative, not a working exploit)"
    ```
    jit = alloc_jit_region(...)            # kernel-lifecycle JIT memory
    ioctl(MEM_FLAGS_CHANGE, jit,           # add DONT_NEED -> onto eviction list
          add = BASE_MEM_DONT_NEED)        # WITHOUT proper kbase_jit_free path
    apply_memory_pressure()                # shrinker reclaims backing pages
    # references to 'jit' now dangle -> UAF on the backing pages
    ```

- **Reclaim & replace:** force the shrinker to free the pages, then reallocate them
  as new GPU memory the attacker controls (a page-level UAF / cross-allocation).
- **Identify the overlap:** GPU writes act as markers to learn which new region
  reclaimed the freed pages.
- **Escalate:** because the freed pages can end up backing GPU page-table
  structures, the attacker gains the ability to control kernel-visible page
  mappings and rewrite kernel memory/code, then escalate to root. This is the
  same family as other [Android GPU UAF LPEs](android-gpu-use-after-free-lpe.md).

## Detection

- **GPU ioctl anomalies:** unprivileged processes issuing `MEM_FLAGS_CHANGE` with
  `DONT_NEED` against JIT regions, especially combined with deliberate memory
  pressure, is unusual for normal apps.
- **Patch-level / KEV exposure:** CVE-2022-38181 is in CISA's Known Exploited
  Vulnerabilities catalog — devices below the fixing Android Security Patch Level
  (Mali r40p0) running unknown apps are the core exposure.
- **Kernel logs:** Mali driver warnings, GPU page faults, or shrinker activity
  spikes correlated with a single app can be a forensic signal.
- **Behavioral:** an app that triggers heavy reclaim then gains elevated
  capabilities / SELinux-context changes shortly after is suspicious.

## Mitigation

!!! warning
    The root cause was an incomplete fix to a prior issue — verify that *all*
    state-transition paths that can detach backing pages also run the proper
    cleanup, not just the obvious free path.

- **Patch:** Arm fixed it in Mali driver **r40p0** by rejecting flag changes on
  JIT/no-user-free regions (guarding on `KBASE_REG_NO_USER_FREE`); ship the
  corresponding Android Security Bulletin update.
- **Attack-surface reduction:** restrict GPU render-node access where possible;
  SELinux policy limiting which domains can open Mali devices reduces reach.
- **Hardening:** allocator/grooming-resistant mitigations and W^X on GPU
  page-table memory raise exploitation cost; see
  [cross-cache attack](cross-cache-attack.md) for the reclaim primitive class.

## References

- [Pwning Pixel 6 with a leftover patch — GitHub Security Lab blog](https://github.blog/security/vulnerability-research/pwning-pixel-6-with-a-leftover-patch/)
- [GHSL-2022-054: UAF in the Arm Mali Kernel driver (CVE-2022-38181) — GitHub Security Lab](https://securitylab.github.com/advisories/GHSL-2022-054_Arm_Mali/)
- [Arm Vulnerability Leads to Code Execution, Root on Pixel 6 — SecurityWeek](https://www.securityweek.com/arm-vulnerability-leads-to-code-execution-root-on-pixel-6-phones/)
