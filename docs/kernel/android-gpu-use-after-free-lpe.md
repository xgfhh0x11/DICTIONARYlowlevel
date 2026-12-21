# Android GPU use-after-free LPE (CVE-2025-38352)

> Despite the "GPU" alias, CVE-2025-38352 is a POSIX CPU-timers race: a task reaching zombie state concurrently with timer expiry frees a `k_itimer` that `handle_posix_cpu_timers()` still walks — exploited in the wild on 32-bit Android.

## Mechanism

!!! warning "Alias vs. reality"
    This entry carries the alias *"Android GPU UAF"*, but the authoritative
    sources — the **September 2025 Android Security Bulletin** and the public PoC —
    place the bug in the **kernel time subsystem** (`kernel/time/posix-cpu-timers.c`),
    *not* in any GPU driver. The bulletin lists it under component **Time**, type
    **EoP (Elevation of Privilege)**, severity **High**, and flags it as
    potentially under "limited, targeted exploitation." The text below describes
    the real bug; the GPU title/slug are retained only because they were assigned.

!!! note "Racing task exit against timer expiry"
    POSIX CPU timers fire from `handle_posix_cpu_timers()`, invoked off the
    scheduler tick. The handler collects timers whose CPU-time threshold has been
    crossed onto a local **`firing`** list, then iterates that list and delivers
    signals. The objects on the list are `struct k_itimer` instances tied to a
    task / its `sighand`.

    CVE-2025-38352 is a race between this iteration and a task transitioning to
    the **zombie** state. When a task exits, `exit_state` is set and
    `release_task()` tears down its timers and accounting. If that teardown frees
    or detaches a `k_itimer` while `handle_posix_cpu_timers()` is still walking the
    `firing` list it had snapshotted, the handler dereferences a freed object — a
    **use-after-free**.

    The synchronization that normally serializes the two paths is provided by
    deferring timer work to task-work, which is only present when
    **`CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y`**. The vulnerable configuration is
    `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=n` — common on **32-bit ARM Android
    kernels** — which removes that hand-off and reopens the race window. Full
    preemption (`CONFIG_PREEMPT=y`, typical on Android) widens the window because
    the handler can be preempted mid-walk, giving the exiting task time to win the
    race. The invariant violated is the standard one for concurrent lists:
    **an element may not be freed while another CPU still holds a reference to it
    from a snapshot of the list**. The fix re-establishes that ordering so a
    zombie-transitioning task cannot free a timer the handler is still processing.

## Walkthrough

Defensive reconstruction from the public PoC (farazsth98). The race is timing
sensitive and config-gated; this is the shape, not a turnkey root.

1. Confirm the precondition. The bug only triggers when task-work deferral is off:

```sh
# On the target kernel config:
zcat /proc/config.gz | grep POSIX_CPU_TIMERS_TASK_WORK
# Vulnerable: CONFIG_POSIX_CPU_TIMERS_TASK_WORK is not set   (typical 32-bit ARM)
zcat /proc/config.gz | grep CONFIG_PREEMPT=    # CONFIG_PREEMPT=y widens the window
```

2. Arm a CPU-time timer so `handle_posix_cpu_timers()` will fire it:

```c
timer_t t;
struct sigevent sev = { .sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGALRM };
timer_create(CLOCK_THREAD_CPUTIME_ID, &sev, &t);   /* per-thread CPU timer */
struct itimerspec its = { .it_value = { .tv_sec = 0, .tv_nsec = 1 } };
timer_settime(t, 0, &its, NULL);
```

3. Burn CPU in a tight syscall loop (the PoC drives time accounting with repeated
   `getpid()`) so the timer crosses its threshold on a scheduler tick.

4. Race the timer's firing against the owning thread/process exit so
   `release_task()` frees the `k_itimer` while the handler still walks the
   `firing` list. The PoC reports roughly **60–100 retries** to land the window.

??? example "Expected outcome (PoC + 'Chronomaly' writeup)"
    ```
    [*] config: POSIX_CPU_TIMERS_TASK_WORK=n, PREEMPT=y  -> vulnerable
    [*] arming CLOCK_THREAD_CPUTIME_ID timer, spinning getpid()
    [*] racing timer expiry vs task exit (release_task)
    [+] attempt 73: k_itimer freed during handle_posix_cpu_timers walk
    [+] use-after-free on k_itimer -> reclaim with controlled object
    [+] privilege escalation to root
    ```
    Confirmed by the author on LTS 6.12.33; the September 2025 ASB notes
    limited, targeted in-the-wild use.

The UAF'd `k_itimer` is then reclaimed with a controlled allocation and pivoted
toward kernel R/W and a [commit-creds](commit-creds.md)-style root escalation.

## Detection

- KASAN builds report the use-after-free inside `handle_posix_cpu_timers` with a
  free stack through `release_task` / posix-cpu-timer cleanup.
- The combination `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=n` + `CONFIG_PREEMPT=y` on a
  32-bit ARM Android kernel is the at-risk configuration to inventory.
- Workloads that arm per-thread CPU timers and immediately exit threads in a tight
  retry loop are an anomalous pattern.

## Mitigation

- Apply the **2025-09-05** Android security patch level (the posix-cpu-timers
  ordering fix). The upstream fix is referenced from the bulletin's "Time" row.
- Where feasible, building with `CONFIG_POSIX_CPU_TIMERS_TASK_WORK=y` removes the
  vulnerable race path (this is already the default on 64-bit kernels).

## References

- [Android Security Bulletin — September 2025 (CVE-2025-38352)](https://source.android.com/docs/security/bulletin/2025-09-01)
- [PoC: poc-CVE-2025-38352 (farazsth98)](https://github.com/farazsth98/poc-CVE-2025-38352)
- [Racing the Zombie: PoC for Linux Kernel POSIX Timer Vulnerability (securityonline)](https://securityonline.info/racing-the-zombie-poc-released-for-linux-kernel-posix-timer-vulnerability-cve-2025-38352/)
