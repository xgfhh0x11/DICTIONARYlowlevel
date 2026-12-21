# iLeakage: Timerless Speculative Execution Attacks on Apple Devices

> A browser-based Spectre-class attack that defeats Safari's timer/addressing/value-poisoning defenses on Apple Silicon by replacing timing measurements with a *timerless* race-condition cache distinguisher, then leaks cross-origin secrets via speculative type confusion.

## Mechanism

!!! note "Why it works"
    Spectre-style leakage normally needs two ingredients: a transient window
    that touches secret-dependent cache state, and a **timer** to read that
    cache state back ([Flush+Reload](flush-reload.md),
    [Prime+Probe](prime-probe.md)). Apple's browser hardening attacked the
    *timer*: WebKit deliberately offers only a coarse, jittered clock, uses a
    **compressed 35-bit address space** for JS values, and applies **value
    poisoning** so out-of-bounds reads return non-pointer garbage. Each of these
    is meant to deny the attacker either a usable channel or a usable primitive.

    iLeakage's core invariant is that **a cache hit vs. miss can be distinguished
    without ever reading a clock**, by turning the latency difference into the
    *outcome of a race* between two operations whose ordering depends on whether
    a line was cached. The microarchitecture itself becomes the comparator, so
    the low-resolution-timer defense is bypassed at its root. With a working
    timerless distinguisher, the attacker can build **eviction sets** and run a
    full [Spectre](spectre-btb.md)-class attack. iLeakage then layers a
    **speculative type-confusion** (a [cross-address-space PHT](spectre-pht-cross-address-space-in-place.md)
    relative) gadget in the JS engine: under misspeculation the engine
    treats one object's bytes as another type, yielding an out-of-bounds read of
    64-bit pointers *inside* Safari's renderer — defeating the 35-bit
    addressing and value-poisoning countermeasures. Because modern browsers
    consolidate pages from different sites into one renderer process, the read
    reaches **cross-origin** secrets.

## Walkthrough

High-level conceptual reproduction from the public iLeakage writeup and CCS 2023
paper (Kim, van Schaik, Genkin, Yarom). No exploit-grade gadget is given.

1. **Build a timerless distinguisher.** Construct a speculation-based gadget in
   JavaScript whose two branches race; the branch that "wins" depends on whether
   a probe line resided in cache. The observable result is a boolean, not a time.

```text
distinguish(line):
    arrange two transient operations whose relative completion order
    flips depending on cache(line) == HIT
    return winner-of-race   # 1 bit, no clock read
```

2. **Form eviction sets.** Using that one-bit oracle, repeatedly test candidate
   addresses to assemble sets that evict a target cache set (replacing the
   timed steps of a classic eviction-set search).

3. **Mistrain + misspeculate (type confusion).** Train a polymorphic JS access
   site so that, speculatively, a value of one type is handled as another,
   producing an out-of-bounds read of attacker-chosen offsets in the renderer.

```text
// conceptual: speculative path reads OOB, then encodes secret into cache
if (rarely_false_after_training)   // misspeculated
    probe[ secret_byte * STRIDE ]  // secret -> cache footprint
```

4. **Recover.** Apply the timerless distinguisher across the probe array to read
   back the secret-dependent cache state, one byte at a time.

??? example "Reported facts (ileakage.com / CCS 2023)"
    ```text
    Targets:    Gmail inbox content, autofilled credentials, cross-site data
    Platforms:  A-series / M-series Apple Silicon (devices ~2020+)
    Browsers:   Safari (macOS); Safari engine is forced on iOS, so Chrome/
                Firefox/Edge/Tor on iOS are also affected
    Disclosed:  Apple notified 2022-09-12
    Fixed in:   Safari 17.2 (macOS 14.2 / iOS 17.2)
    ```

## Detection

- Practical host detection is weak: the attack is pure in-browser JavaScript
  with no syscalls, no native code, and no timing API abuse to flag.
- Telemetry angles: sustained high CPU in a renderer tab, anomalous JIT/GC
  pressure, and pages that aggressively allocate/typed-array churn may correlate,
  but are not specific.
- The most reliable signal is **patch level** — confirming Safari/WebKit build
  predates 17.2 indicates exposure rather than active detection.

## Mitigation

- **Apply Apple's WebKit fix (Safari 17.2 / macOS 14.2 / iOS 17.2)**, which
  hardens the renderer against this type-confusion + timerless channel.
- **Site isolation**: ensuring cross-origin pages do not share an address space
  removes the cross-origin reach; WebKit's mitigations move in this direction.
- **Interim user defenses** documented by the authors: enable **Lockdown Mode**,
  or disable JavaScript for untrusted sites.
- General Spectre hygiene for engines: index masking on speculative array
  accesses, poisoning OOB results, and constraining speculation at type checks.

## References

- [iLeakage project site](https://ileakage.com/)
- [iLeakage: Browser-based Timerless Speculative Execution Attacks on Apple Devices (ACM CCS 2023)](https://dl.acm.org/doi/10.1145/3576915.3616611)
- [New iLeakage attack steals emails, passwords from Apple Safari (BleepingComputer)](https://www.bleepingcomputer.com/news/security/new-ileakage-attack-steals-emails-passwords-from-apple-safari/)
