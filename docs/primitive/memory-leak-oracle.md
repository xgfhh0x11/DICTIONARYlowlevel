# Memory leak oracle

> Turn a binary, observable program behavior (crash vs. survive, hang vs. respond, fast vs. slow) into a per-byte test that reconstructs secret memory — canaries, pointers, code — without any direct read primitive.

## Mechanism

!!! note "Invariant abused"
    A *leak oracle* converts an indirect signal into information disclosure. The canonical example is the **stack-reading** crash oracle from Bittau et al., "Hacking Blind" (IEEE S&P / Oakland 2014, the BROP attack). A network service that **forks a fresh worker per connection** keeps the same stack canary and the same code/library layout across child processes. An attacker who can overflow up to a secret value (e.g. the stack canary) overwrites it **one byte at a time** and observes the oracle:

    - guessed byte **correct** → the value matches, the function returns normally, the service stays up;
    - guessed byte **wrong** → `__stack_chk_fail` / corruption → the worker crashes, the connection drops.

    Because each position has only 256 possibilities and a wrong guess is distinguishable from a right one, the secret is recovered in expected `128 × b` requests for a `b`-byte value (linear, not exponential). The same oracle reads saved return addresses and frame pointers, defeating ASLR and stack canaries on 64-bit targets with no information-leak bug and no copy of the binary.

## Walkthrough

Stack-reading loop against a forking service with a known overflow:

```python
def leak_byte(known_prefix):
    for guess in range(256):
        payload = b"A"*PAD + known_prefix + bytes([guess])
        conn = connect(target)
        conn.send(payload)
        if survives(conn):          # oracle: still responsive == correct
            return guess
        # crash (connection reset) == wrong guess, try next
    raise RuntimeError("no byte survived")

secret = b""
for _ in range(SECRET_LEN):         # e.g. 8 bytes of canary
    secret += bytes([leak_byte(secret)])
```

The `survives()` predicate is the oracle. In BROP it is "did the TCP connection stay open?"; in other settings it can be a timing difference, an error string, an exception type, or a differential response size.

??? example "Oracle signal shapes"
    ```
    crash oracle      : worker dies  -> RST/EOF        (BROP stack reading)
    timing oracle     : branch taken -> measurable dt  (e.g. memcmp early-exit)
    error oracle      : distinct error code / page     (e.g. login differential)
    fault oracle      : SIGSEGV vs SIGFPE distinguishes mapped vs unmapped
    ```

!!! warning "Footguns / preconditions"
    - The target must **recover deterministically** after a wrong guess and **preserve the secret** across attempts — typically a `fork()`-per-request server (child inherits parent canary/layout). A server that `exec()`s or re-randomizes per request breaks the oracle.
    - The signal must be *clean*: noisy networks, rate limits, or crash-restart delays inflate request counts and can flip the predicate. Repeat-and-vote on ambiguous bytes.
    - Reading the canary first is mandatory before reaching saved RIP — overwrite past the canary with the wrong value and you crash before the return pointer is reached.
    - Byte order matters: you extend the *known prefix* in the direction the overflow grows.

## Detection

Crash-loop monitoring is the highest-signal defense: a forking service spraying `__stack_chk_fail` aborts or `SIGSEGV`s hundreds of times from one peer is anomalous. Per-connection logging of canary failures, rate limiting, and alerting on abnormal child-crash rates expose the brute force.

## Mitigation

Re-randomize secrets per process **without** inheritance across forks (re-exec, or per-request canary/ASLR re-seeding), terminate-the-whole-service-on-corruption instead of just the worker, and add crash throttling so the oracle's request budget explodes. Removing the underlying overflow eliminates the oracle entirely.

## References

- [Andrea Bittau et al., "Hacking Blind" (BROP), IEEE S&P 2014 — stack-reading crash oracle](https://www.scs.stanford.edu/brop/bittau-brop.pdf)
- [BROP project page — Blind Return Oriented Programming, Stanford SCS](https://www.scs.stanford.edu/brop/)
