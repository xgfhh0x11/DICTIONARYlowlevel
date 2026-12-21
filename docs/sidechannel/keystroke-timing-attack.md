# Keystroke Timing Attack

> Inferring what a user typed from the timing between keystrokes — observable even over encrypted SSH, where each keypress travels in its own packet.

## Mechanism
!!! note "Why it works"
    The time between two keystrokes is not random: it depends strongly on *which* two keys are pressed, because finger travel distance and hand alternation vary by digraph. Those inter-keystroke latencies form a stable, learnable statistical signature for each character pair. Encryption hides the *content* of a transmission but not its *traffic pattern*. In SSH's interactive mode, every keystroke is sent to the server in its own IP packet the instant the key is pressed, so an eavesdropper who can only see encrypted packet timestamps still recovers the exact inter-keystroke intervals. SSH compounds the leak by padding only to an eight-byte boundary under a block cipher, which reveals the approximate length of the underlying data. Treating the typed sequence as a Hidden Markov Model — hidden states are the keys, observations are the timings — lets an attacker invert the channel and rank likely key sequences, sharply shrinking the search space for passwords typed in a no-echo prompt.

## Walkthrough
The attacker is a passive network observer; only timestamps and packet sizes are needed.

1. **Capture per-keystroke packet timestamps.** During an interactive SSH login, isolate the burst of single-character packets (the no-echo password phase produces no server echo packets, which itself signals a password is being entered).

```
# Conceptual capture of SSH interactive-mode packets (timestamps + sizes).
tcpdump -tt -n 'tcp port 22 and (tcp[tcpflags] & tcp-push != 0)'
# Each line ~ one keystroke; the delta between lines is the inter-keystroke time.
```

2. **Compute inter-keystroke latencies.**

```
t_press[i+1] - t_press[i]  ->  latency for digraph (key_i, key_{i+1})
```

3. **Score candidate sequences with a timing model.** A Hidden Markov Model trained on per-user (or general) typing data converts a latency vector into a ranked list of likely key pairs; a key-sequence prediction algorithm chains these into password guesses.

```
observed:  [t1, t2, t3, ...]      # inter-keystroke gaps
HMM:       P(latency | key-pair)  # learned typing distribution
output:    ranked candidate strings, best-first
```

??? example "Reported effect (Song, Wagner, Tian 2001)"
    The authors built an attack system, **Herbivore**, that learns passwords by monitoring SSH sessions. Using only timing recovered from the network, Herbivore reduced the work of an exhaustive password search by roughly a factor of 50 — equivalent to recovering about 1 bit of information per character pair on average.

!!! warning "Caveats"
    The attack narrows the search; it rarely yields the password outright. Effectiveness depends on consistent typing and on the victim using interactive (per-keystroke) transmission. Pasted input, local line editing, or batched input defeat it.

## Detection
- Network monitors can flag the classic interactive-SSH fingerprint: a run of minimal-size, regularly PUSHed packets with no corresponding echo packets (a password prompt) — useful for spotting both the condition that leaks and active collection.
- Endpoint detection of capture tooling on a span/tap port near sensitive hosts.

## Mitigation
- **Break the timing channel at the protocol.** Send keystrokes on a fixed clock (constant-rate "padding" packets) or batch/delay them so packet timing no longer tracks keypress timing. OpenSSH later added per-keystroke timing obfuscation (chaff/interval transmission) for exactly this reason.
- **Add randomized delays** to packet transmission to inject noise into the latency distribution (at a usability/latency cost).
- Avoid typing high-value secrets into interactive remote sessions; prefer key-based auth and agent forwarding over typed passwords.
- The same defenses generalize to other keystroke-timing oracles (e.g. shared-host microarchitectural timing); see KeyDrown-style injection of fake keystroke events to mask the real ones.

## References
- [Song, Wagner, Tian — "Timing Analysis of Keystrokes and Timing Attacks on SSH" (USENIX Security 2001)](https://www.usenix.org/conference/10th-usenix-security-symposium/timing-analysis-keystrokes-and-timing-attacks-ssh)
- [Paper PDF (Berkeley)](https://people.eecs.berkeley.edu/~daw/papers/ssh-use01.pdf)
- See also [Flush+Reload](flush-reload.md) and [cache template attack](cache-template-attack.md) for microarchitectural keystroke timing.
