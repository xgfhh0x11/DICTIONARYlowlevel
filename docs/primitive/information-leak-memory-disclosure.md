# Information leak / memory disclosure

> Exposing sensitive bytes — pointers, secrets, or uninitialized memory — to a party that should not see them, defeating ASLR and supplying the address knowledge that later corruption needs.

## Mechanism

!!! note "Invariant"
    A program is supposed to hand back only the data it *intends* to. Memory disclosure breaks that intent: bytes cross a trust boundary that they should never cross. CWE-200 frames three routes — **explicit insertion** (code deliberately copies sensitive data into a reachable resource without scrubbing it), **indirect insertion** (another weakness, e.g. an over-long read, drags adjacent memory into the output), and **unintentional access** (a separate flaw exposes a resource). In low-level exploitation the prize is almost always *address* information: leaking a single live heap or code pointer collapses ASLR for that region, converting "where is the target?" into a known offset. That is why an info leak is so often the first half of a two-stage exploit, paired with a write primitive in the second half.

## Walkthrough

CWE-200 stresses that the *root-cause mistake* — mishandling, mis-storing, or failing to cleanse sensitive data — is the weakness, while "confidentiality loss" is merely the consequence. A textbook explicit-insertion example is an error handler that prints internal state:

```php
catch (Exception $e) {
    echo 'Caught exception: ', $e->getMessage(), '\n';
    // BUG: leaks an internal filesystem path to the client
    echo 'Check credentials in config file at: ', $Mysql_config_location, '\n';
}
```

The equally common *indirect* form in C is a length confusion that copies past the live data into whatever follows it — the structural pattern behind Heartbleed-style leaks:

```c
#include <string.h>
#include <stdlib.h>

// Attacker controls req_len but the real payload is shorter.
char *echo_back(const char *payload, size_t payload_len, size_t req_len) {
    char *out = malloc(req_len);
    // BUG: trusts req_len, not the actual payload length -> over-read
    memcpy(out, payload, req_len);   // copies payload_len real bytes + slack
    return out;                      // slack = adjacent heap memory disclosed
}
```

If `req_len > payload_len`, the bytes after `payload` — possibly other allocations holding keys or pointers — are returned to the caller. The defect is a **buffer over-read** feeding the disclosure.

A third route is returning *uninitialized* memory, which leaks whatever previously occupied those bytes (often a stale stack/heap pointer):

```c
struct msg { uint16_t type; uint16_t flags; uint32_t reserved; };

void build_reply(int fd) {
    struct msg m;
    m.type  = 1;
    m.flags = 0;
    // BUG: m.reserved never set; sends 4 bytes of prior stack contents
    write(fd, &m, sizeof m);
}
```

??? example "Why a leaked pointer matters: turning bytes into a base address"
    Suppose the leak returns a live libc pointer `0x7f3a12345678` belonging to a known symbol whose static offset from the library base is `0x97678`. Then:
    ```
    libc_base = 0x7f3a12345678 - 0x97678 = 0x7f3a122ae000
    system    = libc_base + offsetof(system)
    ```
    ASLR randomized the base, but a single disclosed pointer makes every other address in that module computable — the leak is what makes a follow-on write usable.

!!! warning "Structure padding leaks even when every field is set"
    Setting `type`, `flags`, and `reserved` is not enough if the compiler inserted padding bytes between fields for alignment; `write(fd, &m, sizeof m)` ships those padding bytes uninitialized. Zero the whole structure first (`memset(&m, 0, sizeof m)`) before populating fields.

!!! warning "MITRE discourages mapping CWE-200 to concrete CVEs"
    CWE-200 is a high-level class. For a specific bug, prefer the descendant that names the actual mistake (CWE-209 error-message exposure, CWE-201 sent-data insertion, CWE-908 use of uninitialized resource). Use CWE-200 only for the abstract category.

## Mitigation

- Zero buffers/structs (including padding) before serializing; never emit uninitialized memory.
- Bound output by the *actual* data length, not an attacker-supplied length, to prevent over-read disclosure.
- Enforce trust boundaries with separation of privilege and least privilege; keep secrets out of error messages, logs, and debug output.

## References

- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor (MITRE)](https://cwe.mitre.org/data/definitions/200.html)
