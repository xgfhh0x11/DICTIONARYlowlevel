# Module signature enforcement

> The kernel can require every loadable module to carry a valid appended PKCS#7 signature from a trusted key; with enforcement on, unsigned or unverifiable modules are rejected instead of merely tainting the kernel.

## Mechanism

!!! note "Why it works"
    A loadable kernel module runs with full ring-0 privilege, so loading an
    attacker-supplied `.ko` is equivalent to arbitrary kernel code execution.
    `CONFIG_MODULE_SIG` adds verification: a **digital signature is appended to
    the end of the module file**, marked by the trailing string
    `~Module signature appended~.`, and the kernel checks it against keys in its
    trusted keyrings *inside the kernel* (insmod/modprobe do no verification —
    checking happens in `init_module()`/`finit_module()`).

    The policy knob is enforcement strictness:

    - **Permissive** (`CONFIG_MODULE_SIG_FORCE` off): an unsigned or
      unverifiable module still loads, but **taints** the kernel with character
      `'E'`.
    - **Restrictive** (`CONFIG_MODULE_SIG_FORCE` on, or boot parameter
      `module.sig_enforce=1`): only validly signed modules load; everything else
      is **rejected** (the load fails). This is the invariant defenders want —
      *no code enters the kernel that wasn't signed by a key the kernel trusts.*

    Because the signature lives **outside** the ELF container, a signed module is
    brittle: it must **not be stripped** after signing, or the appended block is
    lost and verification fails.

## Walkthrough

**1. Confirm the feature and enforcement state.**

```text
$ zcat /proc/config.gz | grep MODULE_SIG
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_MODULE_SIG_ALL=y
CONFIG_MODULE_SIG_SHA512=y
CONFIG_MODULE_SIG_KEY="certs/signing_key.pem"

# enforcement can also be turned on at boot:
$ cat /proc/cmdline
... module.sig_enforce=1 ...
```

`CONFIG_MODULE_SIG_ALL` signs all modules automatically during
`make modules_install`; without it you sign by hand.

**2. Sign a module manually with `scripts/sign-file`.** It takes the hash
algorithm, the private key, the public key (X.509), and the module:

```text
$ scripts/sign-file sha512 kernel-signkey.priv kernel-signkey.x509 module.ko
```

(The private key path may also be a PKCS#11 URI per RFC 7512.)

**3. Observe enforcement rejecting an unsigned/altered module.** With
enforcement on, loading a module that lacks a trusted signature fails:

```text
$ sudo insmod ./unsigned.ko
insmod: ERROR: could not insert module ./unsigned.ko: Key was rejected by service
$ dmesg | tail -2
module: unsigned.ko: module verification failed: ... (ENOKEY)
```

In **permissive** mode the same load would succeed but set the `'E'` taint flag
(visible in `/proc/sys/kernel/tainted` and in `dmesg`).

??? example "Supported signature hash algorithms"
    `CONFIG_MODULE_SIG_SHA256`, `CONFIG_MODULE_SIG_SHA384`,
    `CONFIG_MODULE_SIG_SHA512`, plus the SHA-3 variants
    `CONFIG_MODULE_SIG_SHA3_256` / `_384` / `_512`. The signing key defaults to
    `certs/signing_key.pem` (`CONFIG_MODULE_SIG_KEY`); extra trusted certs come
    from `CONFIG_SYSTEM_TRUSTED_KEYS`.

!!! warning "Protect — and ideally destroy — the build key"
    The kernel docs stress that the private signing key "must be either destroyed
    or moved to a secure location and not kept in the root node of the kernel
    source tree." A leaked key lets an attacker sign their own module and defeat
    enforcement entirely. Also never `strip` a module after signing — the
    appended signature is outside the ELF and will be lost.

## Detection

`/proc/sys/kernel/tainted` (bit for `'E'`) flags that an unsigned module was
loaded in permissive mode. With enforcement on, failed loads appear in `dmesg`
as `module verification failed` / `Key was rejected by service` (ENOKEY).

## Mitigation

(*Strengthening.*) Enable `CONFIG_MODULE_SIG_FORCE` (or `module.sig_enforce=1`),
keep the signing key off the build host, and combine with
[LoadPin](loadpin.md) so module/firmware files must come from a verified
read-only volume, and with Secure Boot / lockdown so enforcement itself cannot be
disabled at runtime.

## References

- Linux kernel docs. *Kernel module signing facility.* —
  <https://docs.kernel.org/admin-guide/module-signing.html>
