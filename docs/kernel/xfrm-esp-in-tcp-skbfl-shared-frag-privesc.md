# XFRM ESP-in-TCP SKBFL_SHARED_FRAG privesc (CVE-2026-46300)

> "Fragnesia": a dropped `SKBFL_SHARED_FRAG` marker in `skb_try_coalesce()` lets ESP-in-TCP decrypt in place over page-cache-backed fragments, giving an unprivileged local user an arbitrary write into the page cache of read-only files (e.g. `/usr/bin/su`).

## Mechanism

!!! note "The invariant: shared frags must never be decrypted in place"
    The IPsec ESP input path can avoid copying an skb's data (`skb_cow_data()`)
    only when it is safe to mutate the buffer's pages directly. That safety
    decision rests on the `SKBFL_SHARED_FRAG` flag in `skb_shared_info`, which
    marks an skb whose page fragments are *externally owned* — for example
    file-cache pages spliced in from a regular file. `skb_has_shared_frag()`
    reports whether any such frag is present; if it returns true, ESP must
    duplicate the data before decrypting so the cleartext never lands on a page
    another subsystem owns.

    The bug is that `skb_try_coalesce()` — TCP's receive-side fragment merger —
    moves frags from one skb into another but **drops the `SKBFL_SHARED_FRAG`
    marker** even when the resulting buffer still contains page-cache-backed
    fragments. After coalescing, `skb_has_shared_frag()` returns `false` for an
    skb that nonetheless points at shared file-cache pages. ESP-in-TCP then
    skips `skb_cow_data()` and runs its AES-GCM decryption *in place*, XORing the
    keystream straight into the page cache. Because the attacker supplies the ESP
    key (the xfrm state is one they installed), the "decryption" is a controlled
    write: keystream XOR ciphertext = chosen plaintext, ~192 bytes per record.

    The result is a reliable, race-free arbitrary write into the page cache of a
    read-only file. The on-disk bytes are untouched, but the in-memory copy used
    by `execve()` is modified — patching `/usr/bin/su` in cache yields root on
    the next invocation.

## Walkthrough

!!! warning "Authorized testing only"
    The steps below are the public, conceptual reproduction path from the
    disclosure and vendor FAQs. Run only on systems you own or are authorized to
    test, ideally a disposable VM on an unpatched kernel.

The public PoC (William Bowling, V12 Security) chains four well-known building
blocks. At a high level:

1. **Get `CAP_NET_ADMIN` without host privilege** via unprivileged namespaces,
   which are enabled by default on most distros:

   ```c
   /* CAP_NET_ADMIN inside the new netns is enough to drive NETLINK_XFRM */
   unshare(CLONE_NEWUSER | CLONE_NEWNET);
   ```

2. **Install a transport-mode ESP-in-TCP security association** over
   `NETLINK_XFRM`, using AES-GCM with a key the attacker chooses (so the
   keystream — and therefore the in-place write — is fully controlled). ESP-in-TCP
   uses TCP encapsulation (ULP), so the SA carries an encap config.

   ```text
   # conceptual equivalent of the netlink state the PoC builds
   ip xfrm state add src <a> dst <b> proto esp spi 0x... \
       mode transport \
       aead 'rfc4106(gcm(aes))' 0x<known-key> 128 \
       encap espintcp <sport> <dport> 0.0.0.0
   ```

3. **Stage the target page in cache as a shared frag.** A read-only privileged
   binary (the PoC uses `/usr/bin/su`) is read into the page cache, then its
   file-backed pages are queued into a TCP stream with `splice()`. Splicing from
   a regular file into a socket is exactly what produces `SKBFL_SHARED_FRAG`
   frags.

   ```c
   int f = open("/usr/bin/su", O_RDONLY);
   /* splice file pages -> pipe -> TCP socket carrying the ESP-in-TCP stream */
   splice(f, &off, pipe_w, NULL, len, SPLICE_F_MOVE);
   splice(pipe_r, NULL, tcp_sock, NULL, len, SPLICE_F_MOVE);
   ```

4. **Trigger coalescing + in-place decrypt.** Crafted TCP segments cause
   `skb_try_coalesce()` to merge the shared frags into an skb whose
   `SKBFL_SHARED_FRAG` is now cleared. ESP input sees `skb_has_shared_frag() ==
   false`, skips `skb_cow_data()`, and decrypts the attacker-keyed ESP payload in
   place — overwriting the page-cache bytes of `/usr/bin/su` with chosen content.
   The write primitive is described as a "192-byte XOR via AES-GCM keystream" per
   record.

??? example "Expected outcome"
    ```text
    $ ls -l /usr/bin/su            # on-disk file unchanged, still root:root 4755
    -rwsr-xr-x 1 root root 71912 ... /usr/bin/su
    $ ./fragnesia                  # patches the cached copy
    [*] CAP_NET_ADMIN via userns+netns
    [*] ESP-in-TCP SA installed (aes-gcm, known key)
    [*] splicing /usr/bin/su pages into TCP stream
    [*] coalesce -> SHARED_FRAG dropped -> in-place decrypt
    [+] page cache of /usr/bin/su patched
    $ su                            # runs the modified cached image
    # id
    uid=0(root) gid=0(root) ...
    ```
    No on-disk modification occurs, so file-integrity checks against disk pass.

## Detection

- Behavioral telemetry on the syscall chain: `unshare(CLONE_NEWUSER |
  CLONE_NEWNET)` followed by `NETLINK_XFRM` SA-install operations.
- `splice()` from a regular file into a TCP socket immediately followed by a ULP
  (`espintcp`) change, especially in tight loops.
- AF_ALG / crypto interface use in tight loops.
- Page-cache vs. on-disk divergence for privileged binaries: a file whose cached
  pages differ from its on-disk contents (no legitimate writer) is a strong
  indicator — periodic re-read with `posix_fadvise(POSIX_FADV_DONTNEED)` cache
  drops can surface tampering.

## Mitigation

- **Patch:** apply the kernel fix that makes `skb_try_coalesce()` propagate the
  `SKBFL_SHARED_FRAG` marker when the merged buffer still holds shared frags.
  Note the earlier "Dirty Frag" patches do **not** fix Fragnesia — it needs its
  own patch.
- **Blacklist ESP modules** if IPsec is unused:

  ```sh
  printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' \
      > /etc/modprobe.d/fragnesia.conf
  rmmod esp4 esp6 rxrpc 2>/dev/null || true
  ```

- **Restrict unprivileged namespaces**, removing the `CAP_NET_ADMIN` foothold:

  ```sh
  echo 'user.max_user_namespaces=0' > /etc/sysctl.d/fragnesia.conf
  sysctl --system
  ```

## References

- [Tenable — Fragnesia (CVE-2026-46300) FAQ: Linux Kernel XFRM ESP-in-TCP Priv Esc](https://www.tenable.com/blog/fragnesia-cve-2026-46300-faq-about-new-linux-kernel-xfrm-esp-in-tcp-priv-esc)
- [TuxCare — Fragnesia (CVE-2026-46300): A New Linux Kernel LPE in the Dirty Frag Family](https://tuxcare.com/blog/fragnesia-cve-2026-46300/)
