# USB descriptor parsing bug class (syzbot USB)

> Linux USB drivers parse attacker-supplied descriptors during enumeration, often trusting embedded length/index fields; malformed descriptors yield slab-out-of-bounds, UAF, and NULL-deref bugs — a whole class continuously mined by syzbot via Raw Gadget + Dummy HCD.

## Mechanism

When a USB device is plugged in, the host kernel *enumerates* it: it requests the device, configuration, interface, endpoint, BOS, HID, and class-specific (audio/CDC/etc.) descriptors and parses them before any driver is "trusted." Descriptors are self-describing — each carries a `bLength` and the config blob carries `wTotalLength` — and historically much parsing code trusted those fields against the actual bytes received.

!!! note
    The invariant violated across this class: **never trust a length/index/count field from the device against the buffer you actually received.** A descriptor claiming `bLength` larger (or smaller) than reality, a `wTotalLength` exceeding the transfer, an interface/endpoint count pointing past the array, or a class header walked by an embedded offset all let the parser read or free past the allocation. Because enumeration runs *before* authentication and is reachable by anyone who can present a USB device (or emulate one), it is a high-value, low-privilege attack surface.

!!! warning
    Physically (BadUSB) or via an emulated gadget, an attacker controls every descriptor byte before any driver consents. On a victim that auto-binds drivers, a malicious cable/stick reaches this parser with no credentials.

syzbot fuzzes this surface entirely in software: **Raw Gadget** provides arbitrary (malformed) bytes as responses to host control requests, while **Dummy HCD/UDC** wires a virtual device controller to a virtual host controller inside one kernel — no hardware, no QEMU USB passthrough. GadgetFS is unsuitable for fuzzing because it sanity-checks descriptors; Raw Gadget deliberately does not.

## Walkthrough

Enabling the syzkaller USB fuzzing setup:

```sh
# kernel .config
CONFIG_USB_RAW_GADGET=y
CONFIG_USB_DUMMY_HCD=y
CONFIG_KCOV=y            # coverage incl. background threads/IRQs
CONFIG_KASAN=y          # catch the OOB/UAF
# boot
dummy_hcd.num=4
```

syzkaller drives enumeration through pseudo-syscalls:

- `syz_usb_connect` — runs enumeration/descriptor exchange up to `SET_CONFIGURATION`, feeding mutated descriptors.
- `syz_usb_control_io` — post-enumeration control requests.
- `syz_usb_ep_write` / `syz_usb_ep_read` — non-control endpoint I/O.
- `syz_usb_disconnect`.

Verify the machine check shows `USBEmulation` and `ExtraCoverage`, and run with `sandbox: none`.

Representative descriptor-parsing bugs syzbot has reported (all reachable at enumeration):

```
slab-out-of-bounds in usb_get_bos_descriptor      CVE-2017-16535
slab-out-of-bounds in cdc_parse_cdc_header        CVE-2017-16534
slab-out-of-bounds in usb_set_configuration       CVE-2017-16531
slab-out-of-bounds read in usbhid_parse           CVE-2017-16533
slab-out-of-bounds in snd_usb_create_streams      CVE-2017-16529
use-after-free in snd_usb_mixer_interrupt         CVE-2017-16527
```

??? example "Replaying a syzbot USB reproducer"
    A syzbot C reproducer for these uses the same pseudo-syscalls; on a Raw-Gadget+Dummy-HCD kernel it presents the malformed descriptor and KASAN fires:
    ```
    BUG: KASAN: slab-out-of-bounds in usb_get_bos_descriptor+0x...
    Read of size 1 at addr ffff8881... by task kworker/.../...
    ```

## Detection

- Build test kernels with `CONFIG_KASAN=y` and run USB reproducers; KASAN pinpoints the OOB read/write or UAF in the parser.
- For deployed systems, USB authorization (`/sys/bus/usb/devices/usbN/authorized`) and audit of unexpected device-class binds during enumeration.

## Mitigation

- Upstream fixes add explicit `bLength`/`wTotalLength` bounds checks before dereferencing each descriptor; many are tiny one-line guards.
- `CONFIG_USB_DEFAULT_AUTHORIZATION_MODE` / USBGuard to deny unknown devices; lock USB ports / disable unused class drivers.
- General hardening: KASAN/KFENCE in CI, and keeping the USB stack patched given the steady syzbot flow (~200 USB bugs reported).

## References

- [External USB fuzzing for Linux kernel — google/syzkaller docs](https://github.com/google/syzkaller/blob/master/docs/linux/external_fuzzing_usb.md)
- [USB bugs found by syzbot — google/syzkaller found_bugs_usb.md](https://github.com/google/syzkaller/blob/master/docs/linux/found_bugs_usb.md)
- [USB Raw Gadget — Linux Kernel documentation](https://docs.kernel.org/usb/raw-gadget.html)
- [Running syzkaller USB reproducers — xairy/raw-gadget](https://github.com/xairy/raw-gadget/blob/master/docs/syzkaller_reproducers.md)
