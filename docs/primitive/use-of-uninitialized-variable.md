# Use of uninitialized variable

> Reading a stack or heap variable before it is assigned, so its value is whatever stale bytes occupied that memory — an info leak or a control-flow hazard.

## Mechanism

In C/C++ automatic (stack) and freshly `malloc`'d storage is **not**
zero-initialized; it retains whatever a previous frame or allocation left behind.
CWE-457 frames the consequence:

!!! note
    "In languages like C and C++, stack variables lack default initialization and
    contain junk data from previous stack memory. Attackers may sometimes control
    or read these contents." — CWE-457

Two distinct security outcomes follow. (1) **Information disclosure**: if the
uninitialized bytes are copied to the user (e.g. a kernel `ioctl` that fills a
struct but leaves padding/unused fields untouched, then `copy_to_user`s the whole
struct), stale kernel pointers or secrets leak — a common KASLR-defeat primitive.
(2) **Control hazard**: an uninitialized pointer or length drives a branch or a
dereference toward an attacker-influenceable stale value.

## Walkthrough

The CWE-457 control-flow example:

```c
char *test_string;
if (i != err_val) {
    test_string = "Hello World!";
}
printf("%s", test_string);   /* if i == err_val, test_string is junk */
```

When `i == err_val`, `test_string` was never assigned and `printf("%s", ...)`
dereferences garbage. The fix is unconditional initialization:
`char *test_string = "Done at the beginning";`.

Kernel-style padding leak (the practical exploitation shape):

```c
struct info {
    u32 a;        /* set */
    /* 4 bytes of implicit padding here -- NEVER written */
    u64 ptr;      /* set */
};
struct info k;
k.a   = x;
k.ptr = y;
/* the 4 padding bytes still hold prior stack contents */
if (copy_to_user(uptr, &k, sizeof(k)))   /* leaks 4 stale kernel bytes */
    return -EFAULT;
```

??? example "Detecting with MemorySanitizer"
    ```
    ==12345==WARNING: MemorySanitizer: use-of-uninitialized-value
        #0 0x... in main use_uninit.c:7
      Uninitialized value was created by an allocation of 'test_string'
    ```

## Detection

MemorySanitizer (`-fsanitize=memory`) and Valgrind/memcheck flag reads of
uninitialized memory at runtime. The Linux kernel uses KMSAN for the same; compile
with `-Wuninitialized -Wmaybe-uninitialized`. Auto-init mitigations
(`-ftrivial-auto-var-init=zero`, `CONFIG_INIT_STACK_ALL_ZERO`) both prevent and
help surface these.

## Mitigation

Initialize at declaration; zero padding explicitly (`memset(&k, 0, sizeof k)`)
before partially filling structs that cross a trust boundary; enable
stack-variable auto-init in the compiler/kernel. Prefer designated initializers
that cover the whole object.

## References

- [CWE-457: Use of Uninitialized Variable](https://cwe.mitre.org/data/definitions/457.html)
