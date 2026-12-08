# Lab 1 — Adding System Calls to the RISC-V Linux Kernel

**Goal:** add two system calls to Linux 6.1, cross-compile the kernel for RISC-V, boot it in QEMU, and call the new syscalls from user-space test programs.

## What I built

| Syscall | No. | Behaviour |
|---|---|---|
| `revstr(char __user *str, size_t n)` | 451 | Copies a string from user space, reverses it in the kernel, logs the original and the reversed string, and copies the result back |
| `tempbuf(int mode, void __user *data, size_t size)` | 452 | A kernel-side linked-list buffer: `ADD` appends a string, `REMOVE` deletes a matching entry, `PRINT` copies the concatenated contents back to the user |

The change is a single kernel commit, [`0001-OS-HW1-Implement-revstr-and-tempbuf-syscalls.patch`](0001-OS-HW1-Implement-revstr-and-tempbuf-syscalls.patch), touching 5 files:

```
include/linux/syscalls.h           declarations (asmlinkage prototypes)
include/uapi/asm-generic/unistd.h  syscall numbers 451/452 + __SYSCALL table entries
kernel/Makefile                    obj-y += revstr.o tempbuf.o
kernel/revstr.c                    SYSCALL_DEFINE2(revstr, ...)
kernel/tempbuf.c                   SYSCALL_DEFINE3(tempbuf, ...)
```

## Key points

- **How the table is wired:** `syscall_table.c` includes `asm-generic/unistd.h`, where each `__SYSCALL(nr, fn)` macro expands to a table entry `[nr] = fn`. If the number is wrong, the code compiles but the syscall can never be reached.
- **Never trust user pointers:** all data crosses the boundary through `copy_from_user` / `copy_to_user`, and the size is checked first.
- **Termination:** the result buffer must be explicitly `\0`-terminated. A public test that zeroes its buffer in advance can hide this bug.

## Evidence

- [`screenshots/uname_cat_ver.png`](screenshots/uname_cat_ver.png): the guest boots the custom kernel (`6.1.0-os-<id>`, riscv64)
- [`screenshots/revstr.png`](screenshots/revstr.png), [`screenshots/tempbuf.png`](screenshots/tempbuf.png): test programs and the matching `dmesg` output
- [`report.pdf`](report.pdf): the submitted report
