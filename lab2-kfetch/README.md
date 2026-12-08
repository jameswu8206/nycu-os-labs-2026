# Lab 2 — `kfetch`: a Character-Device Kernel Module

**Goal:** write a loadable kernel module for RISC-V Linux 6.8 that creates `/dev/kfetch`. Reading the device returns an ASCII logo next to system information. Writing a 6-bit **information mask** (an `int`) chooses which lines appear: kernel release, CPU count, CPU model, memory, uptime, process count.

Files: [`kfetch_mod_315512068.c`](kfetch_mod_315512068.c), [`Makefile`](Makefile) (out-of-tree build against the course devkit).

## Design decisions

| Decision | Why |
|---|---|
| Extend the kernel through `file_operations` (`open` / `read` / `write` / `release`), not by rebuilding the kernel | Loadable at run time with `insmod` / `rmmod` |
| **Rewrote the skeleton's write handler**: reject `length != sizeof(int)`, copy exactly 4 bytes, reject bits outside the mask | The skeleton's `copy_from_user(&int, buf, length)` let a user overflow the kernel stack |
| One buffer per open, allocated in `open` and stored in `private_data`, freed in `release` | Readers don't share output buffers |
| One global mutex around "store mask" and around the whole "snapshot + compose" step in `read` | After `fork()` both processes share one `struct file`. Locking in `open` and unlocking in `release` would break, because the last close can run in a different task than the one that took the lock |
| `read` returns the text once per open, then 0 | `cat /dev/kfetch` ends |
| Dynamic major number, `class->devnode` sets mode `0666` | Device node is created automatically and any user can read it |

## Verification

- Ran in QEMU: `insmod`, every info line, mask changes kept between runs, `rmmod`
- Concurrency: several processes reading after `fork()` with separate opens, and the output stays intact
- A comment-only re-edit was checked by compiling both versions for RISC-V. The disassembled `.text` and the data sections were identical
