# NYCU Operating Systems — Lab Work (Fall 2026)

Lab assignments for the graduate **Operating Systems** course at National Yang Ming Chiao Tung University (NYCU), taught by Prof. Chun-Feng Wu.
Every lab runs a **RISC-V Linux kernel inside QEMU**, built and run through a Docker/WSL2 toolchain.

| Lab | Topic | What I built | Kernel | Result |
|---|---|---|---|---|
| [Lab 1](lab1-syscalls/) | System calls | Two new syscalls compiled into the kernel: `revstr` (451) and `tempbuf` (452, a kernel-side linked-list buffer with ADD / REMOVE / PRINT) | Linux 6.1, riscv64 | Both run correctly in QEMU ([screenshots](lab1-syscalls/screenshots/), [report](lab1-syscalls/report.pdf)) |
| [Lab 2](lab2-kfetch/) | Loadable kernel modules, character devices | `kfetch_mod`: a module that creates `/dev/kfetch` and returns system info (hostname, kernel, CPUs, memory, uptime, processes), selected by a bit mask written from user space | Linux 6.8, riscv64 | Builds out-of-tree; info lines and concurrent `fork()` readers verified in QEMU |
| [Lab 3](lab3-ebpf/) | eBPF and sched_ext | (1) a context-switch tracer, (2) a file-read interceptor with per-user unlock, (3) a **3-level MLFQ CPU scheduler** written in BPF | Linux 6.18, riscv64 | Public tests **4/4, 18/18, 5/5** passed |

## Skills shown

- **Kernel internals:** syscall table wiring, `SYSCALL_DEFINE`, `file_operations`, device registration, `copy_to_user` / `copy_from_user` safety
- **Concurrency:** mutex scope across `fork()`-shared file descriptors, atomic counters across CPUs, lock-free compare-and-swap
- **eBPF:** tracepoints, maps (hash, ring buffer, task storage), passing state between syscall enter and exit, fixing verifier rejections
- **Scheduling:** an MLFQ policy (demotion, periodic priority boost, lazy generation counter) on the sched_ext `struct_ops` interface
- **Toolchain:** RISC-V cross-compilation, kernel configuration, QEMU + initramfs boot, debugging Docker bind mounts

## Repository layout

Each lab folder has its own README with the problem, the design decisions, and evidence of the result.
Only my own work is included here. Course-supplied skeletons, loaders, test scripts, kernel images and devkits are left out.

## Academic integrity

These are my own submissions. If you are taking this course now, please don't copy them. This repository stays private until the course's grading is complete.
