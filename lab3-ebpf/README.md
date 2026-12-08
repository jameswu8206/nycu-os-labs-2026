# Lab 3 — Programming a Running Kernel with eBPF

Three BPF programs for a RISC-V Linux 6.18 guest. They go from **observing** the kernel, to **changing data** it returns, to **replacing a kernel policy**.
For each part the course provided the user-space loader and the tests. The `.bpf.c` files here are my own work.

| Part | Program | Hook | Public tests |
|---|---|---|---|
| 1 | [`sched_trace.bpf.c`](part1-sched_trace/sched_trace.bpf.c) | tracepoint `sched/sched_switch` | **4/4** |
| 2 | [`filelocker.bpf.c`](part2-filelocker/filelocker.bpf.c) | tracepoints `openat`, `read`, `write`, `close` (enter / exit) | **18/18** |
| 3 | [`scx_mlfq.bpf.c`](part3-scx_mlfq/scx_mlfq.bpf.c) | sched_ext `struct_ops` scheduler | **5/5** |

## Part 1 — Context-switch tracer

On every context switch: print a line through `bpf_printk` when the target program is the one **leaving** or **getting** the CPU, and count how many times each PID gets the CPU in a hash map (key `next_pid`, value `{comm, count}`).
- Insert the entry the first time a PID is seen, then increment it with `__sync_fetch_and_add`, because several CPUs update the same entry at once.
- String compare loops have a fixed bound, which the verifier requires.

Evidence: [`screenshots/part1_test.png`](screenshots/part1_test.png), [`screenshots/part1.png`](screenshots/part1.png)

## Part 2 — File-read interceptor (`filelocker`)

Reading a locked file returns a fixed payload instead of the real contents, **unless the reader's UID has written the passphrase**.

```
openat enter  path == locked file?   → mark this thread FD_PENDING
openat exit                          → record the returned fd
read   enter  fd matches, UID locked → remember the user buffer address
read   exit   real bytes are in      → overwrite them with the payload (bpf_probe_write_user)
close  enter                         → drop the per-access state
write  enter  passphrase from echo   → add the UID to the whitelist (permanent)
```

- **Two kinds of state, two keys:** per-access notes are keyed by `pid_tgid`; the unlock is keyed by **UID**, so it applies to every shell that user runs.
- `FD_PENDING` is `-1`, not `0`, because 0 is a valid fd. The exit hook fills only entries that are still pending, so a later unrelated `openat` can't overwrite the locked fd.
- Verifier fixes: a NULL check after every map lookup; constant loop bounds with an early `break`; the write length clamped to `[1, max]` before `bpf_probe_write_user`.

## Part 3 — MLFQ CPU scheduler on sched_ext

A 3-level Multi-Level Feedback Queue (OSTEP ch. 8): slices of 2 / 4 / 8 ms and a priority boost every 200 ms. Both can be set from the command line.

| Callback | Role |
|---|---|
| `init` | create one dispatch queue (DSQ) per level |
| `init_task` | per-task storage `{level = 0, gen}` |
| `enqueue` | insert into `DSQ[level]` with `slice_ns[level]` |
| `dispatch` | strict priority: take one task from the first non-empty queue, levels 0 → 1 → 2 |
| `stopping` | slice used up (`p->scx.slice == 0`) → demote one level (lowest is 2) |
| boost | every `boost_ns`: move waiting tasks from DSQ 1 and 2 to DSQ 0 with the level-0 slice |

**Lazy boost through a generation counter:** a boost only increments a global `boost_gen`. Each task keeps the value it last saw. The next time `enqueue` or `stopping` handles the task, a mismatch resets it to level 0. This costs O(1) per boost instead of visiting every task. The check runs *before* demotion in `stopping`, so a boosted task goes 0 → 1 and never 2 → 3.

Bugs found in review before testing: an inverted demotion condition (`level > 0` meant no task ever left level 0), and a `return` on both branches of the dispatch loop (only level 0 was ever checked, so lower levels would starve).

### Test output

```
== Part 3 public tests ==
[1/5] load and attach                          PASS  state=enabled ops=mlfq
[2/5] tasks keep running, not kicked out       PASS
[3/5] demotion (2 hogs on CPU 1)               PASS  demote +86, L2 +369
[4/5] slice of each level (-s 3,6,12)          PASS  runs: 3ms=17 6ms=39 12ms=276 / 336
[5/5] priority boost (-b 100)                  PASS  43 boosts in ~5 s (expected ~10/s)

5 passed, 0 failed
```

Test 4 confirms the slice is read from `slice_ns[]` rather than hard-coded. Most runs are 12 ms long (level 2), with 3 ms and 6 ms runs right after each boost.

**Known limit:** the boost only happens inside `dispatch`, so on an idle system it fires less often than every `boost_ns`. A precise period would need a `bpf_timer`.
