// SPDX-License-Identifier: GPL-2.0
/*
 * Part 1: observe context switches with the sched_switch tracepoint.
 * See the spec for the exact names and formats the tests expect.
 *
 * The loader (sched_trace.c) uses target_comm and switch_count, so it does
 * not compile until you have declared both of them.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";


/* TODO: declare target_comm (set by the loader). */
const volatile char target_comm[16] = {};

/* TODO: define struct switch_info and the switch_count map. */
struct switch_info {
    char comm[16];
    u64 count;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);                  /* next_pid */
    __type(value, struct switch_info);
} switch_count SEC(".maps");

static __always_inline int comm_eq(const volatile char *a, const volatile char *b)
{
    for (int i = 0; i < 16; i++) {
        char ca = a[i], cb = b[i];
        if (ca != cb)   return 0;   // differ → not equal
        if (ca == '\0') return 1;   // both hit end, all matched → equal
    }
    return 1;                       // all 16 chars matched
}


SEC("tp/sched/sched_switch")


int handle_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    u32 prev_pid = ctx->prev_pid;
    u32 next_pid = ctx->next_pid;
    char prev_comm[16];
    char next_comm[16];
    bpf_probe_read_kernel(&prev_comm, sizeof(prev_comm), &ctx->prev_comm);
    bpf_probe_read_kernel(&next_comm, sizeof(next_comm), &ctx->next_comm);
    if (target_comm[0] != '\0') {
        if (comm_eq(prev_comm, target_comm) || comm_eq(next_comm, target_comm))
            bpf_printk("switch: %s(%d) -> %s(%d)", prev_comm, prev_pid, next_comm, next_pid);
    }
    


    /* 1-2: count switch-ins per next_pid          → step after */
    struct switch_info *ptr = bpf_map_lookup_elem(&switch_count, &next_pid);
    if (ptr == NULL){       // first time seen this PID
        struct switch_info fresh = {};
        bpf_probe_read_kernel(fresh.comm, sizeof(fresh.comm), &next_comm);
        fresh.count = 1;
        bpf_map_update_elem(&switch_count, &next_pid, &fresh, BPF_ANY);
    } else{
        __sync_fetch_and_add(&ptr->count, 1);
        bpf_probe_read_kernel(&ptr->comm, sizeof(ptr->comm), &next_comm);
    }                  // seen before(no pointer check needed, it exists)
    

    return 0;
}