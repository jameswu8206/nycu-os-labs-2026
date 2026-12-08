// SPDX-License-Identifier: BSD-3-Clause
//
// filelocker BPF program (OS HW3, Part 2).
// Based on the "bad-bpf" project by pathtofile (BSD-3-Clause):
//   https://github.com/pathtofile/bad-bpf
//
// DISCLAIMER: Provided for educational purposes only, to demonstrate how eBPF
// can observe and tamper with user-space I/O. Run it only inside this course's
// sandboxed guest.
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "filelocker.h"

#define FD_PENDING ((unsigned int)-1)   /* flagged at openat-enter, not yet a real fd */
char LICENSE[] SEC("license") = "Dual BSD/GPL";

//comparing the arguments in their string
static __always_inline int comm_eq(const volatile char *a, const volatile char *b)
{
    for (int i = 0; i < 16; i++) {
        char ca = a[i], cb = b[i];
        if (ca != cb)   return 0;
        if (ca == '\0') return 1;
    }
    return 1;
}
/* ========================================================================
 * Everything below the maps and globals is yours to write. Fill in each TODO.
 *
 * Big picture: when any process opens the locked file, replace what its
 * read() returns with a fixed payload, UNLESS the caller's UID has unlocked
 * the file by writing the passphrase. 
 * ===================================================================== */

/* ------------------------------------------------------------------ maps */

// Ringbuffer map to pass event messages from the kernel to user space.
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 256 * 1024);
} rb SEC(".maps");

// Per-caller (pid_tgid) -> file descriptor returned by openat() for the
// locked file. Written across the openat enter/exit pair.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, size_t);
  __type(value, unsigned int);
} map_fds SEC(".maps");

// Per-caller (pid_tgid) -> user-space buffer address passed to read().
// Written on read enter, consumed on read exit.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, size_t);
  __type(value, long unsigned int);
} map_buff_addrs SEC(".maps");

// UID -> whitelisted flag. A UID present here has unlocked the file and its
// reads are left untouched.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 8192);
  __type(key, int);
  __type(value, unsigned short);
} map_whitelist_uid SEC(".maps");

/* --------------------------------------------------------------- globals */

// Payload shown instead of the real file contents.
const volatile int payload_len = 0;
const volatile char payload[max_payload_len];

// Name of the file to lock (compared against the openat() path argument).
const volatile int locked_filename_len = 0;
const volatile char locked_filename[max_locked_filename_len];

// Passphrase that unlocks the file for the calling UID.
const volatile int unlock_passwd_len = 0;
const volatile char unlock_passwd[max_unlock_passwd_len];

/* ----------------------------------------------------------------- hooks */

SEC("tp/syscalls/sys_enter_openat")
int handle_openat_enter(struct trace_event_raw_sys_enter *ctx) {
  // TODO:
  //   Read the path argument (ctx->args[1], a user-space pointer) and compare
  //   it against `locked_filename`, byte-by-byte. 
  //   If it is NOT the locked file (i.e. filename mismatched), return 0.
  //   If it IS the locked file, create an temporary entry in map_fds 
  //    keyed by the current pid_tgid.
  const char *user_path = (const char *)ctx->args[1];
  if (!user_path) return 0;

  // Check the length of the filename first
  int n = locked_filename_len;
  if (n <= 0 || n >= max_locked_filename_len) return 0;

  //allocate space for the string
  char filename[max_locked_filename_len];
  //copy fromuserspace to kernel space
  bpf_probe_read_user_str(filename, sizeof(filename), user_path);

  //check if the filename matches the locked filename
  for (int i = 0; i < max_locked_filename_len; i++) {
      if (i >= n) break;
      if (filename[i] != locked_filename[i]) return 0;    /* mismatch */
  }
  if (filename[n] != '\0') return 0;   //string end with /0 as always


  //mark this pid_tgid as pending in the map_fds(file a case that sb is accessing the locked file)
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int pending = FD_PENDING;
  bpf_map_update_elem(&map_fds, &pid_tgid, &pending, BPF_ANY);
  
  return 0;
}

SEC("tp/syscalls/sys_exit_openat")
int handle_openat_exit(struct trace_event_raw_sys_exit *ctx) {
  // TODO:
  //   If this caller's pid_tgid is in map_fds as an temporary entry 
  //    (i.e. it just opened the locked file), store the returned file 
  //    descriptor (ctx->ret) as the map value.
  //   Otherwise return 0.
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int *fd_ptr = bpf_map_lookup_elem(&map_fds, &pid_tgid);
  //file is not the locked file, we dont care about that
  if (!fd_ptr) return 0;
  //if the fd is not pending, we dont care about that
  if (*fd_ptr != FD_PENDING) return 0;
  //confirmed that this is the locked file, we store the fd in the map
  *fd_ptr = (unsigned int)ctx->ret;
  return 0;
}

SEC("tp/syscalls/sys_enter_read")
int handle_read_enter(struct trace_event_raw_sys_enter *ctx) {
  // TODO:
  //   Decide whether this read() should be masked, and if so record buffer address.
  //     1. Look up the caller's locked fd in map_fds; if absent, return 0.
  //     2. If the caller's UID is in map_whitelist_uid, return 0.
  //     3. Only act when the read()'s fd is the locked fd.
  //     4. Save the read buffer address in map_buff_addrs keyed by pid_tgid
  //check this person, and the file it is accessing
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int *fd_ptr = bpf_map_lookup_elem(&map_fds, &pid_tgid);
  //file is not the locked file, we dont care about that
  if (!fd_ptr) return 0;
  //check if the uid is whitelisted, if so we dont care about that
  int uid = bpf_get_current_uid_gid();
  if (bpf_map_lookup_elem(&map_whitelist_uid, &uid)) return 0;
  //check if its looking for the same locked file, if not we dont care about that
  if ((unsigned int)ctx->args[0] != *fd_ptr) return 0;
  //save the buffer address in the map_buff_addrs keyed by pid_tgid
  long unsigned int buf_addr = ctx->args[1];
  bpf_map_update_elem(&map_buff_addrs, &pid_tgid, &buf_addr, BPF_ANY);
  return 0;
}

SEC("tp/syscalls/sys_enter_write")
int handle_write_enter(struct trace_event_raw_sys_enter *ctx)
{
    //bound length check
    int n = unlock_passwd_len;
    if (n <= 0 || n > max_unlock_passwd_len)
        return 0;

    //check if the args a echoing the passphrase, if not we dont care about that
    char comm[TASK_COMM_LEN];
    bpf_get_current_comm(comm, sizeof(comm));
    if (!comm_eq(comm, "echo") && !comm_eq(comm, "bash"))
        return 0;

    //read the secret word from user
    char buf[max_unlock_passwd_len];
    bpf_probe_read_user(buf, sizeof(buf), (const void *)ctx->args[1]);

    //check if the user input match the secret word, if not, return(early exit, do nothing)
    for (int i = 0; i < max_unlock_passwd_len; i++) {
        if (i >= n)
            break;
        if (buf[i] != unlock_passwd[i])
            return 0;
    }

    //if the user input match the secret word(did not return), we add the uid to the whitelist
    int uid = (int)bpf_get_current_uid_gid();
    unsigned short yes = 1;
    bpf_map_update_elem(&map_whitelist_uid, &uid, &yes, BPF_ANY);
    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (e) {
      e->type = EVENT_WHITELIST;
      e->pid  = bpf_get_current_pid_tgid() >> 32;
      e->uid  = uid;
      bpf_get_current_comm(e->comm, sizeof(e->comm));
      e->success = 1;
      bpf_ringbuf_submit(e, 0);
    }

    return 0;
}
SEC("tp/syscalls/sys_exit_read")
int handle_read_exit(struct trace_event_raw_sys_exit *ctx) {
  // TODO:
  //   1. Look up this pid_tgid in map_buff_addrs; if absent, return 0.
  //      Remove the entry once used, so later reads are not matched again.
  //   2. Read ctx->ret once; if it is <= 0, return 0.
  //   3. Rewrite the first payload_len bytes of read buffer with `payload`
  //      and set the rest of bytes to NUL.
  //      (Note: It is guaranteed that payload_len <= ctx->ret <= max_payload_len.)
  //   4. Write it back with bpf_probe_write_user. Only ever write as many
  //      bytes as the read() returned.
  //      (hint: To write, using bpf_probe_write_user. For the len parameter
  //        you may need to explicitly clamp the value into [1, max_payload_len]
  //        in order to satisfy the verifier.)
  //   5. Emit an EVENT_BLOCK_READ event on `rb`.

    size_t pid_tgid = bpf_get_current_pid_tgid();

  // Look up the user buffer address for this pid_tgid in map_buff_addrs
  long unsigned int *buf_ptr = bpf_map_lookup_elem(&map_buff_addrs, &pid_tgid);
  if (!buf_ptr) return 0;
  long unsigned int buf = *buf_ptr;
  bpf_map_delete_elem(&map_buff_addrs, &pid_tgid);

  //check what is to write to the user buffer
  long ret = ctx->ret;
  if (ret <= 0 || ret > max_payload_len) return 0;   /* ret ∈ [1,128] */
  unsigned int n = ret;                              /* unsigned → min ≥ 0 */

  //overwrite the user buffer straight from payload (zero-padded past payload_len)
  bpf_probe_write_user((void *)buf, (const void *)payload, n);


  struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (e) {
      e->type = EVENT_BLOCK_READ;
      e->pid  = pid_tgid >> 32;
      e->uid  = (int)bpf_get_current_uid_gid();
      bpf_get_current_comm(e->comm, sizeof(e->comm));
      e->success = 1;
      bpf_ringbuf_submit(e, 0);
  }
    
  
  return 0;
}

SEC("tp/syscalls/sys_enter_close")
int handle_close_enter(struct trace_event_raw_sys_enter *ctx) {
  // TODO:
  //   If this pid_tgid is one we were tracking (present in map_fds) AND the
  //   fd being closed (ctx->args[0]) is the recorded locked fd, delete its
  //   entries from map_fds and map_buff_addrs to clean up. Otherwise
  //   return 0 (closing an unrelated fd must not drop the lock).
  
  //close and release and delete all the filed or logged space for this pid_tgid
  size_t pid_tgid = bpf_get_current_pid_tgid();
  unsigned int *fd_ptr = bpf_map_lookup_elem(&map_fds, &pid_tgid);
  if (!fd_ptr) return 0;   /* not a tracked caller */
  if ((unsigned int)ctx->args[0] == *fd_ptr) {
    bpf_map_delete_elem(&map_fds, &pid_tgid);
    bpf_map_delete_elem(&map_buff_addrs, &pid_tgid);
  }
  return 0;
}
