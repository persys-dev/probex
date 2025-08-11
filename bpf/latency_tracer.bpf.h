#ifndef __LATENCY_TRACER_BPF_H
#define __LATENCY_TRACER_BPF_H

#include <bpf/bpf_helpers.h>

// Define named structs for clarity and to avoid incomplete type errors
struct process_info_t {
    u32 pid;
    u32 cgroup_id;
    char comm[16];
};

struct hist_key_t {
    u32 pid;
    u32 cgroup_id;
};

struct syscall_hist_key_t {
    u32 pid;
    u32 cgroup_id;
    u32 syscall_id;
};

// Debug map to count probe firings
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 25);
    __type(key, u32);
    __type(value, u64);
} debug_count SEC(".maps");

// Process info map
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64); // pid_tgid
    __type(value, struct process_info_t);
} process_info SEC(".maps");

// Per-CPU array map for zero-initialized histogram
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64[32]);
} zero_hist SEC(".maps");

// Map for syscall start times
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} syscall_start SEC(".maps");

// Histogram for syscall latencies
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct syscall_hist_key_t);
    __type(value, u64[32]);
} syscall_hist SEC(".maps");

// Map for block I/O start times
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} io_start SEC(".maps");

// Histogram for block I/O latencies
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} io_hist SEC(".maps");

// Map for TCP connect, send, recv, accept, close start times
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} tcp_connect_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} tcp_send_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} tcp_recv_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} tcp_accept_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} tcp_close_start SEC(".maps");

// Histograms for TCP events
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} tcp_connect_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} tcp_send_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} tcp_recv_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} tcp_accept_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} tcp_close_hist SEC(".maps");

// Map for TCP retransmit counts
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64);
} tcp_retransmit_count SEC(".maps");

// Map for page fault start times
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} page_fault_start SEC(".maps");

// Histogram for page fault latencies
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} page_fault_hist SEC(".maps");

// Map for scheduling delay start times
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} sched_delay_start SEC(".maps");

// Histogram for scheduling delays
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} sched_delay_hist SEC(".maps");

// Map for file open/close start times
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} openat_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u64);
    __type(value, u64);
} close_start SEC(".maps");

// Histograms for file open/close
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} openat_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, struct hist_key_t);
    __type(value, u64[32]);
} close_hist SEC(".maps");

// Config map for dynamic syscall filtering
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, u32); // syscall_id
    __type(value, u32); // enabled (1 = enabled, 0 = disabled)
} syscall_filter SEC(".maps");

#endif /* __LATENCY_TRACER_BPF_H */