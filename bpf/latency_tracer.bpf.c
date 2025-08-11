#include "vmlinux.h"
#include "latency_tracer.bpf.h"

// Custom log2l function for better bucket distribution
static inline int log2l(u64 x) {
    if (x < 1000) { // <1µs
        int bucket = x / 100; // Buckets 0-9: 0-900ns in 100ns steps
        return bucket > 9 ? 9 : bucket;
    }
    x = x / 1000; // Convert to µs
    if (x < 1) return 10; // 1µs
    // Explicitly compute log2 for buckets 10-31
    int log = 10;
    if (x >= (1ULL << 21)) log = 31;
    else if (x >= (1ULL << 20)) log = 30;
    else if (x >= (1ULL << 19)) log = 29;
    else if (x >= (1ULL << 18)) log = 28;
    else if (x >= (1ULL << 17)) log = 27;
    else if (x >= (1ULL << 16)) log = 26;
    else if (x >= (1ULL << 15)) log = 25;
    else if (x >= (1ULL << 14)) log = 24;
    else if (x >= (1ULL << 13)) log = 23;
    else if (x >= (1ULL << 12)) log = 22;
    else if (x >= (1ULL << 11)) log = 21;
    else if (x >= (1ULL << 10)) log = 20;
    else if (x >= (1ULL << 9)) log = 19;
    else if (x >= (1ULL << 8)) log = 18;
    else if (x >= (1ULL << 7)) log = 17;
    else if (x >= (1ULL << 6)) log = 16;
    else if (x >= (1ULL << 5)) log = 15;
    else if (x >= (1ULL << 4)) log = 14;
    else if (x >= (1ULL << 3)) log = 13;
    else if (x >= (1ULL << 2)) log = 12;
    else if (x >= (1ULL << 1)) log = 11;
    else log = 10;
    return log;
}

static inline int update_histogram(struct bpf_map *hist_map, u32 pid, u32 cgroup_id, u64 delta, u32 syscall_id) {
    int bucket = log2l(delta);
    if (bucket < 0 || bucket >= 32)
        return 0;

    struct syscall_hist_key_t key __attribute__((aligned(8))) = {
        .pid = pid,
        .cgroup_id = cgroup_id,
        .syscall_id = syscall_id
    };

    u64 *hist = bpf_map_lookup_elem(hist_map, &key);
    if (!hist) {
        u32 zero_key = 0;
        u64 *zero = bpf_map_lookup_elem(&zero_hist, &zero_key);
        if (!zero)
            return 0;
        bpf_map_update_elem(hist_map, &key, zero, BPF_NOEXIST);
        hist = bpf_map_lookup_elem(hist_map, &key);
        if (!hist)
            return 0;
    }

    // Manual unrolled case to satisfy verifier
    switch (bucket) {
        case 0: __sync_fetch_and_add(&hist[0], 1); break;
        case 1: __sync_fetch_and_add(&hist[1], 1); break;
        case 2: __sync_fetch_and_add(&hist[2], 1); break;
        case 3: __sync_fetch_and_add(&hist[3], 1); break;
        case 4: __sync_fetch_and_add(&hist[4], 1); break;
        case 5: __sync_fetch_and_add(&hist[5], 1); break;
        case 6: __sync_fetch_and_add(&hist[6], 1); break;
        case 7: __sync_fetch_and_add(&hist[7], 1); break;
        case 8: __sync_fetch_and_add(&hist[8], 1); break;
        case 9: __sync_fetch_and_add(&hist[9], 1); break;
        case 10: __sync_fetch_and_add(&hist[10], 1); break;
        case 11: __sync_fetch_and_add(&hist[11], 1); break;
        case 12: __sync_fetch_and_add(&hist[12], 1); break;
        case 13: __sync_fetch_and_add(&hist[13], 1); break;
        case 14: __sync_fetch_and_add(&hist[14], 1); break;
        case 15: __sync_fetch_and_add(&hist[15], 1); break;
        case 16: __sync_fetch_and_add(&hist[16], 1); break;
        case 17: __sync_fetch_and_add(&hist[17], 1); break;
        case 18: __sync_fetch_and_add(&hist[18], 1); break;
        case 19: __sync_fetch_and_add(&hist[19], 1); break;
        case 20: __sync_fetch_and_add(&hist[20], 1); break;
        case 21: __sync_fetch_and_add(&hist[21], 1); break;
        case 22: __sync_fetch_and_add(&hist[22], 1); break;
        case 23: __sync_fetch_and_add(&hist[23], 1); break;
        case 24: __sync_fetch_and_add(&hist[24], 1); break;
        case 25: __sync_fetch_and_add(&hist[25], 1); break;
        case 26: __sync_fetch_and_add(&hist[26], 1); break;
        case 27: __sync_fetch_and_add(&hist[27], 1); break;
        case 28: __sync_fetch_and_add(&hist[28], 1); break;
        case 29: __sync_fetch_and_add(&hist[29], 1); break;
        case 30: __sync_fetch_and_add(&hist[30], 1); break;
        case 31: __sync_fetch_and_add(&hist[31], 1); break;
    }

    return 0;
}

// Helper function to increment debug counter
static inline void inc_debug_counter(u32 index) {
    if (index >= 25) return;
    u64 *count = bpf_map_lookup_elem(&debug_count, &index);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }
}

// Helper to store process info
static inline void store_process_info(u64 pid_tgid) {
    u32 pid = pid_tgid >> 32;
    u32 cgroup_id = bpf_get_current_cgroup_id();
    char comm[16] = {};
    bpf_get_current_comm(&comm, sizeof(comm));
    struct { u32 pid; u32 cgroup_id; char comm[16]; } info = { pid, cgroup_id, {} };
    __builtin_memcpy(info.comm, comm, sizeof(comm));
    bpf_map_update_elem(&process_info, &pid_tgid, &info, BPF_ANY);
}

// Syscall enter tracepoint for read
SEC("tracepoint/syscalls/sys_enter_read")
int trace_sys_enter_read(struct trace_event_raw_sys_enter *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(0);
    return 0;
}

// Syscall exit tracepoint for read
SEC("tracepoint/syscalls/sys_exit_read")
int trace_sys_exit_read(struct trace_event_raw_sys_exit *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&syscall_start, &pid_tgid);

    struct process_info_t *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;

    inc_debug_counter(1);
    return update_histogram(&syscall_hist, info->pid, info->cgroup_id, delta, 0);
}

// Block I/O request issue tracepoint
SEC("tracepoint/block/block_rq_issue")
int trace_block_rq_issue(struct trace_event_raw_block_rq_issue *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&io_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(2);
    return 0;
}

// Block I/O request complete tracepoint
SEC("tracepoint/block/block_rq_complete")
int trace_block_rq_complete(struct trace_event_raw_block_rq_complete *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&io_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&io_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(3);
    return update_histogram(&io_hist, info->pid, info->cgroup_id, delta, 0);
}

// TCP connect kprobe
SEC("kprobe/tcp_v4_connect")
int trace_tcp_connect_entry(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_connect_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(4);
    return 0;
}

// TCP connect kretprobe
SEC("kretprobe/tcp_v4_connect")
int trace_tcp_connect_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&tcp_connect_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&tcp_connect_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(5);
    return update_histogram(&tcp_connect_hist, info->pid, info->cgroup_id, delta, 0);
}

// TCP sendmsg kprobe
SEC("kprobe/tcp_sendmsg")
int trace_tcp_send_entry(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_send_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(6);
    return 0;
}

// TCP sendmsg kretprobe
SEC("kretprobe/tcp_sendmsg")
int trace_tcp_send_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&tcp_send_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&tcp_send_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(7);
    return update_histogram(&tcp_send_hist, info->pid, info->cgroup_id, delta, 0);
}

// TCP recvmsg kprobe
SEC("kprobe/tcp_recvmsg")
int trace_tcp_recv_entry(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_recv_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(8);
    return 0;
}

// TCP recvmsg kretprobe
SEC("kretprobe/tcp_recvmsg")
int trace_tcp_recv_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&tcp_recv_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&tcp_recv_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(9);
    return update_histogram(&tcp_recv_hist, info->pid, info->cgroup_id, delta, 0);
}

// TCP accept kprobe
SEC("kprobe/tcp_v4_rcv")
int trace_tcp_accept_entry(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_accept_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(10);
    return 0;
}

// TCP accept kretprobe
SEC("kretprobe/tcp_v4_rcv")
int trace_tcp_accept_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&tcp_accept_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&tcp_accept_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(11);
    return update_histogram(&tcp_accept_hist, info->pid, info->cgroup_id, delta, 0);
}

// TCP close kprobe
SEC("kprobe/tcp_close")
int trace_tcp_close_entry(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&tcp_close_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(12);
    return 0;
}

// TCP close kretprobe
SEC("kretprobe/tcp_close")
int trace_tcp_close_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&tcp_close_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&tcp_close_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(13);
    return update_histogram(&tcp_close_hist, info->pid, info->cgroup_id, delta, 0);
}

// TCP retransmit kprobe
SEC("kprobe/tcp_retransmit_skb")
int kprobe_tcp_retransmit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *val;
    val = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!val) return 0;

    struct { u32 pid; u32 cgroup_id; } key = {val->pid, val->cgroup_id};
    u64 *count = bpf_map_lookup_elem(&tcp_retransmit_count, &key);
    if (!count) {
        u64 zero = 0;
        bpf_map_update_elem(&tcp_retransmit_count, &key, &zero, BPF_NOEXIST);
        count = bpf_map_lookup_elem(&tcp_retransmit_count, &key);
        if (!count) return 0;
    }
    __sync_fetch_and_add(count, 1);
    inc_debug_counter(14);
    return 0;
}

// Page fault tracepoint
SEC("tracepoint/exceptions/page_fault_user")
int trace_page_fault_user(struct trace_event_raw_page_fault *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&page_fault_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(15);
    return 0;
}

// Page fault exit (using kretprobe on handle_mm_fault)
SEC("kretprobe/handle_mm_fault")
int trace_page_fault_exit(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&page_fault_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&page_fault_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(16);
    return update_histogram(&page_fault_hist, info->pid, info->cgroup_id, delta, 0);
}

// Scheduling delay (sched_switch tracepoint)
SEC("tracepoint/sched/sched_switch")
int trace_sched_switch(struct trace_event_raw_sched_switch *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&sched_delay_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(17);
    return 0;
}

// Scheduling delay (sched_wakeup tracepoint)
SEC("tracepoint/sched/sched_wakeup")
int trace_sched_wakeup(struct trace_event_raw_sched_wakeup *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&sched_delay_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&sched_delay_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(18);
    return update_histogram(&sched_delay_hist, info->pid, info->cgroup_id, delta, 0);
}

// File open (openat syscall)
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_sys_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&openat_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(19);
    return 0;
}

// File open exit
SEC("tracepoint/syscalls/sys_exit_openat")
int trace_sys_exit_openat(struct trace_event_raw_sys_exit *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&openat_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&openat_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(20);
    return update_histogram(&openat_hist, info->pid, info->cgroup_id, delta, 0);
}

// File close syscall
SEC("tracepoint/syscalls/sys_enter_close")
int trace_sys_enter_close(struct trace_event_raw_sys_enter *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    store_process_info(pid_tgid);
    u64 ts = bpf_ktime_get_ns();
    bpf_map_update_elem(&close_start, &pid_tgid, &ts, BPF_ANY);
    inc_debug_counter(21);
    return 0;
}

// File close exit
SEC("tracepoint/syscalls/sys_exit_close")
int trace_sys_exit_close(struct trace_event_raw_sys_exit *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 *start_ts = bpf_map_lookup_elem(&close_start, &pid_tgid);
    if (!start_ts) return 0;
    u64 delta = bpf_ktime_get_ns() - *start_ts;
    bpf_map_delete_elem(&close_start, &pid_tgid);

    struct { u32 pid; u32 cgroup_id; char comm[16]; } *info = bpf_map_lookup_elem(&process_info, &pid_tgid);
    if (!info) return 0;
    inc_debug_counter(22);
    return update_histogram(&close_hist, info->pid, info->cgroup_id, delta, 0);
}

char LICENSE[] SEC("license") = "GPL";