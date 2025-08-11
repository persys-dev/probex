#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_BUCKETS 32
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10000);
    __type(key, struct { u32 pid; u32 cgroup_id; {{if .IsSyscall}}u32 syscall_id;{{end}} });
    __type(value, u64[MAX_BUCKETS]);
} {{.MapName}} SEC(".maps");

SEC("{{.Section}}")
int {{.ProbeFunc}}(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u32 cgroup_id = bpf_get_current_cgroup_id();
    {{if .IsSyscall}}u32 syscall_id = ctx->orig_ax;{{end}}
    u64 ts = bpf_ktime_get_ns();
    u64 buckets[MAX_BUCKETS] = {0};

    // Linear buckets up to 1us, then exponential
    u64 delta = ts; // Simplified; real implementation tracks entry/exit
    for (int i = 0; i < 10; i++) {
        if (delta < (i + 1) * 100) {
            buckets[i]++;
            break;
        }
    }
    for (int i = 10; i < MAX_BUCKETS; i++) {
        if (delta < (1ULL << (i - 10)) * 1000) {
            buckets[i]++;
            break;
        }
    }

    struct { u32 pid; u32 cgroup_id; {{if .IsSyscall}}u32 syscall_id;{{end}} } key = {pid, cgroup_id{{if .IsSyscall}}, syscall_id{{end}}};
    bpf_map_update_elem(&{{.MapName}}, &key, buckets, BPF_ANY);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";