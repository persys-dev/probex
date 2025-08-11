# Probex: A Comprehensive System Monitoring Tool Using eBPF

## Overview

**Probex** is a lightweight, high-performance system monitoring tool designed to collect and analyze low-level performance metrics on Linux systems using **eBPF (extended Berkeley Packet Filter)**. It attaches probes to various kernel events to measure latencies and counts for system calls, network operations, disk I/O, page faults, and scheduling activities. These metrics are exposed via a Prometheus-compatible `/metrics` endpoint, enabling integration with modern observability stacks for monitoring, visualization, and alerting.

The tool is particularly suited for environments requiring detailed performance insights, such as containerized workloads (e.g., Docker), microservices, and high-performance computing. By leveraging eBPF, `probex` minimizes overhead while providing granular data, making it ideal for diagnosing performance bottlenecks, optimizing system resources, and ensuring efficient operation of critical applications.

## What is Probex Good For?

`Probex` excels in scenarios where fine-grained system performance data is needed. Its key strengths include:

1. **Performance Diagnosis**:
   - Identifies latency bottlenecks in system calls (e.g., `openat`, `close`, `read`), TCP operations (e.g., connect, send, receive, accept), disk I/O, page faults, and scheduling delays.
   - Helps pinpoint whether issues stem from kernel-level operations, specific processes, or containers.

2. **Container Monitoring**:
   - Resolves process and container names (via Docker API) to associate metrics with specific workloads, making it valuable for Kubernetes or Docker-based environments.
   - Filters metrics by process names, allowing targeted monitoring of critical applications.

3. **Real-Time Observability**:
   - Exposes metrics in Prometheus format, enabling integration with dashboards (e.g., Grafana) for real-time visualization and alerting.
   - Supports high-frequency updates (configurable interval, default 5 seconds) for near-real-time insights.

4. **Low Overhead**:
   - Uses eBPF for efficient, in-kernel data collection, minimizing CPU and memory usage compared to traditional profiling tools.
   - Optimized Go implementation reduces user-space processing overhead.

5. **Customizable Filtering**:
   - Configurable via a JSON file (`/etc/probex/config.json`) to filter metrics by process names, allowing focus on specific workloads.

6. **Debugging and Development**:
   - Provides detailed metrics for system-level debugging, useful for kernel developers, system administrators, and DevOps engineers.
   - Supports `/debug/pprof` endpoint for profiling the application itself, aiding in performance optimization.

## What Does Probex Do?

`Probex` performs the following core functions:

1. **Attaches eBPF Probes**:
   - Hooks into kernel events using tracepoints, kprobes, and kretprobes for system calls (`read`, `openat`, `close`), TCP operations (`tcp_v4_connect`, `tcp_sendmsg`, `tcp_recvmsg`, `tcp_close`, `tcp_retransmit`), disk I/O (`block_rq_issue`, `block_rq_complete`), page faults (`page_fault_user`, `handle_mm_fault`), and scheduling (`sched_switch`, `sched_wakeup`).

2. **Collects Latency and Event Metrics**:
   - Measures latency histograms for various operations, stored in eBPF maps with 32 buckets (covering nanoseconds to milliseconds).
   - Counts events like TCP retransmits, providing insight into network reliability.

3. **Processes and Caches Data**:
   - Resolves process names and container IDs (via `/proc` and Docker API) to enrich metrics with context.
   - Caches process and container information to reduce redundant system calls.

4. **Exposes Metrics**:
   - Publishes metrics to a Prometheus `/metrics` endpoint with labels for container, process, PID, and (for syscalls) syscall ID.
   - Metrics include:
     - `latentscope_syscall_latency_seconds`: Latency for system calls.
     - `latentscope_io_latency_seconds`: Disk I/O latency.
     - `latentscope_tcp_connect_latency_seconds`: TCP connect latency.
     - `latentscope_tcp_send_latency_seconds`: TCP sendmsg latency.
     - `latentscope_tcp_recv_latency_seconds`: TCP recvmsg latency.
     - `latentscope_tcp_accept_latency_seconds`: TCP accept latency.
     - `latentscope_tcp_close_latency_seconds`: TCP close latency.
     - `latentscope_page_fault_latency_seconds`: Page fault latency.
     - `latentscope_sched_delay_latency_seconds`: Scheduling delay.
     - `latentscope_openat_latency_seconds`: File open latency.
     - `latentscope_close_latency_seconds`: File close latency.
     - `latentscope_tcp_retransmit_total`: Count of TCP retransmits.

5. **Optimizes Performance**:
   - Uses a buffered channel (`updateChan`) for asynchronous metric updates, reducing contention.
   - Employs caching (`commCache`, `cgroupCache`) to minimize `/proc` accesses.
   - Aggregates Prometheus observations to reduce channel send overhead.

## Key Features

- **eBPF-Based Data Collection**: Leverages kernel-level probes for efficient, low-overhead metric collection.
- **Prometheus Integration**: Exposes metrics in a format compatible with Prometheus, with rich labels for detailed analysis.
- **Container Awareness**: Integrates with Docker to associate metrics with container names.
- **Configurable Filtering**: Supports process name filtering via configuration file.
- **Thread-Safe Design**: Uses mutexes and channels to ensure safe concurrent operation.
- **Optimized Performance**: Reduces CPU usage through aggregated updates, precomputed values, and caching.
- **Error Handling**: Includes robust checks to prevent panics (e.g., nil metric checks) and logs errors for debugging.
- **Profiling Support**: Exposes `/debug/pprof` for performance analysis of the application itself.

## Use Cases

1. **Performance Troubleshooting**:
   - Identify slow system calls or network operations affecting application performance.
   - Example: Detect high `openat` latency in a file-heavy workload.

2. **Containerized Workload Monitoring**:
   - Monitor latency and event counts for Docker containers in a microservices architecture.
   - Example: Track TCP retransmits in a specific container to diagnose network issues.

3. **System Optimization**:
   - Analyze scheduling delays or page faults to optimize kernel parameters or application behavior.
   - Example: Tune scheduler settings based on `sched_delay` metrics.

4. **Capacity Planning**:
   - Use latency histograms to understand system resource utilization and plan hardware upgrades.
   - Example: Identify disk I/O bottlenecks with `io_latency_seconds`.

5. **Debugging Kernel Issues**:
   - Provide kernel developers with detailed metrics for specific syscalls or network events.
   - Example: Investigate TCP connection issues with `tcp_connect_latency_seconds`.

6. **Observability in Production**:
   - Integrate with Prometheus and Grafana for real-time dashboards and alerting.
   - Example: Set up alerts for high `tcp_retransmit_total` counts indicating network instability.

## Technical Details

### Architecture

- **eBPF Program**: Defined in `latencytracer.bpf.c`, compiled into BPF objects loaded via `cilium/ebpf`. Probes are attached to kernel events using tracepoints, kprobes, and kretprobes.
- **Go Application**: The user-space program (`main.go`) reads eBPF maps, processes data, and exposes metrics via HTTP.
- **Prometheus Metrics**: Uses `prometheus/client_golang` to create histogram and counter metrics with labels.
- **Docker Integration**: Uses `docker/docker/client` to resolve container names from cgroup IDs.
- **Concurrency**: Employs a buffered channel (`updateChan`) for asynchronous metric updates and `sync.RWMutex` for thread-safe metric caching.

### Key Components

- **Configuration**: Loaded from `/etc/probex/config.json` or environment variable `PROBEX_CONFIG_PATH`. Includes process filters, update interval, and HTTP port.
- **Metric Cache**: Stores `prometheus.Histogram` and `prometheus.Counter` instances to avoid repeated `WithLabelValues` calls.
- **Cgroup and Comm Cache**: Reduces `/proc` reads by caching process names and container IDs.
- **Update Loop**: Runs every 5 seconds (configurable) to read eBPF maps and update Prometheus metrics.

### Performance Optimizations

- **Aggregated Updates**: Combines multiple observations into single channel sends to reduce `runtime.chansend` overhead.
- **Precomputed Buckets**: Calculates histogram bucket boundaries once to avoid repeated floating-point operations.
- **Efficient String Handling**: Uses `strings.Join` instead of `fmt.Sprintf` to minimize allocations.
- **Caching**: Leverages `sync.Map` for process and container names to reduce system calls.
- **Thread Safety**: Minimizes mutex contention with single lock/unlock cycles per metric update.

### Dependencies

- `github.com/cilium/ebpf`: For loading and interacting with eBPF programs.
- `github.com/docker/docker/client`: For resolving container names.
- `github.com/prometheus/client_golang`: For Prometheus metric creation and exposure.

### Metrics Exposed

- **Histograms**: Latency distributions for syscalls, I/O, TCP operations, page faults, scheduling delays, and file operations.
- **Counters**: Event counts for TCP retransmits.
- **Labels**: `container`, `process`, `pid`, and (for syscalls) `syscall_id`.

## Setup and Usage

### Prerequisites

- Linux kernel 4.17+ (for eBPF support).
- Go 1.18+ for building the application.
- Docker for container name resolution (optional).
- Prometheus for metric collection (optional).

### Installation

1. Clone the repository:

   ```bash
   git clone <probex-repo>
   cd probex
   ```

2. Build the application:

   ```bash
   go build -o probex ./cmd
   ```

3. (Optional) Configure settings in `/etc/probex/config.json`:

   ```json
   {
       "process_filter": ["nginx", "mysqld"],
       "interval_ms": 5000,
       "port": ":8080"
   }
   ```

4. Run the application:

   ```bash
   sudo ./probex > probex.log 2>&1 &
   ```

### Testing

1. Generate system activity to trigger metrics:

   ```bash
   curl http://example.com
   dd if=/dev/zero of=/tmp/testfile bs=1M count=100
   nc -l 12345 & echo "test" | nc 127.0.0.1 12345
   ```

2. Check metrics:

   ```bash
   curl http://localhost:8080/metrics
   ```

3. Profile performance (if needed):

   ```bash
   go tool pprof http://localhost:8080/debug/pprof/profile
   ```

### Integration with Prometheus

Add to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: 'probex'
    static_configs:
      - targets: ['localhost:8080']
```

## Limitations

- Requires root privileges to attach eBPF probes.
- Dependent on Docker for container name resolution; falls back to "host" if Docker is unavailable.
- TCP retransmit metrics may be empty if no retransmit events occur or if the eBPF probe is misconfigured.
- High-frequency updates with many processes may increase CPU usage, though optimizations mitigate this.

## Future Improvements

- Add support for more eBPF probes (e.g., UDP, file system events).
- Implement metric batching in eBPF maps to reduce user-space processing.
- Support additional container runtimes (e.g., containerd, Podman).
- Add configurable bucket ranges for histograms.

## Conclusion

`Probex` is a powerful tool for monitoring and debugging Linux system performance, offering detailed, low-overhead metrics via eBPF and Prometheus. It is ideal for DevOps engineers, system administrators, and developers working on performance-critical applications, particularly in containerized environments. Its optimized design ensures efficient operation, while its rich metric set enables comprehensive system observability.
