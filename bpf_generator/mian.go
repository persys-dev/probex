package bpf

import (
    "context"
    "encoding/json"
    "fmt"
    "log"
    "net/http"
    "os"
    "strings"
    "sync"
    "time"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
    "github.com/docker/docker/client"
    "github.com/persys-dev/probex/latencytracer"
    "github.com/prometheus/client_golang/prometheus"
    "github.com/prometheus/client_golang/prometheus/promhttp"
)

// Config holds runtime settings
type Config struct {
    ProcessFilter   []string      `json:"process_filter"`
    ContainerFilter []string      `json:"container_filter"`
    Interval        int           `json:"interval_ms"`
    Port            string        `json:"port"`
    Buckets         []float64     `json:"buckets"`
    LogLevel        string        `json:"log_level"`
    BufferSize      int           `json:"buffer_size"`
    Probes          []ProbePlugin `json:"probes"`
}

// ProbePlugin defines a dynamically loaded probe
type ProbePlugin struct {
    Name       string `json:"name"`
    Group      string `json:"group"`
    Probe      string `json:"probe"`
    Kprobe     bool   `json:"kprobe"`
    Kretprobe  bool   `json:"kretprobe"`
    ObjectFile string `json:"object_file"`
    IsSyscall  bool   `json:"is_syscall"`
    MapName    string `json:"map_name"`
    MetricName string `json:"metric_name"`
    Help       string `json:"help"`
}

// MetricCache stores Prometheus metrics
type MetricCache struct {
    Histograms map[string]prometheus.Histogram
    Counters   map[string]prometheus.Counter
    sync.RWMutex
}

// Globals
var (
    config = Config{
        Interval:   5000,
        Port:       ":8080",
        Buckets:    append([]float64{0, 1e-7, 2e-7, 3e-7, 4e-7, 5e-7, 6e-7, 7e-7, 8e-7, 9e-7}, prometheus.ExponentialBuckets(1e-6, 2, 22)...),
        BufferSize: 4096,
    }
    metricCache = MetricCache{Histograms: make(map[string]prometheus.Histogram), Counters: make(map[string]prometheus.Counter)}
    cgroupCache sync.Map
    commCache   sync.Map
    updateChan  = make(chan func(), 100)
    histograms  = make(map[string]*prometheus.HistogramVec)
    probeMaps   = make(map[string]*ebpf.Map)
    tcpRetransmit = prometheus.NewCounterVec(prometheus.CounterOpts{
        Namespace: "latentscope", Name: "tcp_retransmit_total", Help: "TCP retransmits",
    }, []string{"container", "process", "pid"})
)

func init() {
    loadConfig()
    loadProbes()
    for _, p := range config.Probes {
        h := prometheus.NewHistogramVec(prometheus.HistogramOpts{
            Namespace: "latentscope",
            Name:      p.MetricName,
            Help:      p.Help,
            Buckets:   config.Buckets,
        }, []string{"container", "process", "pid", "syscall_id"})
        histograms[p.Name] = h
        prometheus.MustRegister(h)
    }
    prometheus.MustRegister(tcpRetransmit)
    go processUpdates()
}

func loadConfig() {
    configPath := os.Getenv("PROBEX_CONFIG_PATH")
    if configPath == "" {
        configPath = "/etc/probex/config.json"
    }
    if data, err := os.ReadFile(configPath); err == nil {
        if err := json.Unmarshal(data, &config); err != nil {
            log.Printf("Failed to parse config %s: %v", configPath, err)
        }
    }
}

func loadProbes() {
    data, err := os.ReadFile("/etc/probex/probes.json")
    if err != nil {
        log.Printf("Failed to read probes.json: %v", err)
        return
    }
    var probes []ProbePlugin
    if err := json.Unmarshal(data, &probes); err != nil {
        log.Printf("Failed to parse probes.json: %v", err)
        return
    }
    config.Probes = append(config.Probes, probes...)
}

func loadProbePlugin(plugin ProbePlugin) (*ebpf.Program, *ebpf.Map, error) {
    spec, err := ebpf.LoadCollectionSpec(plugin.ObjectFile)
    if err != nil {
        return nil, nil, err
    }
    coll, err := ebpf.NewCollection(spec)
    if err != nil {
        return nil, nil, err
    }
    prog, ok := spec.Programs[plugin.Name]
    if !ok {
        coll.Close()
        return nil, nil, fmt.Errorf("program %s not found", plugin.Name)
    }
    m, ok := coll.Maps[plugin.MapName]
    if !ok {
        coll.Close()
        return nil, nil, fmt.Errorf("map %s not found", plugin.MapName)
    }
    return prog, m, nil
}

func attachProbes(objs *latencytracer.Objects) ([]link.Link, error) {
    var links []link.Link
    for _, p := range config.Probes {
        prog, m, err := loadProbePlugin(p)
        if err != nil {
            log.Printf("Failed to load probe %s: %v", p.Name, err)
            continue
        }
        var l link.Link
        if p.Kprobe {
            l, err = link.Kprobe(p.Probe, prog, nil)
        } else if p.Kretprobe {
            l, err = link.Kretprobe(p.Probe, prog, nil)
        } else {
            l, err = link.Tracepoint(p.Group, p.Probe, prog, nil)
        }
        if err != nil {
            log.Printf("Failed to attach %s: %v", p.Name, err)
            continue
        }
        links = append(links, l)
        probeMaps[p.Name] = m
        log.Printf("Attached %s", p.Name)
    }
    // Attach existing probes from latencytracer.Objects
    existingProbes := []struct{ name, group, probe string; fn interface{}; kprobe, kretprobe bool }{
        {"sys_enter_read", "syscalls", "sys_enter_read", objs.TraceSysEnterRead, false, false},
        {"tcp_v4_rcv", "tcp_v4_rcv", "tcp_v4_rcv", objs.TraceTcpAcceptEntry, true, false},
        // ... add other existing probes
    }
    for _, p := range existingProbes {
        prog, ok := p.fn.(*ebpf.Program)
        if !ok {
            log.Printf("Invalid program type for %s", p.name)
            continue
        }
        var l link.Link
        var err error
        if p.kprobe {
            l, err = link.Kprobe(p.probe, prog, nil)
        } else if p.kretprobe {
            l, err = link.Kretprobe(p.probe, prog, nil)
        } else {
            l, err = link.Tracepoint(p.group, p.probe, prog, nil)
        }
        if err != nil {
            log.Printf("Failed to attach %s: %v", p.name, err)
            continue
        }
        links = append(links, l)
        log.Printf("Attached %s", p.name)
    }
    return links, nil
}

func main() {
    cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
    if err != nil {
        log.Fatalf("Failed to initialize Docker client: %v", err)
    }
    defer cli.Close()

    objs := &latencytracer.Objects{}
    if err := latencytracer.LoadObjects(objs, nil); err != nil {
        log.Fatalf("Failed to load eBPF objects: %v", err)
    }
    defer objs.Close()

    links, err := attachProbes(objs)
    if err != nil {
        log.Fatalf("Failed to attach probes: %v", err)
    }
    defer func() {
        for _, l := range links {
            l.Close()
        }
    }()

    go func() {
        for range time.Tick(time.Duration(config.Interval) * time.Millisecond) {
            if err := updateMetrics(objs, cli); err != nil {
                log.Printf("Error updating metrics: %v", err)
            }
        }
    }()
    http.Handle("/metrics", promhttp.Handler())
    http.Handle("/metrics/json", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        metrics, err := prometheus.DefaultGatherer.Gather()
        if err != nil {
            http.Error(w, err.Error(), http.StatusInternalServerError)
            return
        }
        data, err := json.Marshal(metrics)
        if err != nil {
            http.Error(w, err.Error(), http.StatusInternalServerError)
            return
        }
        w.Header().Set("Content-Type", "application/json")
        w.Write(data)
    }))
    log.Printf("Server starting on %s", config.Port)
    log.Fatal(http.ListenAndServe(config.Port, nil))
}

func updateMetrics(objs *latencytracer.Objects, cli *client.Client) error {
    for name, h := range histograms {
        if err := updateHistogram(getMap(objs, name), h, name, cli, name == "syscall" || config.Probes[0].IsSyscall); err != nil {
            log.Printf("Failed to update %s histogram: %v", name, err)
        }
    }
    if err := updateCounter(objs.TcpRetransmitCount, tcpRetransmit, cli); err != nil {
        log.Printf("Failed to update tcp_retransmit counter: %v", err)
    }
    return nil
}

func getMap(objs *latencytracer.Objects, name string) *ebpf.Map {
    if m, ok := probeMaps[name]; ok {
        return m
    }
    switch name {
    case "syscall":
        return objs.SyscallHist
    case "io":
        return objs.IoHist
    case "tcp_connect":
        return objs.TcpConnectHist
    case "tcp_send":
        return objs.TcpSendHist
    case "tcp_recv":
        return objs.TcpRecvHist
    case "tcp_accept":
        return objs.TcpAcceptHist
    case "tcp_close":
        return objs.TcpCloseHist
    case "page_fault":
        return objs.PageFaultHist
    case "sched_delay":
        return objs.SchedDelayHist
    case "openat":
        return objs.OpenatHist
    case "close":
        return objs.CloseHist
    default:
        return nil
    }
}

func processUpdates() {
    for update := range updateChan {
        update()
    }
}

func pidExists(pid uint32) bool {
    _, err := os.Stat(fmt.Sprintf("/proc/%d/stat", pid))
    return err == nil
}

func getProcessName(pid uint32) string {
    if comm, ok := commCache.Load(pid); ok {
        return comm.(string)
    }
    data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
    if err != nil {
        return "unknown"
    }
    comm := strings.TrimSpace(string(data))
    commCache.Store(pid, comm)
    return comm
}

func checkRunningContainers(containerID string) (string, bool) {
    if containerID == "" {
        return "", false
    }
    cmd := exec.Command("docker", "ps", "-a", "--format", "{{.ID}}\t{{.Names}}")
    output, err := cmd.Output()
    if err != nil {
        log.Printf("Failed to run docker ps: %v", err)
        return "", false
    }
    for _, line := range strings.Split(string(output), "\n") {
        if line == "" {
            continue
        }
        parts := strings.Split(line, "\t")
        if len(parts) != 2 {
            continue
        }
        id, name := parts[0], parts[1]
        if strings.Contains(id, containerID) || strings.Contains(containerID, id) {
            return name, true
        }
    }
    return "", false
}

func getContainerName(cli *client.Client, pid, cgroupID uint32) string {
    if val, ok := cgroupCache.Load(cgroupID); ok {
        return val.(string)
    }
    cgroupPath := fmt.Sprintf("/proc/%d/cgroup", pid)
    data, err := os.ReadFile(cgroupPath)
    if err != nil {
        log.Printf("Failed to read %s for pid %d, cgroupID %d: %v", cgroupPath, pid, cgroupID, err)
        cgroupCache.Store(cgroupID, "host")
        return "host"
    }
    comm := getProcessName(pid)
    cgroupContent := string(data)
    if comm == "systemd" || pid <= 100 || strings.Contains(cgroupContent, ".service") || strings.Contains(cgroupContent, "user.slice") || strings.Contains(cgroupContent, "session-") {
        cgroupCache.Store(cgroupID, "host")
        return "host"
    }
    var containerID string
    for _, line := range strings.Split(cgroupContent, "\n") {
        if line == "" {
            continue
        }
        if strings.Contains(line, "docker") || strings.Contains(line, "containerd") || strings.Contains(line, "crio") || strings.Contains(line, "podman") || strings.Contains(line, "kubepods") {
            parts := strings.Split(line, "/")
            for i := len(parts) - 1; i >= 0; i-- {
                candidate := parts[i]
                if candidate == "system.slice" || strings.HasSuffix(candidate, ".service") || candidate == "user.slice" || strings.HasPrefix(candidate, "user-") || strings.HasPrefix(candidate, "session-") || strings.HasPrefix(candidate, "pod") {
                    continue
                }
                candidate = strings.TrimPrefix(candidate, "docker-")
                candidate = strings.TrimPrefix(candidate, "crio-")
                candidate = strings.TrimPrefix(candidate, "libpod-")
                candidate = strings.TrimPrefix(candidate, "containerd-")
                candidate = strings.TrimSuffix(candidate, ".scope")
                if len(candidate) >= 12 && !strings.ContainsAny(candidate, ".-") {
                    containerID = candidate
                    break
                }
            }
            if containerID != "" {
                break
            }
        }
    }
    if containerID == "" {
        log.Printf("No valid container ID found in %s for pid %d, cgroupID %d", cgroupPath, pid, cgroupID)
        name, found := checkRunningContainers(containerID)
        if found && name != "" {
            log.Printf("Resolved container %s via fallback for pid %d, cgroupID %d", name, pid, cgroupID)
            cgroupCache.Store(cgroupID, name)
            return name
        }
        cgroupCache.Store(cgroupID, "host")
        return "host"
    }
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    info, err := cli.ContainerInspect(ctx, containerID)
    if err != nil {
        log.Printf("Failed to inspect container %s for pid %d, cgroupID %d: %v", containerID, pid, cgroupID, err)
        name, found := checkRunningContainers(containerID)
        if found && name != "" {
            log.Printf("Resolved container %s via fallback for pid %d, cgroupID %d", name, pid, cgroupID)
            cgroupCache.Store(cgroupID, name)
            return name
        }
        cgroupCache.Store(cgroupID, "host")
        return "host"
    }
    name := strings.TrimPrefix(info.Name, "/")
    if name == "" {
        log.Printf("Empty container name for ID %s, pid %d, cgroupID %d", containerID, pid, cgroupID)
        name, found := checkRunningContainers(containerID)
        if found && name != "" {
            log.Printf("Resolved container %s via fallback for pid %d, cgroupID %d", name, pid, cgroupID)
            cgroupCache.Store(cgroupID, name)
            return name
        }
        cgroupCache.Store(cgroupID, "host")
        return "host"
    }
    log.Printf("Resolved container %s for pid %d, cgroupID %d", name, pid, cgroupID)
    cgroupCache.Store(cgroupID, name)
    return name
}

func updateHistogram(m *ebpf.Map, h *prometheus.HistogramVec, name string, cli *client.Client, isSyscall bool) error {
    if m == nil {
        return fmt.Errorf("nil eBPF map for %s", name)
    }
    upperBounds := make([]float64, 32)
    for i := range upperBounds {
        upperBounds[i] = float64(i*100) / 1e9
        if i >= 10 {
            upperBounds[i] = float64(uint(1)<<(i-10)) / 1e6
        }
    }
    if isSyscall {
        type keyT struct{ Pid, CgroupID, SyscallID uint32 }
        var key keyT
        iter := m.Iterate()
        var buckets [32]uint64
        for iter.Next(&key, &buckets) {
            if !pidExists(key.Pid) || (len(config.ProcessFilter) > 0 && !contains(config.ProcessFilter, getProcessName(key.Pid))) {
                continue
            }
            comm := getProcessName(key.Pid)
            container := getContainerName(cli, key.Pid, key.CgroupID)
            if len(config.ContainerFilter) > 0 && !contains(config.ContainerFilter, container) {
                continue
            }
            keyStr := strings.Join([]string{container, comm, fmt.Sprint(key.Pid), fmt.Sprint(key.SyscallID)}, ":")
            labels := []string{container, comm, fmt.Sprint(key.Pid), fmt.Sprint(key.SyscallID)}
            metricCache.Lock()
            metric, ok := metricCache.Histograms[keyStr]
            if !ok {
                observer := h.WithLabelValues(labels...)
                var ok2 bool
                metric, ok2 = observer.(prometheus.Histogram)
                if !ok2 {
                    metricCache.Unlock()
                    return fmt.Errorf("failed to convert observer to histogram for labels: %v", labels)
                }
                metricCache.Histograms[keyStr] = metric
            }
            metricCache.Unlock()
            for i, count := range buckets {
                if count == 0 {
                    continue
                }
                m := metric
                upperBound := upperBounds[i]
                updateChan <- func() {
                    if m != nil {
                        for j := uint64(0); j < count; j++ {
                            m.Observe(upperBound)
                        }
                    }
                }
            }
        }
        return iter.Err()
    }
    type keyT struct{ Pid, CgroupID uint32 }
    var key keyT
    iter := m.Iterate()
    var buckets [32]uint64
    for iter.Next(&key, &buckets) {
        if !pidExists(key.Pid) || (len(config.ProcessFilter) > 0 && !contains(config.ProcessFilter, getProcessName(key.Pid))) {
            continue
        }
        comm := getProcessName(key.Pid)
        container := getContainerName(cli, key.Pid, key.CgroupID)
        if len(config.ContainerFilter) > 0 && !contains(config.ContainerFilter, container) {
            continue
        }
        keyStr := strings.Join([]string{container, comm, fmt.Sprint(key.Pid)}, ":")
        labels := []string{container, comm, fmt.Sprint(key.Pid)}
        metricCache.Lock()
        metric, ok := metricCache.Histograms[keyStr]
        if !ok {
            observer := h.WithLabelValues(labels...)
            var ok2 bool
            metric, ok2 = observer.(prometheus.Histogram)
            if !ok2 {
                metricCache.Unlock()
                return fmt.Errorf("failed to convert observer to histogram for labels: %v", labels)
            }
            metricCache.Histograms[keyStr] = metric
        }
        metricCache.Unlock()
        for i, count := range buckets {
            if count == 0 {
                continue
            }
            m := metric
            upperBound := upperBounds[i]
            updateChan <- func() {
                if m != nil {
                    for j := uint64(0); j < count; j++ {
                        m.Observe(upperBound)
                    }
                }
            }
        }
    }
    return iter.Err()
}

func updateCounter(m *ebpf.Map, c *prometheus.CounterVec, cli *client.Client) error {
    if m == nil {
        return fmt.Errorf("nil eBPF map for counter")
    }
    type keyT struct{ Pid, CgroupID uint32 }
    var key keyT
    iter := m.Iterate()
    var count uint64
    for iter.Next(&key, &count) {
        if !pidExists(key.Pid) || count == 0 || (len(config.ProcessFilter) > 0 && !contains(config.ProcessFilter, getProcessName(key.Pid))) {
            continue
        }
        comm := getProcessName(key.Pid)
        container := getContainerName(cli, key.Pid, key.CgroupID)
        if len(config.ContainerFilter) > 0 && !contains(config.ContainerFilter, container) {
            continue
        }
        keyStr := strings.Join([]string{container, comm, fmt.Sprint(key.Pid)}, ":")
        labels := []string{container, comm, fmt.Sprint(key.Pid)}
        metricCache.Lock()
        metric, ok := metricCache.Counters[keyStr]
        if !ok {
            metric = c.WithLabelValues(labels...)
            metricCache.Counters[keyStr] = metric
        }
        metricCache.Unlock()
        updateChan <- func() {
            if metric != nil {
                metric.Add(float64(count))
            }
        }
    }
    return iter.Err()
}

func contains(slice []string, item string) bool {
    for _, s := range slice {
        if s == item {
            return true
        }
    }
    return false
}