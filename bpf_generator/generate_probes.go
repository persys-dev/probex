package bpf

import (
    "encoding/json"
    "fmt"
    "log"
    "os"
    "os/exec"
    "strings"
    "text/template"
)

type Probe struct {
    Name       string `json:"name"`
    Group      string `json:"group"`
    Probe      string `json:"probe"`
    Kprobe     bool   `json:"kprobe"`
    Kretprobe  bool   `json:"kretprobe"`
    IsSyscall  bool   `json:"is_syscall"`
    MapName    string `json:"map_name"`
    MetricName string `json:"metric_name"`
    Help       string `json:"help"`
    ObjectFile string
    ProgramName string
    ProbeFunc   string
}

type Config struct {
    Probes []Probe `json:"probes"`
}

func main() {
    // Discover syscalls
    syscalls := discoverSyscalls()
    probes := generateProbeSpecs(syscalls)

    // Save to probes.json
    data, err := json.MarshalIndent(probes, "", "  ")
    if err != nil {
        log.Fatalf("Failed to marshal probes: %v", err)
    }
    if err := os.WriteFile("/etc/probex/probes.json", data, 0644); err != nil {
        log.Fatalf("Failed to write probes.json: %v", err)
    }

    // Ensure probes directory exists
    if err := os.MkdirAll("/etc/probex/probes", 0755); err != nil {
        log.Fatalf("Failed to create probes directory: %v", err)
    }

    // Generate eBPF C files
    cTmpl, err := template.ParseFiles("probe_template.bpf.c")
    if err != nil {
        log.Fatalf("Failed to parse C template: %v", err)
    }
    for i, probe := range probes {
        probes[i].ProgramName = "Trace" + toCamelCase(probe.Name)
        probes[i].ProbeFunc = (func() string {
            if probe.Kprobe {
                return "kprobe__" + probe.Probe
            } else if probe.Kretprobe {
                return "kretprobe__" + probe.Probe
            }
            return probe.Group + "__" + probe.Probe
        })()
        probes[i].ObjectFile = fmt.Sprintf("/etc/probex/probes/%s.o", probe.Name)

        cFile := fmt.Sprintf("probes/%s.bpf.c", probe.Name)
        f, err := os.Create(cFile)
        if err != nil {
            log.Fatalf("Failed to create %s: %v", cFile, err)
        }
        if err := cTmpl.Execute(f, probe); err != nil {
            log.Fatalf("Failed to generate %s: %v", cFile, err)
        }
        f.Close()

        // Compile eBPF code
        cmd := exec.Command("clang", "-O2", "-target", "bpf", "-c", cFile, "-o", probe.ObjectFile)
        if err := cmd.Run(); err != nil {
            log.Fatalf("Failed to compile %s: %v", cFile, err)
        }
    }

    // Generate Go file
    goTmpl, err := template.ParseFiles("probe_gen.go")
    if err != nil {
        log.Fatalf("Failed to parse Go template: %v", err)
    }
    f, err := os.Create("latencytracer/probes.go")
    if err != nil {
        log.Fatalf("Failed to create probes.go: %v", err)
    }
    if err := goTmpl.Execute(f, struct{ Probes []Probe }{probes}); err != nil {
        log.Fatalf("Failed to generate probes.go: %v", err)
    }
    f.Close()
}

func discoverSyscalls() []string {
    // Example: Use strace on nginx (PID 2132) or kallsyms
    cmd := exec.Command("bash", "-c", "strace -p 2132 -c 2>&1 | grep -E 'writev|accept4' | awk '{print $1}' || grep sys_ /proc/kallsyms | awk '{print $3}' | grep -E 'sys_writev|sys_accept4'")
    output, err := cmd.Output()
    if err != nil {
        log.Printf("Failed to discover syscalls, using defaults: %v", err)
        return []string{"sys_writev", "sys_accept4"}
    }
    syscalls := strings.Split(strings.TrimSpace(string(output)), "\n")
    if len(syscalls) == 0 {
        return []string{"sys_writev", "sys_accept4"}
    }
    return syscalls
}

func generateProbeSpecs(syscalls []string) []Probe {
    var probes []Probe
    for _, s := range syscalls {
        probes = append(probes, Probe{
            Name:       "sys_enter_" + s,
            Group:      "syscalls",
            Probe:      s,
            Kprobe:     true,
            Kretprobe:  false,
            IsSyscall:  true,
            MapName:    s + "_hist",
            MetricName: s + "_latency_seconds",
            Help:       fmt.Sprintf("%s syscall latency", strings.Title(strings.ReplaceAll(s, "_", " "))),
        })
    }
    return probes
}

func toCamelCase(s string) string {
    parts := strings.Split(s, "_")
    for i, p := range parts {
        parts[i] = strings.Title(p)
    }
    return strings.Join(parts, "")
}