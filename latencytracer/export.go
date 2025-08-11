package latencytracer

import "github.com/cilium/ebpf"

// Objects is an exported alias for latencytracerObjects
type Objects = latencytracerObjects

// LoadObjects is an exported alias for loadLatencytracerObjects
func LoadObjects(obj interface{}, opts *ebpf.CollectionOptions) error {
    return loadLatencytracerObjects(obj, opts)
}