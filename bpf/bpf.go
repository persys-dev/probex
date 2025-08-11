//go:build ignore
// +build ignore

package main

import "C"

//go:generate bpf2go -cc clang -cflags "-O2 -Wall -Wno-visibility" -no-global-types latencytracer latency_tracer.bpf.c
