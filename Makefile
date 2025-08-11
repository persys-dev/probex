BPF_SRC=bpf/latency_tracer.bpf.c
GO_PKG=./cmd
GO_BIN=bin/probex
VMLINUX=bpf/vmlinux.h
SERVICE_FILE=systemd/probex.service
INSTALL_DIR=/usr/local/probex
INSTALL_BIN=/usr/local/bin/probex
CONFIG_DIR=/etc/probex
CONFIG_FILE=$(CONFIG_DIR)/config.json

.PHONY: all clean build run generate generate-vmlinux build-bpf install-service uninstall-service

all: build

generate-vmlinux:
	@echo ">> Generating vmlinux.h..."
	@if ! command -v bpftool >/dev/null 2>&1; then \
		echo "Error: bpftool is required to generate vmlinux.h"; \
		exit 1; \
	fi
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)

build-bpf:
	@echo ">> Building eBPF program..."
	clang -O2 -g -Wall -target bpf -c -o latencytracer/latency_tracer.bpf.o bpf/latency_tracer.bpf.c

generate: 
	@echo ">> Generating Go bindings with go generate..."
	GOOS=linux go generate bpf/bpf.go
	@echo ">> Moving generated files to latencytracer/..."
	mv bpf/latencytracer_*.go latencytracer/
	mv bpf/latencytracer_*.o latencytracer/

build:
	@echo ">> Building Go binary..."
	go build -o $(GO_BIN) $(GO_PKG)

run: build
	@echo ">> Running with sudo..."
	sudo ./$(GO_BIN)

install-service: build
	@echo ">> Installing Probex service..."
	@sudo mkdir -p $(INSTALL_DIR)
	@sudo mkdir -p $(CONFIG_DIR)
	@sudo cp $(GO_BIN) $(INSTALL_BIN)
	@sudo cp config.json $(CONFIG_FILE)
	@sudo cp $(SERVICE_FILE) /etc/systemd/system/
	@sudo systemctl daemon-reload
	@sudo systemctl enable probex.service
	@sudo systemctl start probex.service
	@echo ">> Probex service installed and started"

uninstall-service:
	@echo ">> Uninstalling Probex service..."
	@sudo systemctl stop probex.service || true
	@sudo systemctl disable probex.service || true
	@sudo rm -f /etc/systemd/system/probex.service
	@sudo rm -rf $(CONFIG_DIR)
	@sudo rm -rf $(INSTALL_DIR)
	@sudo rm -f $(INSTALL_BIN)
	@sudo systemctl daemon-reload
	@echo ">> Probex service uninstalled"

clean:
	@echo ">> Cleaning build files..."
	rm -f $(GO_BIN)
	rm -f latencytracer/latencytracer_bpfel.go latencytracer/latencytracer_bpfel.o latencytracer/latencytracer_bpfel.h
	rm -f latencytracer/latencytracer_bpfeb.go latencytracer/latencytracer_bpfeb.o latencytracer/latencytracer_bpfeb.h