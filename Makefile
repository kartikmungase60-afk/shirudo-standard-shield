CLANG ?= clang
BPFTOOL ?= $(shell for c in /usr/local/sbin/bpftool $$(command -v bpftool 2>/dev/null) /usr/sbin/bpftool /sbin/bpftool /usr/lib/linux-tools/*/bpftool /usr/lib/linux-tools-*/bpftool; do [ -n "$$c" ] && [ -x "$$c" ] && ("$$c" version >/dev/null 2>&1 || "$$c" --version >/dev/null 2>&1) && { echo "$$c"; break; }; done)
BPFTOOL := $(or $(BPFTOOL),bpftool)
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
MULTIARCH_INC := $(if $(wildcard /usr/include/$(shell uname -m)-linux-gnu),-I/usr/include/$(shell uname -m)-linux-gnu,)
PIN_DIR ?= /sys/fs/bpf/shirudo
IFACE ?= $(shell ip route show default | awk '/default/ {print $$5; exit}')

CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) $(MULTIARCH_INC) -Wall -Wextra -Werror

all: xdp_ddos.bpf.o

xdp_ddos.bpf.o: xdp_ddos.bpf.c xdp_ddos.h
	$(CLANG) $(CFLAGS) -c xdp_ddos.bpf.c -o xdp_ddos.bpf.o

verify: xdp_ddos.bpf.o
	mkdir -p /sys/fs/bpf/shirudo_verify_tmp
	$(BPFTOOL) prog loadall xdp_ddos.bpf.o /sys/fs/bpf/shirudo_verify_tmp
	rm -rf /sys/fs/bpf/shirudo_verify_tmp
	@echo "eBPF verifier check PASSED."

.PHONY: attach
attach:
	BPFTOOL="$(BPFTOOL)" python3 activate-shield.py install "$(IFACE)" --pins "$(PIN_DIR)"

stats:
	$(BPFTOOL) map dump pinned $(PIN_DIR)/stats

clean:
	rm -f xdp_ddos.bpf.o
