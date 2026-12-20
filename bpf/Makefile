# SPDX-License-Identifier: GPL-2.0-only
# CO-RE eBPF TCP -> MPTCP Upgrader
# Build prerequisites (if clang / libbpf-dev are absent on host):
#   sudo apt-get update && sudo apt-get install -y clang llvm libbpf-dev bpftool

CLANG ?= clang
BPFTOOL ?= bpftool
GCC ?= gcc
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
VMLINUX_BTF ?= /sys/kernel/btf/vmlinux
KDIR ?= /lib/modules/$(shell uname -r)/build
LIBBPF_INC ?= $(shell if [ -d /usr/include/bpf ]; then echo /usr/include; else echo $(KDIR)/tools/bpf/resolve_btfids/libbpf/include; fi)

BPF_SRC := mptcp_upgrade.bpf.c
BPF_OBJ := mptcp_upgrade.bpf.o

.PHONY: all vmlinux.h syntax-check install-deps-hint clean

all: $(BPF_OBJ)

vmlinux.h:
	@command -v $(BPFTOOL) >/dev/null 2>&1 || { \
		echo "ERROR: bpftool not found. Install: sudo apt-get install -y clang llvm libbpf-dev bpftool" >&2; \
		exit 1; \
	}
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

$(BPF_OBJ): $(BPF_SRC) vmlinux.h
	@command -v $(CLANG) >/dev/null 2>&1 || { \
		echo "ERROR: clang not found. Install: sudo apt-get install -y clang llvm libbpf-dev" >&2; \
		exit 1; \
	}
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I. -I$(LIBBPF_INC) -Wall -Werror -Wno-missing-declarations -c $(BPF_SRC) -o $@

syntax-check: vmlinux.h
	$(GCC) -fsyntax-only -std=gnu11 -D__TARGET_ARCH_$(ARCH) -D__bpf__ \
		'-D__builtin_preserve_access_index(x)=(x)' \
		-I. -I$(LIBBPF_INC) \
		-Wall -Wextra -Wno-unknown-pragmas -Wno-unused-parameter -Wno-attributes \
		$(BPF_SRC)

install-deps-hint:
	@echo "sudo apt-get update && sudo apt-get install -y clang llvm libbpf-dev"

clean:
	rm -f $(BPF_OBJ) vmlinux.h
