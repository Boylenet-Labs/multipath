# SPDX-License-Identifier: GPL-2.0-only
# Standalone kbuild compile-check Makefile for mptcp_usbc_blest.
# Generates mptcp_usbc_blest_btf_abi.h from the target kernel's vmlinux BTF
# and compiles mptcp_usbc_blest.o with BUILD_BUG_ON verification against KDIR.
# Loading on a stock kernel still requires patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch
# so net/mptcp/sched.c exports the scheduler registration hooks via EXPORT_SYMBOL_GPL.

KDIR ?= /lib/modules/$(shell uname -r)/build
BTF ?= $(if $(wildcard $(KDIR)/vmlinux),$(KDIR)/vmlinux,/sys/kernel/btf/vmlinux)
PYTHON ?= python3
BPFTOOL ?= bpftool
BTF_ABI_H := $(CURDIR)/mptcp_usbc_blest_btf_abi.h

.PHONY: all btf-abi clean

all: btf-abi
	$(MAKE) -C $(KDIR) M=$(CURDIR) mptcp_usbc_blest.o

btf-abi:
	$(PYTHON) $(CURDIR)/gen_btf_abi.py --btf $(BTF) --bpftool $(BPFTOOL) --out $(BTF_ABI_H)

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f $(BTF_ABI_H)
