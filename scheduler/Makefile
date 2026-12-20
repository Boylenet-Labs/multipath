# SPDX-License-Identifier: GPL-2.0-only
# Standalone kbuild compile-check Makefile for mptcp_usbc_blest.
# NOTE: Compiling mptcp_usbc_blest.o checks syntax and BTF-pinned ABI layout
# against /lib/modules/$(shell uname -r)/build. Loading it on a stock kernel
# requires applying patches/0003-mptcp-export-sched-ops-and-add-usbc-blest.patch
# so net/mptcp/sched.c exports the scheduler registration hooks via EXPORT_SYMBOL_GPL.

KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) mptcp_usbc_blest.o

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
