// SPDX-License-Identifier: GPL-2.0-only
/*
 * mptcp_upgrade.bpf.c - CO-RE eBPF transparent TCP -> MPTCP upgrader
 *
 * Stage 1 (SEC("fmod_ret/update_socket_protocol")):
 *   Rewrites IPPROTO_IP (0) / IPPROTO_TCP (6) -> IPPROTO_MPTCP (262) for
 *   AF_INET/AF_INET6 + SOCK_STREAM sockets created by tasks inside an allowlisted
 *   cgroup-v2 hierarchy (e.g., mptcp-upgrade.slice) while skipping excluded
 *   cgroups and runtime-configured excluded comms (e.g., external TLS agents).
 *
 * Stage 2 (SEC("lsm/mptcp_add_subflow")):
 *   Enforces a cluster-only IPv4/IPv6 LPM trie allowlist (example RFC 5737
 *   documentation prefixes: 198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24)
 *   on MPTCP subflow creation so external internet/TLS destinations never
 *   attempt MP_JOIN or hit blackhole stalls.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef SOCK_TYPE_MASK
#define SOCK_TYPE_MASK 0xf
#endif
#ifndef EPERM
#define EPERM 1
#endif
#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

char LICENSE[] SEC("license") = "GPL";

enum mptcp_upgrade_stat_idx {
	STAT_SOCK_CHECKED = 0,
	STAT_SOCK_UPGRADED = 1,
	STAT_SOCK_EXCLUDED = 2,
	STAT_SUBFLOW_ALLOWED = 3,
	STAT_SUBFLOW_DENIED = 4,
	STAT_MAX = 8,
};

struct lpm_v4_key {
	__u32 prefixlen;
	__u32 addr; /* __be32 */
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u8);
} allowed_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u8);
} excluded_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, char[TASK_COMM_LEN]);
	__type(value, __u8);
} excluded_comms SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4_key);
	__type(value, __u8);
} cluster_ipv4_subnets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6_key);
	__type(value, __u8);
} cluster_ipv6_subnets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats_map SEC(".maps");

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *val = bpf_map_lookup_elem(&stats_map, &idx);

	if (val)
		(*val)++;
}

static __always_inline bool cgroup_in_map(void *map)
{
	__u64 cgrp_id = bpf_get_current_cgroup_id();

	if (cgrp_id && bpf_map_lookup_elem(map, &cgrp_id))
		return true;

#pragma unroll
	for (int level = 1; level <= 4; level++) {
		__u64 anc_id = bpf_get_current_ancestor_cgroup_id(level);

		if (anc_id && bpf_map_lookup_elem(map, &anc_id))
			return true;
	}

	return false;
}

static __always_inline bool ipv4_in_cluster(__u32 addr_be32)
{
	struct lpm_v4_key key = {
		.prefixlen = 32,
		.addr = addr_be32,
	};

	return bpf_map_lookup_elem(&cluster_ipv4_subnets, &key) != NULL;
}

static __always_inline bool ipv6_is_zero(const struct in6_addr *a)
{
	return (a->in6_u.u6_addr32[0] | a->in6_u.u6_addr32[1] |
		a->in6_u.u6_addr32[2] | a->in6_u.u6_addr32[3]) == 0;
}

static __always_inline bool ipv6_is_v4mapped(const struct in6_addr *a)
{
	return a->in6_u.u6_addr32[0] == 0 &&
	       a->in6_u.u6_addr32[1] == 0 &&
	       a->in6_u.u6_addr32[2] == bpf_htonl(0x0000ffffU);
}

SEC("fmod_ret/update_socket_protocol")
int BPF_PROG(mptcp_update_socket_protocol, int family, int type, int protocol)
{
	char comm[TASK_COMM_LEN] = {};

	if (family != AF_INET && family != AF_INET6)
		return protocol;

	if ((type & SOCK_TYPE_MASK) != SOCK_STREAM)
		return protocol;

	if (protocol != 0 && protocol != IPPROTO_TCP)
		return protocol;

	stat_inc(STAT_SOCK_CHECKED);

	bpf_get_current_comm(comm, sizeof(comm));
	/* Populate excluded_comms via mptcp-upgrade-ctl.py --exclude-comm and
	 * pass --exclude-cgroup for multi-threaded services with external TLS. */
	if (bpf_map_lookup_elem(&excluded_comms, comm)) {
		stat_inc(STAT_SOCK_EXCLUDED);
		return protocol;
	}

	if (cgroup_in_map(&excluded_cgroups)) {
		stat_inc(STAT_SOCK_EXCLUDED);
		return protocol;
	}

	if (!cgroup_in_map(&allowed_cgroups))
		return protocol;

	stat_inc(STAT_SOCK_UPGRADED);
	return IPPROTO_MPTCP;
}

SEC("lsm/mptcp_add_subflow")
int BPF_PROG(mptcp_check_add_subflow, struct sock *sk, struct sock *ssk, int ret)
{
	__u16 family;

	if (ret != 0)
		return ret;

	family = BPF_CORE_READ(ssk, __sk_common.skc_family);
	if (family == 0)
		family = BPF_CORE_READ(sk, __sk_common.skc_family);

	if (family == AF_INET) {
		__u32 daddr = BPF_CORE_READ(ssk, __sk_common.skc_daddr);

		/* At lsm/mptcp_add_subflow, ssk daddr may still be 0 prior to kernel_connect;
		 * fallback to parent msk (sk) remote peer address for secondary MP_JOIN subflows. */
		if (daddr == 0)
			daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);

		/* Initial subflow allocated during socket() before connect() has daddr == 0 */
		if (daddr == 0)
			return 0;

		if (ipv4_in_cluster(daddr)) {
			stat_inc(STAT_SUBFLOW_ALLOWED);
			return 0;
		}
		stat_inc(STAT_SUBFLOW_DENIED);
		return -EPERM;
	}

	if (family == AF_INET6) {
		struct in6_addr daddr6 = BPF_CORE_READ(ssk, __sk_common.skc_v6_daddr);

		if (ipv6_is_zero(&daddr6))
			daddr6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);

		if (ipv6_is_zero(&daddr6))
			return 0;

		if (ipv6_is_v4mapped(&daddr6)) {
			if (ipv4_in_cluster(daddr6.in6_u.u6_addr32[3])) {
				stat_inc(STAT_SUBFLOW_ALLOWED);
				return 0;
			}
			stat_inc(STAT_SUBFLOW_DENIED);
			return -EPERM;
		}

		struct lpm_v6_key key6 = {};
		key6.prefixlen = 128;
		__builtin_memcpy(key6.addr, daddr6.in6_u.u6_addr8, 16);
		if (bpf_map_lookup_elem(&cluster_ipv6_subnets, &key6)) {
			stat_inc(STAT_SUBFLOW_ALLOWED);
			return 0;
		}
		stat_inc(STAT_SUBFLOW_DENIED);
		return -EPERM;
	}

	return 0;
}
