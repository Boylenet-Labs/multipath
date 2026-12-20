// SPDX-License-Identifier: GPL-2.0-only
/*
 * mptcp_usbc_blest.c - Boylenet USB-C + Dual-1GbE BLEST MPTCP Scheduler
 *
 * Matches Ubuntu 7.0.0-48 BTF struct mptcp_sched_ops (split get_send/get_retrans):
 *   - Short RPCs (< 64 KiB msk->bytes_sent): steer onto lowest-RTT ready subflow
 *     (e.g. Intel 1GbE ~0.12 ms or 1-hop USB-C ~0.12 ms)
 *   - Bulk flows (>= 64 KiB): aggregate CW + CCW USB-C subflows (MTU >= 16384)
 *     using BLEST head-of-line blocking guard (lambda = 1.1x) whenever a faster
 *     active USB-C leg exists, preventing stalls when no USB-C legs are present
 *   - 1GbE spillover (MTU <= 9000): permitted only when USB-C subflows lack
 *     send buffer room, capped at <= 256 KiB sk_wmem_queued per 1GbE subflow,
 *     and only while receive window accommodates the BLEST projection
 *   - Fast tail retransmits (get_retrans): pick lowest estimated-completion
 *     healthy subflow immediately
 */
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/overflow.h>
#include <linux/rcupdate.h>
#include <net/dst.h>
#include <net/mptcp.h>
#include <net/sock.h>
#include <net/tcp.h>

#ifndef MPTCP_USBC_BLEST_STANDALONE
#include "protocol.h"
#else
/*
 * BTF-verified standalone shadow structures for out-of-tree compile check
 * against Linux 7.0.0-48 headers (net/mptcp/protocol.h is internal).
 */
struct mptcp_sock {
	struct inet_connection_sock sk;
	u64 local_key;
	u64 remote_key;
	u64 write_seq;
	u64 bytes_sent;
	u64 snd_nxt;
	u64 bytes_received;
	u64 ack_seq;
	atomic64_t rcv_wnd_sent;
	u64 rcv_data_fin_seq;
	u64 bytes_retrans;
	u64 bytes_consumed;
	int snd_burst;
	int old_wspace;
	u64 recovery_snd_nxt;
	u64 bytes_acked;
	u64 snd_una;
	u64 wnd_end;
	u32 _pad_misc[34];
	struct rb_root out_of_order_queue;
	struct list_head conn_list;
};

struct mptcp_subflow_context {
	struct list_head node;
	u64 _pad0[18];
	u32 backup:1;
	u32 closing:1;
	u32 _pad_bits:30;
	bool data_avail;
	bool scheduled;
	bool pm_listener;
	bool fully_established;
	u8 stale;
	struct sock *tcp_sock;
};

#define mptcp_for_each_subflow(__msk, __sf) \
	list_for_each_entry(__sf, &((__msk)->conn_list), node)

static inline struct sock *
mptcp_subflow_tcp_sock(const struct mptcp_subflow_context *sf)
{
	return sf->tcp_sock;
}

static inline bool
__mptcp_subflow_active(struct mptcp_subflow_context *sf)
{
	return sf->fully_established && sf->tcp_sock;
}

int mptcp_register_scheduler(struct mptcp_sched_ops *sched);
void mptcp_unregister_scheduler(struct mptcp_sched_ops *sched);
void mptcp_subflow_set_scheduled(struct mptcp_subflow_context *subflow,
				 bool scheduled);
#endif /* MPTCP_USBC_BLEST_STANDALONE */

#define USBC_BLEST_RPC_THRESH_BYTES	65536ULL	/* 64 KiB */
#define USBC_BLEST_1GBE_SPILL_CAP	262144U		/* 256 KiB */
#define USBC_BLEST_1GBE_MAX_MSS		9000U
#define USBC_BLEST_USBC_MIN_MTU		16384U
#define USBC_BLEST_LAMBDA_NUM		11ULL		/* 1.1x BLEST safety factor */
#define USBC_BLEST_LAMBDA_DEN		10ULL
#define USBC_BLEST_DEFAULT_PACING	125000000ULL	/* 1 Gbps B/s fallback */

static bool usbc_blest_subflow_usable(struct mptcp_subflow_context *sf,
				      struct sock **ssk_out,
				      struct tcp_sock **tp_out)
{
	struct sock *ssk;
	struct tcp_sock *tp;

	if (!__mptcp_subflow_active(sf))
		return false;
	if (sf->closing || READ_ONCE(sf->stale))
		return false;

	ssk = mptcp_subflow_tcp_sock(sf);
	if (!ssk)
		return false;

	/*
	 * Deliberately no snd_wnd == 0 filter: the MPTCP core sends its
	 * zero-window probe through the scheduled subflow, so skipping
	 * zero-window subflows would stall the connection forever if the
	 * single window-update ACK is lost (the default scheduler has no
	 * such check either).
	 */
	tp = tcp_sk(ssk);

	*ssk_out = ssk;
	*tp_out = tp;
	return true;
}

static bool usbc_blest_subflow_is_usbc(const struct sock *ssk,
				       const struct tcp_sock *tp)
{
	struct dst_entry *dst;
	unsigned int mtu = 0;

	rcu_read_lock();
	dst = rcu_dereference(ssk->sk_dst_cache);
	if (dst)
		mtu = dst_mtu(dst);
	rcu_read_unlock();

	if (mtu >= USBC_BLEST_USBC_MIN_MTU)
		return true;
	return READ_ONCE(tp->mss_cache) > USBC_BLEST_1GBE_MAX_MSS;
}

static u64 usbc_blest_est_us(const struct sock *ssk, const struct tcp_sock *tp,
			     u64 *pace_out)
{
	u64 pace = READ_ONCE(ssk->sk_pacing_rate);
	u64 one_way_us;
	u64 qbytes;
	u64 drain_us;
	u64 q_num;

	if (!pace || pace == ~0UL)
		pace = USBC_BLEST_DEFAULT_PACING;
	if (pace_out)
		*pace_out = pace;

	/* srtt_us is smoothed RTT << 3; >> 4 gives one-way latency (RTT/2) */
	one_way_us = (u64)(READ_ONCE(tp->srtt_us) >> 4);
	if (!one_way_us)
		one_way_us = 60ULL;

	qbytes = (u64)READ_ONCE(ssk->sk_wmem_queued) +
		 (u64)max_t(u32, READ_ONCE(tp->mss_cache), 1024U);
	if (check_mul_overflow(qbytes, (u64)USEC_PER_SEC, &q_num))
		return U64_MAX / 4ULL;
	drain_us = div64_u64(q_num, pace);

	if (check_add_overflow(one_way_us, drain_us, &q_num))
		return U64_MAX / 4ULL;
	return q_num;
}

static bool usbc_blest_guard_ok(const struct mptcp_sock *msk,
				u64 fast_rate, u64 slow_est_us, u32 slow_mss)
{
	u64 wnd_end = READ_ONCE(msk->wnd_end);
	u64 snd_nxt = READ_ONCE(msk->snd_nxt);
	u64 snd_una = READ_ONCE(msk->snd_una);
	u64 rcv_wnd_avail;
	u64 inflight;
	u64 prod;
	u64 raw_bytes;
	u64 scaled;
	u64 hol_bytes;
	u64 needed;

	/* Uninitialized receive window before initial peer ACK: allow */
	if (!wnd_end)
		return true;

	/* Receive window completely exhausted/closed: do not inject slow packets */
	if (wnd_end <= snd_nxt)
		return false;

	rcv_wnd_avail = wnd_end - snd_nxt;
	inflight = (snd_nxt > snd_una) ? (snd_nxt - snd_una) : 0ULL;

	/*
	 * X_s = lambda * rate_fast * T_slow (bytes sent on fast leg while
	 * slow leg delivers one MSS). Reject on 64-bit arithmetic overflow.
	 */
	if (!check_mul_overflow(fast_rate, slow_est_us, &prod)) {
		raw_bytes = div64_u64(prod, USEC_PER_SEC);
	} else {
		u64 rate_hi = div64_u64(fast_rate, USEC_PER_SEC);
		u64 rate_lo = fast_rate - rate_hi * USEC_PER_SEC;
		u64 part_hi;
		u64 part_lo;

		if (check_mul_overflow(rate_hi, slow_est_us, &part_hi))
			return false;
		if (!check_mul_overflow(rate_lo, slow_est_us, &part_lo))
			part_lo = div64_u64(part_lo, USEC_PER_SEC);
		else
			part_lo = div64_u64(rate_lo, 1000ULL) *
				  div64_u64(slow_est_us, 1000ULL);
		if (check_add_overflow(part_hi, part_lo, &raw_bytes))
			return false;
	}

	if (check_mul_overflow(raw_bytes, USBC_BLEST_LAMBDA_NUM, &scaled))
		return false;
	hol_bytes = div64_u64(scaled, USBC_BLEST_LAMBDA_DEN);

	if (check_add_overflow(inflight, hol_bytes, &needed) ||
	    check_add_overflow(needed, (u64)slow_mss, &needed))
		return false;

	return rcv_wnd_avail > needed;
}

static int usbc_blest_get_send(struct mptcp_sock *msk)
{
	struct mptcp_subflow_context *sf;
	struct mptcp_subflow_context *best_rpc = NULL;
	struct mptcp_subflow_context *t1_best_all = NULL;
	struct mptcp_subflow_context *t1_ready_fast = NULL;
	struct mptcp_subflow_context *t2_spill = NULL;
	struct mptcp_subflow_context *any_ready_fallback = NULL;
	struct mptcp_subflow_context *bkup_best = NULL;
	struct mptcp_subflow_context *pick = NULL;
	u64 bytes_sent = READ_ONCE(msk->bytes_sent);
	u64 t1_best_all_us = U64_MAX;
	u64 t1_ready_fast_us = U64_MAX;
	u64 t2_us = U64_MAX;
	u64 any_ready_us = U64_MAX;
	u64 bkup_us = U64_MAX;
	u64 t1_best_all_rate = USBC_BLEST_DEFAULT_PACING;
	u32 t1_ready_fast_mss = 16384U;
	u32 t2_mss = 9000U;
	u32 min_rpc_srtt = U32_MAX;
	bool has_any_usbc = false;

	mptcp_for_each_subflow(msk, sf) {
		struct sock *ssk;
		struct tcp_sock *tp;
		u64 pace = 0;
		u64 est_us;
		u32 srtt;
		bool is_usbc;

		if (!usbc_blest_subflow_usable(sf, &ssk, &tp))
			continue;

		est_us = usbc_blest_est_us(ssk, tp, &pace);
		is_usbc = usbc_blest_subflow_is_usbc(ssk, tp);

		/*
		 * Track the globally fastest active non-backup USB-C subflow
		 * BEFORE checking sk_stream_memory_free() so secondary USB-C
		 * and 1GbE spillover evaluate BLEST against a real fast rate.
		 */
		if (!sf->backup && is_usbc) {
			has_any_usbc = true;
			if (est_us < t1_best_all_us) {
				t1_best_all_us = est_us;
				t1_best_all = sf;
				t1_best_all_rate = pace;
			}
		}

		if (!sk_stream_memory_free(ssk))
			continue;

		srtt = READ_ONCE(tp->srtt_us);

		if (sf->backup) {
			if (est_us < bkup_us) {
				bkup_us = est_us;
				bkup_best = sf;
			}
			continue;
		}

		if (est_us < any_ready_us) {
			any_ready_us = est_us;
			any_ready_fallback = sf;
		}

		if (bytes_sent < USBC_BLEST_RPC_THRESH_BYTES &&
		    srtt < min_rpc_srtt) {
			min_rpc_srtt = srtt;
			best_rpc = sf;
		}

		if (is_usbc) {
			if (est_us < t1_ready_fast_us) {
				t1_ready_fast = sf;
				t1_ready_fast_us = est_us;
				t1_ready_fast_mss = max_t(u32,
							  READ_ONCE(tp->mss_cache),
							  1024U);
			}
		} else if (READ_ONCE(ssk->sk_wmem_queued) <=
			   USBC_BLEST_1GBE_SPILL_CAP) {
			if (est_us < t2_us) {
				t2_spill = sf;
				t2_us = est_us;
				t2_mss = max_t(u32,
					       READ_ONCE(tp->mss_cache),
					       1024U);
			}
		}
	}

	if (bytes_sent < USBC_BLEST_RPC_THRESH_BYTES && best_rpc) {
		pick = best_rpc;
	} else if (!has_any_usbc) {
		/*
		 * No USB-C subflows exist on this socket (standard NIC/1GbE);
		 * never apply a phantom USB-C BLEST block or stall writes.
		 */
		if (t2_spill)
			pick = t2_spill;
		else if (any_ready_fallback)
			pick = any_ready_fallback;
		else if (bkup_best)
			pick = bkup_best;
	} else if (t1_ready_fast) {
		/*
		 * If the fastest ready USB-C leg IS the globally fastest leg,
		 * schedule immediately; otherwise it is the slower secondary USB-C
		 * leg and is gated by BLEST HoL protection against t1_best_all.
		 */
		if (t1_ready_fast == t1_best_all ||
		    usbc_blest_guard_ok(msk, t1_best_all_rate,
					t1_ready_fast_us,
					t1_ready_fast_mss))
			pick = t1_ready_fast;
		else if (t2_spill &&
			 usbc_blest_guard_ok(msk, t1_best_all_rate,
					     t2_us, t2_mss))
			pick = t2_spill;
	} else if (t2_spill &&
		   usbc_blest_guard_ok(msk, t1_best_all_rate, t2_us, t2_mss)) {
		pick = t2_spill;
	} else if (bkup_best) {
		pick = bkup_best;
	}

	if (!pick)
		return -EINVAL;

	mptcp_subflow_set_scheduled(pick, true);
	return 0;
}

static int usbc_blest_get_retrans(struct mptcp_sock *msk)
{
	struct mptcp_subflow_context *sf;
	struct mptcp_subflow_context *best = NULL;
	struct mptcp_subflow_context *bkup = NULL;
	u64 best_us = U64_MAX;
	u64 bkup_us = U64_MAX;

	mptcp_for_each_subflow(msk, sf) {
		struct sock *ssk;
		struct tcp_sock *tp;
		u64 est_us;

		if (!usbc_blest_subflow_usable(sf, &ssk, &tp))
			continue;
		if (!sk_stream_memory_free(ssk))
			continue;

		est_us = usbc_blest_est_us(ssk, tp, NULL);
		if (sf->backup) {
			if (est_us < bkup_us) {
				bkup_us = est_us;
				bkup = sf;
			}
			continue;
		}

		if (est_us < best_us) {
			best_us = est_us;
			best = sf;
		}
	}

	if (!best)
		best = bkup;

	if (!best)
		return -EINVAL;

	mptcp_subflow_set_scheduled(best, true);
	return 0;
}

static void usbc_blest_init(struct mptcp_sock *msk)
{
}

static void usbc_blest_release(struct mptcp_sock *msk)
{
}

static struct mptcp_sched_ops mptcp_sched_usbc_blest __read_mostly = {
	.get_send	= usbc_blest_get_send,
	.get_retrans	= usbc_blest_get_retrans,
	.name		= "usbc_blest",
	.owner		= THIS_MODULE,
	.init		= usbc_blest_init,
	.release	= usbc_blest_release,
};

static int __init usbc_blest_register(void)
{
	/* Verify exact Ubuntu 7.0.0-48 BTF struct mptcp_sched_ops ABI */
	BUILD_BUG_ON(sizeof(struct mptcp_sched_ops) != 128);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, get_send) != 0);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, get_retrans) != 8);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, name) != 16);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, owner) != 32);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, list) != 40);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, init) != 56);
	BUILD_BUG_ON(offsetof(struct mptcp_sched_ops, release) != 64);

	if (mptcp_register_scheduler(&mptcp_sched_usbc_blest))
		return -EINVAL;
	return 0;
}

static void __exit usbc_blest_unregister(void)
{
	mptcp_unregister_scheduler(&mptcp_sched_usbc_blest);
}

module_init(usbc_blest_register);
module_exit(usbc_blest_unregister);

MODULE_AUTHOR("Matthew Boyle <132790785+mcboyle@users.noreply.github.com>");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Boylenet USB-C + 1GbE BLEST MPTCP scheduler");
MODULE_ALIAS("mptcp-sched-usbc_blest");
