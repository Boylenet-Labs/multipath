// SPDX-License-Identifier: GPL-2.0-only
/*
 * mptcp_usbc_blest.c - Boylenet USB-C + Ethernet BLEST MPTCP Scheduler
 *
 * Matches Linux 7.0.0-48 BTF struct mptcp_sched_ops (split get_send/get_retrans)
 * and supports four runtime-selectable scheduling objectives via module param
 * `mode`:
 *   0 (agg):       Maximum aggregate throughput (work-conserving across all
 *                  active non-backup subflows with measured-rate/RTT balance)
 *   1 (usbc_pref): USB-C preference & Ethernet preservation (default):
 *                  - Short RPCs (< 64 KiB msk->bytes_sent): lowest estimated
 *                    completion time (RTT/2 + queue drain) among ready subflows
 *                  - Bulk flows (>= 64 KiB): aggregate USB-C subflows
 *                    (MTU >= usbc_min_mtu) with BLEST HoL guard (lambda = 1.1x)
 *                  - Ethernet spillover (MTU <= 9000): permitted when USB-C
 *                    lacks send buffer room, capped at <= 256 KiB
 *                    sk_wmem_queued per leg while receive window allows
 *   2 (low_lat):   Low-tail-latency mode (queue-penalized RTT/2 + drain picker
 *                  with strict lambda = 1.0x guard against faster ready legs)
 *   3 (adaptive):  Adaptive rate/RTT-aware selection without assuming USB-C
 *                  is always faster than Ethernet (handles inverted asymmetry)
 *
 * Bounded forward progress guarantee: whenever at least one usable active
 * subflow has sk_stream_memory_free(ssk) == true, get_send() never returns
 * -EINVAL (no BLEST or spillover-cap deadlock), and zero-window subflows are
 * excluded only from acting as the blocking BLEST fast reference — never
 * filtered out of candidate selection (no snd_wnd == 0 filter).
 */
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/overflow.h>
#include <linux/rcupdate.h>
#include <net/dst.h>
#include <net/mptcp.h>
#include <net/sock.h>
#include <net/tcp.h>

#ifndef USBC_BLEST_SCHED_NAME
#define USBC_BLEST_SCHED_NAME		"usbc_blest"
#endif

#ifndef MPTCP_USBC_BLEST_STANDALONE
#include "protocol.h"
#else
/*
 * BTF-verified standalone shadow structures for out-of-tree compilation
 * against Linux 7.0.0-48-boylenet-dbcnet-v6 headers (net/mptcp/protocol.h
 * is internal). All field offsets are enforced by BUILD_BUG_ON() in init.
 */
struct mptcp_sock {
	struct inet_connection_sock sk;	/* 0..1423 */
	u64 local_key;			/* 1424 */
	u64 remote_key;			/* 1432 */
	u64 write_seq;			/* 1440 */
	u64 bytes_sent;			/* 1448 */
	u64 snd_nxt;			/* 1456 */
	u64 bytes_received;		/* 1464 */
	u64 ack_seq;			/* 1472 */
	atomic64_t rcv_wnd_sent;	/* 1480 */
	u64 rcv_data_fin_seq;		/* 1488 */
	u64 bytes_retrans;		/* 1496 */
	u64 bytes_consumed;		/* 1504 */
	int snd_burst;			/* 1512 */
	int old_wspace;			/* 1516 */
	u64 recovery_snd_nxt;		/* 1520 */
	u64 bytes_acked;		/* 1528 */
	u64 snd_una;			/* 1536 */
	u64 wnd_end;			/* 1544 */
	u8 _pad_misc[128];		/* 1552..1679 */
	struct list_head conn_list;	/* 1680 */
};

struct mptcp_subflow_context {
	struct list_head node;		/* 0..15 */
	unsigned long avg_pacing_rate;	/* 16..23 */
	u8 _pad_a[76];			/* 24..99 */
	u32 request_mptcp:1,		/* 100.0 */
	    request_join:1,		/* 100.1 */
	    request_bkup:1,		/* 100.2 */
	    mp_capable:1,		/* 100.3 */
	    mp_join:1,			/* 100.4 */
	    pm_notified:1,		/* 100.5 */
	    conn_finished:1,		/* 100.6 */
	    map_valid:1,		/* 100.7 */
	    map_csum_reqd:1,		/* 101.0 */
	    map_data_fin:1,		/* 101.1 */
	    mpc_map:1,			/* 101.2 */
	    backup:1,			/* 101.3 */
	    send_mp_prio:1,		/* 101.4 */
	    send_mp_fail:1,		/* 101.5 */
	    send_fastclose:1,		/* 101.6 */
	    send_infinite_map:1,	/* 101.7 */
	    remote_key_valid:1,		/* 102.0 */
	    disposable:1,		/* 102.1 */
	    closing:1,			/* 102.2 */
	    valid_csum_seen:1,		/* 102.3 */
	    is_mptfo:1,			/* 102.4 */
	    mpc_drop:1,			/* 102.5 */
	    resetting:1,		/* 102.6 */
	    __unused:9;			/* 102.7..103.7 */
	bool data_avail;		/* 104 */
	bool scheduled;			/* 105 */
	bool pm_listener;		/* 106 */
	bool fully_established;		/* 107 */
	bool close_event_done;		/* 108 */
	u8 _pad_b[56];			/* 109..164 (164 = stale_count) */
	u8 stale;			/* 165 */
	u8 _pad_c[46];			/* 166..211 */
	u32 stale_rcv_tstamp;		/* 212 */
	int cached_sndbuf;		/* 216 */
	struct sock *tcp_sock;		/* 224 */
};

#define mptcp_for_each_subflow(__msk, __sf) \
	list_for_each_entry(__sf, &((__msk)->conn_list), node)

static inline struct sock *
mptcp_subflow_tcp_sock(const struct mptcp_subflow_context *sf)
{
	return sf->tcp_sock;
}

static inline bool __tcp_can_send(const struct sock *ssk)
{
	/* only send if our side has not closed yet */
	return ((1 << inet_sk_state_load(ssk)) & (TCPF_ESTABLISHED | TCPF_CLOSE_WAIT));
}

static inline bool
__mptcp_subflow_active(struct mptcp_subflow_context *sf)
{
	if (!sf->tcp_sock)
		return false;
	/* can't send if JOIN hasn't completed yet (i.e. is usable for mptcp) */
	if (sf->request_join && !READ_ONCE(sf->fully_established))
		return false;
	return __tcp_can_send(sf->tcp_sock);
}

int mptcp_register_scheduler(struct mptcp_sched_ops *sched);
void mptcp_unregister_scheduler(struct mptcp_sched_ops *sched);
void mptcp_subflow_set_scheduled(struct mptcp_subflow_context *subflow,
				 bool scheduled);
#endif /* MPTCP_USBC_BLEST_STANDALONE */

#define USBC_BLEST_MODE_AGG		0U
#define USBC_BLEST_MODE_USBC_PREF	1U
#define USBC_BLEST_MODE_LOW_LAT		2U
#define USBC_BLEST_MODE_ADAPTIVE	3U

#define USBC_BLEST_RPC_THRESH_BYTES	65536ULL	/* 64 KiB */
#define USBC_BLEST_1GBE_SPILL_CAP	262144U		/* 256 KiB */
#define USBC_BLEST_1GBE_MAX_MSS		9000U
#define USBC_BLEST_USBC_MIN_MTU		16384U
#define USBC_BLEST_LAMBDA_NUM		11ULL		/* 1.1x BLEST safety factor */
#define USBC_BLEST_LAMBDA_DEN		10ULL
#define USBC_BLEST_DEFAULT_PACING	125000000ULL	/* 1 Gbps B/s fallback */
#define USBC_BLEST_UNKNOWN_ONE_WAY_US	500ULL		/* Unmeasured RTT prior */
#define USBC_BLEST_MAX_BURST_BYTES	65400U		/* Matches ~MPTCP_SEND_BURST_SIZE */
#define USBC_BLEST_RATE_SANITY_CAP	12500000000ULL	/* 100 Gbps B/s sanity cap */

static unsigned int usbc_blest_mode = USBC_BLEST_MODE_USBC_PREF;
module_param_named(mode, usbc_blest_mode, uint, 0644);
MODULE_PARM_DESC(mode, "0=agg, 1=usbc_pref (default), 2=low_lat, 3=adaptive");

static unsigned int usbc_blest_rpc_thresh = (unsigned int)USBC_BLEST_RPC_THRESH_BYTES;
module_param_named(rpc_thresh_bytes, usbc_blest_rpc_thresh, uint, 0644);
MODULE_PARM_DESC(rpc_thresh_bytes, "Short-RPC byte threshold (default 65536)");

static unsigned int usbc_blest_spill_cap = USBC_BLEST_1GBE_SPILL_CAP;
module_param_named(spill_cap_bytes, usbc_blest_spill_cap, uint, 0644);
MODULE_PARM_DESC(spill_cap_bytes, "Max sk_wmem_queued per Ethernet leg in usbc_pref (default 262144)");

static unsigned int usbc_blest_min_mtu = USBC_BLEST_USBC_MIN_MTU;
module_param_named(usbc_min_mtu, usbc_blest_min_mtu, uint, 0644);
MODULE_PARM_DESC(usbc_min_mtu, "Minimum link MTU classified as USB-C (default 16384)");

static unsigned int usbc_blest_lambda_num = (unsigned int)USBC_BLEST_LAMBDA_NUM;
module_param_named(lambda_num, usbc_blest_lambda_num, uint, 0644);
MODULE_PARM_DESC(lambda_num, "BLEST lambda numerator (default 11)");

static unsigned int usbc_blest_lambda_den = (unsigned int)USBC_BLEST_LAMBDA_DEN;
module_param_named(lambda_den, usbc_blest_lambda_den, uint, 0644);
MODULE_PARM_DESC(lambda_den, "BLEST lambda denominator (default 10)");

static bool usbc_blest_subflow_usable(struct mptcp_subflow_context *sf,
				      struct sock **ssk_out,
				      struct tcp_sock **tp_out)
{
	struct sock *ssk;
	struct tcp_sock *tp;

	if (!__mptcp_subflow_active(sf))
		return false;
	if (sf->closing)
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

	/* Mirror mptcp_subflow_active() stale recovery using rcv_tstamp. */
	if (unlikely(READ_ONCE(sf->stale))) {
		u32 rcv_tstamp = READ_ONCE(tp->rcv_tstamp);

		if (READ_ONCE(sf->stale_rcv_tstamp) == rcv_tstamp)
			return false;
		WRITE_ONCE(sf->stale, 0);
	}

	*ssk_out = ssk;
	*tp_out = tp;
	return true;
}

static bool usbc_blest_subflow_is_backup(const struct mptcp_subflow_context *sf)
{
	return sf->backup || sf->request_bkup;
}

static bool usbc_blest_subflow_is_usbc(const struct sock *ssk,
				       const struct tcp_sock *tp,
				       unsigned int min_mtu)
{
	struct dst_entry *dst;
	unsigned int mtu = 0;

	rcu_read_lock();
	dst = rcu_dereference(ssk->sk_dst_cache);
	if (dst)
		mtu = dst_mtu(dst);
	rcu_read_unlock();

	if (mtu >= min_mtu)
		return true;
	return READ_ONCE(tp->mss_cache) > USBC_BLEST_1GBE_MAX_MSS;
}

/*
 * Return a realistic effective TX rate (bytes/sec) without letting BBR startup
 * 2.89x pacing spikes (18-50 Gbps on freshly joined 1 Gbps legs) poison the
 * BLEST HoL projection.
 */
static u64 usbc_blest_eff_rate(const struct mptcp_subflow_context *sf,
			       const struct sock *ssk,
			       const struct tcp_sock *tp)
{
	u32 delivered = READ_ONCE(tp->rate_delivered);
	u32 interval_us = READ_ONCE(tp->rate_interval_us);
	u32 mss = max_t(u32, READ_ONCE(tp->mss_cache), 1024U);
	u64 avg_pace = READ_ONCE(sf->avg_pacing_rate);
	u64 sk_pace = READ_ONCE(ssk->sk_pacing_rate);
	u64 measured = 0;
	u64 num;

	if (delivered && interval_us) {
		u64 bytes = (u64)delivered * (u64)mss;

		if (!check_mul_overflow(bytes, (u64)USEC_PER_SEC, &num))
			measured = div64_u64(num, interval_us);
		else
			measured = div64_u64(bytes, max_t(u32, interval_us / 1000U, 1U)) * 1000ULL;

		if (measured > USBC_BLEST_RATE_SANITY_CAP)
			measured = USBC_BLEST_RATE_SANITY_CAP;
	}

	if (measured >= 1250000ULL)	/* >= 10 Mbps measured delivery rate */
		return measured;

	if (avg_pace && avg_pace != ~0UL && avg_pace <= USBC_BLEST_RATE_SANITY_CAP)
		return avg_pace;

	if (sk_pace && sk_pace != ~0UL && sk_pace <= 2500000000ULL)
		return sk_pace;

	return USBC_BLEST_DEFAULT_PACING;
}

static u64 usbc_blest_est_us(const struct mptcp_subflow_context *sf,
			     const struct sock *ssk,
			     const struct tcp_sock *tp,
			     unsigned int drain_weight,
			     u64 *rate_out,
			     u64 *one_way_out)
{
	u64 rate = usbc_blest_eff_rate(sf, ssk, tp);
	u32 srtt_raw = READ_ONCE(tp->srtt_us);
	u64 one_way_us;
	u64 qbytes;
	u64 drain_us;
	u64 q_num;

	if (!rate)
		rate = USBC_BLEST_DEFAULT_PACING;
	if (rate_out)
		*rate_out = rate;

	/*
	 * srtt_us is smoothed RTT << 3; >> 4 gives one-way latency (RTT/2).
	 * Give unmeasured subflows (srtt_us == 0) a conservative prior so they
	 * do not spuriously beat measured low-RTT subflows for short RPCs.
	 */
	one_way_us = srtt_raw ? max_t(u64, (u64)(srtt_raw >> 4), 1ULL)
			      : USBC_BLEST_UNKNOWN_ONE_WAY_US;
	if (one_way_out)
		*one_way_out = one_way_us;

	qbytes = (u64)READ_ONCE(ssk->sk_wmem_queued) +
		 (u64)max_t(u32, READ_ONCE(tp->mss_cache), 1024U);
	if (check_mul_overflow(qbytes, (u64)USEC_PER_SEC, &q_num))
		return U64_MAX / 4ULL;
	drain_us = div64_u64(q_num, rate);

	if (drain_weight > 1U) {
		if (check_mul_overflow(drain_us, (u64)drain_weight, &drain_us))
			return U64_MAX / 4ULL;
	}

	if (check_add_overflow(one_way_us, drain_us, &q_num))
		return U64_MAX / 4ULL;
	return q_num;
}

static bool usbc_blest_guard_ok(const struct mptcp_sock *msk,
				u64 fast_rate, u64 slow_est_us, u32 slow_mss,
				u64 l_num, u64 l_den)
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

	if (!l_den)
		l_den = 1ULL;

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

	if (check_mul_overflow(raw_bytes, l_num, &scaled))
		return false;
	hol_bytes = div64_u64(scaled, l_den);

	if (check_add_overflow(inflight, hol_bytes, &needed) ||
	    check_add_overflow(needed, (u64)slow_mss, &needed))
		return false;

	return rcv_wnd_avail > needed;
}

static void usbc_blest_commit_pick(struct mptcp_sock *msk,
				   struct mptcp_subflow_context *pick)
{
	struct sock *ssk = mptcp_subflow_tcp_sock(pick);
	u64 wnd_end = READ_ONCE(msk->wnd_end);
	u64 snd_nxt = READ_ONCE(msk->snd_nxt);
	u32 wmem = READ_ONCE(ssk->sk_wmem_queued);
	u64 pace = READ_ONCE(ssk->sk_pacing_rate);
	u32 burst = USBC_BLEST_MAX_BURST_BYTES;

	/*
	 * Update snd_burst like mptcp_subflow_get_send() so __subflow_push_pending()
	 * batches up to ~64 KiB instead of breaking out after every dfrag when
	 * snd_burst stays <= 0.
	 */
	if (wnd_end) {
		if ((s64)(wnd_end - snd_nxt) > 0)
			burst = (u32)min_t(u64, USBC_BLEST_MAX_BURST_BYTES,
					   wnd_end - snd_nxt);
		else
			burst = 0U;
	}

	if (burst) {
		u64 prev = READ_ONCE(pick->avg_pacing_rate);
		u64 sample = (pace && pace != ~0UL && pace <= USBC_BLEST_RATE_SANITY_CAP)
			     ? pace : USBC_BLEST_DEFAULT_PACING;
		u64 p_term;
		u64 s_term;
		u64 sum;

		if (!prev || prev == ~0UL || prev > USBC_BLEST_RATE_SANITY_CAP)
			prev = sample;
		if (!check_mul_overflow(prev, (u64)wmem, &p_term) &&
		    !check_mul_overflow(sample, (u64)burst, &s_term) &&
		    !check_add_overflow(p_term, s_term, &sum))
			WRITE_ONCE(pick->avg_pacing_rate,
				   div64_u64(sum, (u64)burst + wmem));
		else
			WRITE_ONCE(pick->avg_pacing_rate, sample);
		WRITE_ONCE(msk->snd_burst, (int)burst);
	}

	mptcp_subflow_set_scheduled(pick, true);
}

static int usbc_blest_get_send(struct mptcp_sock *msk)
{
	unsigned int mode = READ_ONCE(usbc_blest_mode);
	u64 rpc_thresh = READ_ONCE(usbc_blest_rpc_thresh);
	unsigned int spill_cap = READ_ONCE(usbc_blest_spill_cap);
	unsigned int min_mtu = READ_ONCE(usbc_blest_min_mtu);
	u64 l_num = READ_ONCE(usbc_blest_lambda_num);
	u64 l_den = max_t(u64, READ_ONCE(usbc_blest_lambda_den), 1ULL);
	unsigned int drain_weight = (mode == USBC_BLEST_MODE_LOW_LAT) ? 2U : 1U;
	u64 bytes_sent = READ_ONCE(msk->bytes_sent);

	struct mptcp_subflow_context *sf;
	struct mptcp_subflow_context *best_rpc = NULL;
	struct mptcp_subflow_context *t1_best_ref = NULL;
	struct mptcp_subflow_context *t1_ready_fast = NULL;
	struct mptcp_subflow_context *t2_spill = NULL;
	struct mptcp_subflow_context *any_ready_fallback = NULL;
	struct mptcp_subflow_context *agg_best = NULL;
	struct mptcp_subflow_context *bkup_best = NULL;
	struct mptcp_subflow_context *pick = NULL;

	u64 t1_ref_us = U64_MAX;
	u64 t1_ref_rate = USBC_BLEST_DEFAULT_PACING;
	u64 t1_ready_fast_us = U64_MAX;
	u64 t2_us = U64_MAX;
	u64 any_ready_us = U64_MAX;
	u64 agg_best_drain = U64_MAX;
	u64 bkup_us = U64_MAX;
	u64 best_rpc_us = U64_MAX;
	u32 t1_ready_fast_mss = 16384U;
	u32 t2_mss = 9000U;
	bool has_usbc_ref = false;

	mptcp_for_each_subflow(msk, sf) {
		struct sock *ssk;
		struct tcp_sock *tp;
		u64 rate = 0;
		u64 one_way_us = 0;
		u64 est_us;
		u64 drain_us;
		u32 mss;
		u32 wmem;
		bool is_bkup;
		bool is_usbc;
		bool mem_free;
		bool can_be_ref;

		if (!usbc_blest_subflow_usable(sf, &ssk, &tp))
			continue;

		est_us = usbc_blest_est_us(sf, ssk, tp, drain_weight,
					   &rate, &one_way_us);
		drain_us = (est_us > one_way_us) ? (est_us - one_way_us) : 0ULL;
		is_bkup = usbc_blest_subflow_is_backup(sf);
		is_usbc = usbc_blest_subflow_is_usbc(ssk, tp, min_mtu);
		mss = max_t(u32, READ_ONCE(tp->mss_cache), 1024U);
		wmem = READ_ONCE(ssk->sk_wmem_queued);
		mem_free = sk_stream_memory_free(ssk);

		/*
		 * Only non-backup subflows with nonzero peer window can act as
		 * the BLEST fast reference; zero-window subflows stay eligible
		 * as send candidates (for probes) but must not block healthy legs.
		 */
		can_be_ref = !is_bkup && READ_ONCE(tp->snd_wnd) > 0;
		if (can_be_ref && is_usbc) {
			has_usbc_ref = true;
			if (est_us < t1_ref_us) {
				t1_ref_us = est_us;
				t1_best_ref = sf;
				t1_ref_rate = rate;
			}
		}

		if (!mem_free)
			continue;

		if (is_bkup) {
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

		if (drain_us < agg_best_drain) {
			agg_best_drain = drain_us;
			agg_best = sf;
		}

		if (bytes_sent < rpc_thresh) {
			if (est_us < best_rpc_us) {
				best_rpc_us = est_us;
				best_rpc = sf;
			}
		}

		if (is_usbc) {
			if (est_us < t1_ready_fast_us) {
				t1_ready_fast = sf;
				t1_ready_fast_us = est_us;
				t1_ready_fast_mss = mss;
			}
		} else if (wmem <= spill_cap) {
			if (est_us < t2_us) {
				t2_spill = sf;
				t2_us = est_us;
				t2_mss = mss;
			}
		}
	}

	if (bytes_sent < rpc_thresh && best_rpc) {
		pick = best_rpc;
	} else if (mode == USBC_BLEST_MODE_AGG) {
		/*
		 * Maximum aggregate throughput: pure capacity-proportional
		 * drain-time balance across all active non-backup legs.
		 */
		pick = agg_best ? agg_best : bkup_best;
	} else if (mode == USBC_BLEST_MODE_ADAPTIVE ||
		   mode == USBC_BLEST_MODE_LOW_LAT) {
		/*
		 * Link-agnostic adaptive / low-tail-latency mode: no assumption
		 * that USB-C beats Ethernet. Picks minimum RTT/2 + weighted
		 * queue drain time with guaranteed bounded forward progress.
		 */
		pick = any_ready_fallback ? any_ready_fallback : bkup_best;
	} else if (!has_usbc_ref) {
		/* No active non-backup USB-C reference: never apply phantom BLEST. */
		if (t2_spill)
			pick = t2_spill;
		else if (any_ready_fallback)
			pick = any_ready_fallback;
		else
			pick = bkup_best;
	} else if (t1_ready_fast) {
		if (t1_ready_fast == t1_best_ref ||
		    usbc_blest_guard_ok(msk, t1_ref_rate,
					t1_ready_fast_us, t1_ready_fast_mss,
					l_num, l_den))
			pick = t1_ready_fast;
		else if (t2_spill &&
			 usbc_blest_guard_ok(msk, t1_ref_rate,
					     t2_us, t2_mss,
					     l_num, l_den))
			pick = t2_spill;
		else
			/* Bounded forward progress: never stall a ready USB-C leg. */
			pick = t1_ready_fast;
	} else if (t2_spill &&
		   usbc_blest_guard_ok(msk, t1_ref_rate, t2_us, t2_mss,
				       l_num, l_den)) {
		pick = t2_spill;
	} else if (any_ready_fallback) {
		/*
		 * Bounded forward progress: if USB-C lacks send buffer room,
		 * never return -EINVAL while a non-backup Ethernet leg is ready.
		 */
		pick = any_ready_fallback;
	} else {
		pick = bkup_best;
	}

	if (!pick)
		return -EINVAL;

	usbc_blest_commit_pick(msk, pick);
	return 0;
}

static int usbc_blest_get_retrans(struct mptcp_sock *msk)
{
	struct mptcp_subflow_context *sf;
	struct mptcp_subflow_context *idle_best = NULL;
	struct mptcp_subflow_context *best = NULL;
	struct mptcp_subflow_context *bkup = NULL;
	u64 idle_us = U64_MAX;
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

		est_us = usbc_blest_est_us(sf, ssk, tp, 1U, NULL, NULL);
		if (usbc_blest_subflow_is_backup(sf)) {
			if (est_us < bkup_us) {
				bkup_us = est_us;
				bkup = sf;
			}
			continue;
		}

		if (READ_ONCE(ssk->sk_wmem_queued) == 0 && est_us < idle_us) {
			idle_us = est_us;
			idle_best = sf;
		}

		if (est_us < best_us) {
			best_us = est_us;
			best = sf;
		}
	}

	if (idle_best)
		best = idle_best;
	else if (!best)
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
	.name		= USBC_BLEST_SCHED_NAME,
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

#ifdef MPTCP_USBC_BLEST_STANDALONE
	/* Verify exact 7.0.0-48-boylenet-dbcnet-v6 BTF shadow struct offsets */
	BUILD_BUG_ON(offsetof(struct mptcp_sock, bytes_sent) != 1448);
	BUILD_BUG_ON(offsetof(struct mptcp_sock, snd_nxt) != 1456);
	BUILD_BUG_ON(offsetof(struct mptcp_sock, snd_burst) != 1512);
	BUILD_BUG_ON(offsetof(struct mptcp_sock, snd_una) != 1536);
	BUILD_BUG_ON(offsetof(struct mptcp_sock, wnd_end) != 1544);
	BUILD_BUG_ON(offsetof(struct mptcp_sock, conn_list) != 1680);

	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, node) != 0);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, avg_pacing_rate) != 16);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, data_avail) != 104);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, scheduled) != 105);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, fully_established) != 107);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, stale) != 165);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, stale_rcv_tstamp) != 212);
	BUILD_BUG_ON(offsetof(struct mptcp_subflow_context, tcp_sock) != 224);
#endif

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
MODULE_DESCRIPTION("Boylenet USB-C + Ethernet BLEST MPTCP scheduler");
MODULE_ALIAS("mptcp-sched-" USBC_BLEST_SCHED_NAME);
