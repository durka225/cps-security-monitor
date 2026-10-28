/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include "cps_provider.h"

static const struct cps_provider_desc provider;
static const struct cps_selector_desc selectors[] = CPS_NET_LOCAL_SELECTOR_TABLE;
static atomic64_t counters[2][4]; /* family x RX bytes, TX bytes, RX packets, TX packets */
static u64 previous[2][2];
static u64 previous_ns;
static bool running;

static unsigned int account(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	unsigned int lane = state->pf == NFPROTO_IPV6;
	unsigned int dir = state->hook == NF_INET_LOCAL_OUT;

	atomic64_add(skb->len, &counters[lane][dir]);
	atomic64_inc(&counters[lane][dir + 2]);
	return NF_ACCEPT;
}

#define CPS_HOOK(family, point) { .hook = account, .pf = (family), .hooknum = (point), .priority = NF_IP_PRI_LAST }
static const struct nf_hook_ops hooks[] = {
	CPS_HOOK(NFPROTO_IPV4, NF_INET_LOCAL_IN), CPS_HOOK(NFPROTO_IPV4, NF_INET_LOCAL_OUT),
	CPS_HOOK(NFPROTO_IPV6, NF_INET_LOCAL_IN), CPS_HOOK(NFPROTO_IPV6, NF_INET_LOCAL_OUT),
};

static void sample(struct work_struct *work);
static DECLARE_DELAYED_WORK(sampler, sample);

static void emit_sample(int lane, int metric, u64 value)
{
	struct cps_payload p = {};

	cps_u16(&p, CPS_NET_LOCAL_FIELD_FAMILY, lane == 0 ? 4 : 6);
	cps_u64(&p, CPS_NET_LOCAL_FIELD_VALUE, value);
	cps_emit(&provider, metric, true, lane, &p);
}

static void sample(struct work_struct *work)
{
	u64 now = ktime_get_ns();
	u64 elapsed = now - previous_ns;
	int lane, i;

	for (lane = 0; lane < ARRAY_SIZE(counters); ++lane) {
		for (i = 0; i < 4; ++i) {
			u64 value = atomic64_read(&counters[lane][i]);

			emit_sample(lane, CPS_NET_LOCAL_METRIC_RX_BYTES + i, value);
			if (i < 2) {
				if (elapsed)
					emit_sample(lane, CPS_NET_LOCAL_METRIC_RX_BYTES_PER_SEC + i,
						    mul_u64_u64_div_u64(value - previous[lane][i],
									NSEC_PER_SEC, elapsed));
				previous[lane][i] = value;
			}
		}
	}
	previous_ns = now;
	if (READ_ONCE(running))
		schedule_delayed_work(&sampler, msecs_to_jiffies(CPS_MIN_INTERVAL_MS));
}

static int start(void)
{
	int lane, i, err;

	for (lane = 0; lane < ARRAY_SIZE(counters); ++lane)
		for (i = 0; i < 4; ++i)
			atomic64_set(&counters[lane][i], 0);
	memset(previous, 0, sizeof(previous));
	previous_ns = ktime_get_ns();
	err = nf_register_net_hooks(&init_net, hooks, ARRAY_SIZE(hooks));
	if (err)
		return err;
	WRITE_ONCE(running, true);
	schedule_delayed_work(&sampler, msecs_to_jiffies(CPS_MIN_INTERVAL_MS));
	return 0;
}

static void stop(void)
{
	WRITE_ONCE(running, false);
	cancel_delayed_work_sync(&sampler);
	nf_unregister_net_hooks(&init_net, hooks, ARRAY_SIZE(hooks));
}

static const struct cps_provider_desc provider = {
	.id = CPS_NET_LOCAL_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.metrics = CPS_NET_LOCAL_METRICS, .selectors = selectors, .selector_count = ARRAY_SIZE(selectors),
	.start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
