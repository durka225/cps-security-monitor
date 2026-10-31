/* SPDX-License-Identifier: GPL-2.0 */
#include "cps_provider.h"

static const struct cps_provider_desc provider;

static int on_module(struct notifier_block *block, unsigned long state, void *data)
{
	const struct module *mod = data;
	struct cps_payload p = {};
	u16 event;

	switch (state) {
	case MODULE_STATE_COMING: event = CPS_KERNEL_MODULE_EVENT_COMING; break;
	case MODULE_STATE_LIVE: event = CPS_KERNEL_MODULE_EVENT_LIVE; break;
	case MODULE_STATE_GOING: event = CPS_KERNEL_MODULE_EVENT_GOING; break;
	default: return NOTIFY_DONE;
	}
	cps_string(&p, CPS_KERNEL_MODULE_FIELD_NAME, mod->name);
	cps_emit(&provider, event, false, 0, &p);
	return NOTIFY_OK;
}

static struct notifier_block notifier = { .notifier_call = on_module };
static int start(void) { return register_module_notifier(&notifier); }
static void stop(void) { unregister_module_notifier(&notifier); }

static const struct cps_provider_desc provider = {
	.id = CPS_KERNEL_MODULE_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.events = CPS_KERNEL_MODULE_EVENTS, .start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
