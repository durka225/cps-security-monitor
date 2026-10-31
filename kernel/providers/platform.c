/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/platform_device.h>
#include "cps_provider.h"

static const struct cps_provider_desc provider;

static int on_platform(struct notifier_block *block, unsigned long action, void *data)
{
	struct device *dev = data;
	struct cps_payload p = {};
	u16 event = cps_bus_event(action);

	if (!event)
		return NOTIFY_DONE;
	cps_string(&p, CPS_PLATFORM_DEVICE_FIELD_NAME, dev_name(dev));
	if (dev->driver)
		cps_string(&p, CPS_PLATFORM_DEVICE_FIELD_DRIVER, dev->driver->name);
	cps_emit(&provider, event, false, 0, &p);
	return NOTIFY_OK;
}

static struct notifier_block notifier = { .notifier_call = on_platform };
static int start(void) { return bus_register_notifier(&platform_bus_type, &notifier); }
static void stop(void) { bus_unregister_notifier(&platform_bus_type, &notifier); }

static const struct cps_provider_desc provider = {
	.id = CPS_PLATFORM_DEVICE_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.events = CPS_PLATFORM_DEVICE_EVENTS, .start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
