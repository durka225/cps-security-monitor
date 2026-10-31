/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/i2c.h>
#include "cps_provider.h"

static const struct cps_provider_desc provider;
static const struct cps_selector_desc selectors[] = CPS_I2C_DEVICE_SELECTOR_TABLE;

static int on_i2c(struct notifier_block *block, unsigned long action, void *data)
{
	struct i2c_client *client = i2c_verify_client(data);
	struct cps_payload p = {};
	u16 event = cps_bus_event(action);

	if (!client || !event)
		return NOTIFY_DONE;
	cps_string(&p, CPS_I2C_DEVICE_FIELD_NAME, client->name);
	cps_u32(&p, CPS_I2C_DEVICE_FIELD_ADAPTER, client->adapter->nr);
	cps_u16(&p, CPS_I2C_DEVICE_FIELD_ADDRESS, client->addr);
	cps_emit(&provider, event, false, 0, &p);
	return NOTIFY_OK;
}

static struct notifier_block notifier = { .notifier_call = on_i2c };
static int start(void) { return bus_register_notifier(&i2c_bus_type, &notifier); }
static void stop(void) { bus_unregister_notifier(&i2c_bus_type, &notifier); }

static const struct cps_provider_desc provider = {
	.id = CPS_I2C_DEVICE_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.events = CPS_I2C_DEVICE_EVENTS, .selectors = selectors, .selector_count = ARRAY_SIZE(selectors),
	.start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
