/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/spi/spi.h>
#include "cps_provider.h"

static const struct cps_provider_desc provider;
static const struct cps_selector_desc selectors[] = CPS_SPI_DEVICE_SELECTOR_TABLE;

static int on_spi(struct notifier_block *block, unsigned long action, void *data)
{
	struct spi_device *dev = to_spi_device(data);
	struct cps_payload p = {};
	u16 event = cps_bus_event(action);

	if (!event)
		return NOTIFY_DONE;
	cps_string(&p, CPS_SPI_DEVICE_FIELD_NAME, dev_name(&dev->dev));
	cps_u32(&p, CPS_SPI_DEVICE_FIELD_BUS, dev->controller->bus_num);
	cps_u16(&p, CPS_SPI_DEVICE_FIELD_CHIP_SELECT, spi_get_chipselect(dev, 0));
	cps_emit(&provider, event, false, 0, &p);
	return NOTIFY_OK;
}

static struct notifier_block notifier = { .notifier_call = on_spi };
static int start(void) { return bus_register_notifier(&spi_bus_type, &notifier); }
static void stop(void) { bus_unregister_notifier(&spi_bus_type, &notifier); }

static const struct cps_provider_desc provider = {
	.id = CPS_SPI_DEVICE_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.events = CPS_SPI_DEVICE_EVENTS, .selectors = selectors, .selector_count = ARRAY_SIZE(selectors),
	.start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
