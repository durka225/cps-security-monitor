/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/pci.h>
#include "cps_provider.h"

static const struct cps_provider_desc provider;
static const struct cps_selector_desc selectors[] = CPS_PCI_DEVICE_SELECTOR_TABLE;

static int on_pci(struct notifier_block *block, unsigned long action, void *data)
{
	struct pci_dev *dev = to_pci_dev(data);
	struct cps_payload p = {};
	u16 event = cps_bus_event(action);

	if (!event)
		return NOTIFY_DONE;
	cps_string(&p, CPS_PCI_DEVICE_FIELD_NAME, pci_name(dev));
	cps_u32(&p, CPS_PCI_DEVICE_FIELD_BUS, dev->bus->number);
	cps_u16(&p, CPS_PCI_DEVICE_FIELD_VENDOR, dev->vendor);
	cps_u16(&p, CPS_PCI_DEVICE_FIELD_DEVICE, dev->device);
	cps_u32(&p, CPS_PCI_DEVICE_FIELD_CLS, dev->class);
	cps_emit(&provider, event, false, 0, &p);
	return NOTIFY_OK;
}

static struct notifier_block notifier = { .notifier_call = on_pci };
static int start(void) { return bus_register_notifier(&pci_bus_type, &notifier); }
static void stop(void) { bus_unregister_notifier(&pci_bus_type, &notifier); }

static const struct cps_provider_desc provider = {
	.id = CPS_PCI_DEVICE_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.events = CPS_PCI_DEVICE_EVENTS, .selectors = selectors, .selector_count = ARRAY_SIZE(selectors),
	.start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
