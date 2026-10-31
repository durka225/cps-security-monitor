/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/usb.h>
#include "cps_provider.h"

static const struct cps_provider_desc provider;
static const struct cps_selector_desc selectors[] = CPS_USB_DEVICE_SELECTOR_TABLE;

static bool has_hid(const struct usb_device *dev)
{
	int i, j;
	const struct usb_host_config *config = dev->actconfig;

	if (dev->descriptor.bDeviceClass == USB_CLASS_HID)
		return true;
	if (!config)
		return false;
	for (i = 0; i < config->desc.bNumInterfaces; ++i) {
		const struct usb_interface_cache *cache = config->intf_cache[i];

		if (cache)
			for (j = 0; j < cache->num_altsetting; ++j)
				if (cache->altsetting[j].desc.bInterfaceClass == USB_CLASS_HID)
					return true;
	}
	return false;
}

static int on_usb(struct notifier_block *block, unsigned long action, void *data)
{
	struct usb_device *dev = data;
	struct cps_payload p = {};

	if (action != USB_DEVICE_ADD && action != USB_DEVICE_REMOVE)
		return NOTIFY_DONE;
	cps_string(&p, CPS_USB_DEVICE_FIELD_NAME, dev_name(&dev->dev));
	cps_u32(&p, CPS_USB_DEVICE_FIELD_BUS, dev->bus->busnum);
	cps_u16(&p, CPS_USB_DEVICE_FIELD_VENDOR, le16_to_cpu(dev->descriptor.idVendor));
	cps_u16(&p, CPS_USB_DEVICE_FIELD_DEVICE, le16_to_cpu(dev->descriptor.idProduct));
	cps_u32(&p, CPS_USB_DEVICE_FIELD_CLS, dev->descriptor.bDeviceClass);
	cps_u32(&p, CPS_USB_DEVICE_FIELD_SPEED, dev->speed);
	if (dev->actconfig || dev->descriptor.bDeviceClass == USB_CLASS_HID)
		cps_bool(&p, CPS_USB_DEVICE_FIELD_HID, has_hid(dev));
	cps_emit(&provider, action == USB_DEVICE_ADD ? CPS_USB_DEVICE_EVENT_ADD :
		 CPS_USB_DEVICE_EVENT_REMOVE, false, 0, &p);
	return NOTIFY_OK;
}

static struct notifier_block notifier = { .notifier_call = on_usb };
static int start(void) { usb_register_notify(&notifier); return 0; }
static void stop(void) { usb_unregister_notify(&notifier); }

static const struct cps_provider_desc provider = {
	.id = CPS_USB_DEVICE_ID, .api_major = CPS_ABI_MAJOR, .owner = THIS_MODULE,
	.events = CPS_USB_DEVICE_EVENTS, .selectors = selectors, .selector_count = ARRAY_SIZE(selectors),
	.start = start, .stop = stop,
};
CPS_REGISTER_PROVIDER(provider);
