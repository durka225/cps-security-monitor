#include <linux/device.h>
#include <linux/netdevice.h>
#include <linux/notifier.h>
#include <linux/platform_device.h>
#include <linux/string.h>

#if IS_ENABLED(CONFIG_PCI)
#include <linux/pci.h>
#endif

#if IS_ENABLED(CONFIG_USB)
#include <linux/usb.h>
#endif

#include "cps_protocol.h"
#include "device_monitor.h"
#include "ring_buffer.h"

static bool g_net_registered;
static bool g_platform_registered;
#if IS_ENABLED(CONFIG_PCI)
static bool g_pci_registered;
#endif
#if IS_ENABLED(CONFIG_USB)
static bool g_usb_registered;
#endif

static void cps_emit_device_event(enum cps_event_type type,
				  enum cps_severity_hint sev,
				  const char *subsys,
				  const char *detail)
{
	struct cps_kernel_event evt;

	memset(&evt, 0, sizeof(evt));
	evt.type = type;
	evt.severity_hint = sev;
	strscpy(evt.subsystem, subsys, sizeof(evt.subsystem));
	strscpy(evt.detail, detail, sizeof(evt.detail));
	cps_rb_push(&evt);
}

static int cps_netdev_notify(struct notifier_block *nb,
			     unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	char detail[CPS_DETAIL_LEN];

	(void)nb;

	if (!dev)
		return NOTIFY_DONE;

	snprintf(detail, sizeof(detail), "iface=%s type=%u flags=0x%x",
		 dev->name, dev->type, dev->flags);

	if (event == NETDEV_REGISTER)
		cps_emit_device_event(CPS_EVT_NET_REGISTER, CPS_SEV_MEDIUM,
				      "net", detail);
	else if (event == NETDEV_UNREGISTER)
		cps_emit_device_event(CPS_EVT_NET_UNREGISTER, CPS_SEV_LOW,
				      "net", detail);
	else if (event == NETDEV_UP)
		cps_emit_device_event(CPS_EVT_NET_UP, CPS_SEV_INFO,
				      "net", detail);
	else if (event == NETDEV_DOWN)
		cps_emit_device_event(CPS_EVT_NET_DOWN, CPS_SEV_INFO,
				      "net", detail);

	return NOTIFY_DONE;
}

static struct notifier_block g_netdev_nb = {
	.notifier_call = cps_netdev_notify,
};

static int cps_bus_notify_common(const char *subsys,
				 unsigned long action, struct device *dev)
{
	char detail[CPS_DETAIL_LEN];

	if (!dev)
		return NOTIFY_DONE;

	snprintf(detail, sizeof(detail), "dev=%s driver=%s",
		 dev_name(dev), dev->driver ? dev->driver->name : "none");

	if (action == BUS_NOTIFY_ADD_DEVICE)
		cps_emit_device_event(CPS_EVT_BUS_ADD, CPS_SEV_MEDIUM,
				      subsys, detail);
	else if (action == BUS_NOTIFY_DEL_DEVICE)
		cps_emit_device_event(CPS_EVT_BUS_REMOVE, CPS_SEV_LOW,
				      subsys, detail);

	return NOTIFY_DONE;
}

static int cps_platform_notify(struct notifier_block *nb,
			       unsigned long action, void *data)
{
	(void)nb;
	return cps_bus_notify_common("platform", action, data);
}

static struct notifier_block g_platform_nb = {
	.notifier_call = cps_platform_notify,
};

#if IS_ENABLED(CONFIG_PCI)
static int cps_pci_notify(struct notifier_block *nb,
			  unsigned long action, void *data)
{
	(void)nb;
	return cps_bus_notify_common("pci", action, data);
}

static struct notifier_block g_pci_nb = {
	.notifier_call = cps_pci_notify,
};
#endif

#if IS_ENABLED(CONFIG_USB)
static int cps_usb_notify(struct notifier_block *nb,
			  unsigned long action, void *data)
{
	struct usb_device *udev = data;
	char detail[CPS_DETAIL_LEN];

	(void)nb;

	if (!udev)
		return NOTIFY_DONE;

	snprintf(detail, sizeof(detail),
		 "vid=%04x pid=%04x bus=%d path=%s prod=%s",
		 le16_to_cpu(udev->descriptor.idVendor),
		 le16_to_cpu(udev->descriptor.idProduct),
		 udev->bus ? udev->bus->busnum : 0,
		 udev->devpath,
		 udev->product ? udev->product : "unknown");

	if (action == USB_DEVICE_ADD)
		cps_emit_device_event(CPS_EVT_USB_ADD, CPS_SEV_HIGH,
				      "usb", detail);
	else if (action == USB_DEVICE_REMOVE)
		cps_emit_device_event(CPS_EVT_USB_REMOVE, CPS_SEV_LOW,
				      "usb", detail);

	return NOTIFY_DONE;
}

static struct notifier_block g_usb_nb = {
	.notifier_call = cps_usb_notify,
};
#endif

int cps_device_monitor_init(void)
{
	int rc;

	rc = register_netdevice_notifier(&g_netdev_nb);
	if (rc)
		return rc;
	g_net_registered = true;

	rc = bus_register_notifier(&platform_bus_type, &g_platform_nb);
	if (!rc)
		g_platform_registered = true;

#if IS_ENABLED(CONFIG_PCI)
	rc = bus_register_notifier(&pci_bus_type, &g_pci_nb);
	if (!rc)
		g_pci_registered = true;
#endif

#if IS_ENABLED(CONFIG_USB)
	usb_register_notify(&g_usb_nb);
	g_usb_registered = true;
#endif

	return 0;
}

void cps_device_monitor_destroy(void)
{
#if IS_ENABLED(CONFIG_USB)
	if (g_usb_registered) {
		usb_unregister_notify(&g_usb_nb);
		g_usb_registered = false;
	}
#endif

#if IS_ENABLED(CONFIG_PCI)
	if (g_pci_registered) {
		bus_unregister_notifier(&pci_bus_type, &g_pci_nb);
		g_pci_registered = false;
	}
#endif

	if (g_platform_registered) {
		bus_unregister_notifier(&platform_bus_type, &g_platform_nb);
		g_platform_registered = false;
	}

	if (g_net_registered) {
		unregister_netdevice_notifier(&g_netdev_nb);
		g_net_registered = false;
	}
}

/* FIXME: test usb notifier when usbcore is module */

