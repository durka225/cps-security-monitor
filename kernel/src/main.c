#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#include "chardev.h"
#include "device_monitor.h"
#include "integrity_monitor.h"
#include "proc_monitor.h"
#include "ring_buffer.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("CPS Security Monitor Project");
MODULE_DESCRIPTION("Kernel security monitor for Cyber-Physical Systems (RPi5/ARM64)");
MODULE_VERSION("1.0.0");

static int __init cps_secmon_init(void)
{
	int rc;

	rc = cps_rb_init();
	if (rc)
		goto err_rb;

	rc = cps_chardev_init();
	if (rc)
		goto err_chardev;

	rc = cps_proc_monitor_init();
	if (rc)
		goto err_proc;

	rc = cps_device_monitor_init();
	if (rc)
		goto err_dev;

	rc = cps_integrity_monitor_init();
	if (rc)
		goto err_integrity;

	pr_info("cps_secmon: loaded, device /dev/%s ready\n", CPS_DEVICE_NAME);
	return 0;

err_integrity:
	cps_device_monitor_destroy();
err_dev:
	cps_proc_monitor_destroy();
err_proc:
	cps_chardev_destroy();
err_chardev:
	cps_rb_destroy();
err_rb:
	pr_err("cps_secmon: failed to initialize (rc=%d)\n", rc);
	return rc;
}

static void __exit cps_secmon_exit(void)
{
	cps_integrity_monitor_destroy();
	cps_device_monitor_destroy();
	cps_proc_monitor_destroy();
	cps_chardev_destroy();
	cps_rb_destroy();
	pr_info("cps_secmon: unloaded\n");
}

module_init(cps_secmon_init);
module_exit(cps_secmon_exit);
