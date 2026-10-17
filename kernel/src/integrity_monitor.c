#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/string.h>

#include "cps_protocol.h"
#include "integrity_monitor.h"
#include "ring_buffer.h"

static bool g_mod_registered;

static void cps_emit_integrity_event(enum cps_event_type type,
				     enum cps_severity_hint sev,
				     u64 flags,
				     const char *detail)
{
	struct cps_kernel_event evt;

	memset(&evt, 0, sizeof(evt));
	evt.type = type;
	evt.severity_hint = sev;
	evt.flags = flags;
	strscpy(evt.subsystem, "kernel", sizeof(evt.subsystem));
	strscpy(evt.detail, detail, sizeof(evt.detail));
	cps_rb_push(&evt);
}

static int cps_module_notify(struct notifier_block *nb,
			     unsigned long action, void *data)
{
	struct module *mod = data;
	unsigned int taint;
	char detail[CPS_DETAIL_LEN];

	(void)nb;

	if (!mod)
		return NOTIFY_DONE;

	taint = mod->taints;
	snprintf(detail, sizeof(detail), "module=%s mod_taints=0x%x",
		 mod->name, taint);

	if (action == MODULE_STATE_LIVE)
		cps_emit_integrity_event(CPS_EVT_MODULE_LOAD, CPS_SEV_HIGH,
					 taint, detail);
	else if (action == MODULE_STATE_GOING)
		cps_emit_integrity_event(CPS_EVT_MODULE_UNLOAD, CPS_SEV_MEDIUM,
					 taint, detail);

	return NOTIFY_DONE;
}

static struct notifier_block g_mod_nb = {
	.notifier_call = cps_module_notify,
};

int cps_integrity_monitor_init(void)
{
	unsigned int taint;
	char detail[CPS_DETAIL_LEN];
	int rc;

	rc = register_module_notifier(&g_mod_nb);
	if (rc)
		return rc;
	g_mod_registered = true;

	taint = THIS_MODULE->taints;
	snprintf(detail, sizeof(detail), "init_ok mod_taints=0x%x", taint);
	cps_emit_integrity_event(CPS_EVT_KERNEL_INTEGRITY, CPS_SEV_INFO,
				 taint, detail);

	return 0;
}

void cps_integrity_monitor_destroy(void)
{
	if (!g_mod_registered)
		return;

	unregister_module_notifier(&g_mod_nb);
	g_mod_registered = false;
}
