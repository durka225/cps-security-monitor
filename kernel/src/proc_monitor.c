#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/tracepoint.h>

#include "cps_protocol.h"
#include "proc_monitor.h"
#include "ring_buffer.h"

static struct tracepoint *g_tp_exec;
static struct tracepoint *g_tp_exit;

static void cps_fill_task_meta(struct cps_kernel_event *evt,
			       struct task_struct *task)
{
	const struct cred *cred;
	struct task_struct *parent;

	evt->pid = task->pid;
	rcu_read_lock();
	parent = rcu_dereference(task->real_parent);
	evt->ppid = parent ? parent->pid : 0;
	cred = __task_cred(task);
	evt->uid = from_kuid(&init_user_ns, cred->uid);
	evt->euid = from_kuid(&init_user_ns, cred->euid);
	rcu_read_unlock();

	strscpy(evt->comm, task->comm, sizeof(evt->comm));
	strscpy(evt->subsystem, "proc", sizeof(evt->subsystem));
}

static void cps_probe_exec(void *data, struct task_struct *task,
			   pid_t old_pid, struct linux_binprm *bprm)
{
	struct cps_kernel_event evt;

	(void)data;
	(void)old_pid;

	memset(&evt, 0, sizeof(evt));
	evt.type = CPS_EVT_PROC_EXEC;
	evt.severity_hint = CPS_SEV_INFO;
	cps_fill_task_meta(&evt, task);

	if (bprm && bprm->filename)
		strscpy(evt.detail, bprm->filename, sizeof(evt.detail));

	// pr_info("cps_secmon: proc pid=%d\n", evt.pid);
	cps_rb_push(&evt);
}

static void cps_probe_exit(void *data, struct task_struct *task)
{
	struct cps_kernel_event evt;

	(void)data;

	/* Track process group leaders only to avoid thread noise */
	if (task->pid != task->tgid)
		return;

	memset(&evt, 0, sizeof(evt));
	evt.type = CPS_EVT_PROC_EXIT;
	evt.severity_hint = CPS_SEV_INFO;
	cps_fill_task_meta(&evt, task);
	snprintf(evt.detail, sizeof(evt.detail), "exit_code=%d",
		 task->exit_code);

	// pr_info("cps_secmon: proc pid=%d\n", evt.pid);
	cps_rb_push(&evt);
}

static void cps_lookup_tracepoints(struct tracepoint *tp, void *priv)
{
	(void)priv;

	if (strcmp(tp->name, "sched_process_exec") == 0)
		g_tp_exec = tp;
	else if (strcmp(tp->name, "sched_process_exit") == 0)
		g_tp_exit = tp;
}

int cps_proc_monitor_init(void)
{
	int rc;

	g_tp_exec = NULL;
	g_tp_exit = NULL;
	for_each_kernel_tracepoint(cps_lookup_tracepoints, NULL);

	if (!g_tp_exec || !g_tp_exit)
		return -ENOENT;

	rc = tracepoint_probe_register(g_tp_exec, cps_probe_exec, NULL);
	if (rc)
		return rc;

	rc = tracepoint_probe_register(g_tp_exit, cps_probe_exit, NULL);
	if (rc) {
		tracepoint_probe_unregister(g_tp_exec, cps_probe_exec, NULL);
		return rc;
	}

	return 0;
}

void cps_proc_monitor_destroy(void)
{
	if (g_tp_exit)
		tracepoint_probe_unregister(g_tp_exit, cps_probe_exit, NULL);

	if (g_tp_exec)
		tracepoint_probe_unregister(g_tp_exec, cps_probe_exec, NULL);

	tracepoint_synchronize_unregister();
}
