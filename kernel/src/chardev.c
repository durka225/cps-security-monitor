#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/poll.h>
#include <linux/uaccess.h>

#include "chardev.h"
#include "cps_protocol.h"
#include "ring_buffer.h"

static int cps_dev_open(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static int cps_dev_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static ssize_t cps_dev_read(struct file *filp, char __user *buf,
			    size_t count, loff_t *ppos)
{
	struct cps_kernel_event evt;
	int rc;

	(void)ppos;

	if (count < sizeof(evt))
		return -EINVAL;

	if (cps_rb_is_empty()) {
		if (filp->f_flags & O_NONBLOCK)
			return -EAGAIN;

		rc = wait_event_interruptible(*cps_rb_wait_queue(),
					      !cps_rb_is_empty());
		if (rc)
			return rc;
	}

	rc = cps_rb_pop(&evt);
	if (rc)
		return rc;

	if (copy_to_user(buf, &evt, sizeof(evt)))
		return -EFAULT;

	return (ssize_t)sizeof(evt);
}

static __poll_t cps_dev_poll(struct file *filp, poll_table *wait)
{
	__poll_t mask = 0;

	poll_wait(filp, cps_rb_wait_queue(), wait);
	if (!cps_rb_is_empty())
		mask |= EPOLLIN | EPOLLRDNORM;

	return mask;
}

static const struct file_operations g_cps_fops = {
	.owner = THIS_MODULE,
	.open = cps_dev_open,
	.release = cps_dev_release,
	.read = cps_dev_read,
	.poll = cps_dev_poll,
};

static struct miscdevice g_cps_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = CPS_DEVICE_NAME,
	.fops = &g_cps_fops,
	.mode = 0440,
};

int cps_chardev_init(void)
{
	return misc_register(&g_cps_miscdev);
}

void cps_chardev_destroy(void)
{
	misc_deregister(&g_cps_miscdev);
}
