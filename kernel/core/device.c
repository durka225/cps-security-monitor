/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "internal.h"

static atomic_t control_opened = ATOMIC_INIT(0);
static atomic_t reader_claimed = ATOMIC_INIT(0);
static DEFINE_MUTEX(claim_lock);
static u8 *staging;
static size_t stage_size, stage_written;

static long read_status(unsigned int cmd, void __user *user)
{
	struct cps_info info = {};
	struct cps_stats stats = {};
	struct cps_instance_status status = {};
	const struct cps_instance *inst;

	switch (cmd) {
	case CPS_GET_INFO:
		info.major = CPS_ABI_MAJOR;
		info.minor = CPS_ABI_MINOR;
		info.record_size = CPS_RECORD_SIZE;
		info.state = cps_state;
		info.generation = cps_generation;
		memcpy(info.catalog_hash, cps_catalog_hash, CPS_HASH_SIZE);
		if (cps_config) {
			info.instances = cps_config->count;
			memcpy(info.profile_digest, cps_config->digest, CPS_HASH_SIZE);
		}
		return copy_to_user(user, &info, sizeof(info)) ? -EFAULT : 0;
	case CPS_GET_STATS:
		cps_get_stats(&stats);
		return copy_to_user(user, &stats, sizeof(stats)) ? -EFAULT : 0;
	case CPS_GET_INSTANCE:
		if (copy_from_user(&status, user, sizeof(status)))
			return -EFAULT;
		if (!cps_config || status.index >= cps_config->count)
			return -ENOENT;
		inst = &cps_config->instances[status.index];
		status.monitor_id = inst->id;
		status.provider_id = inst->provider_id;
		status.error = inst->error;
		status.state = inst->error ? CPS_INSTANCE_UNAVAILABLE :
			(cps_state == CPS_RUNNING ? CPS_INSTANCE_ACTIVE : CPS_INSTANCE_READY);
		return copy_to_user(user, &status, sizeof(status)) ? -EFAULT : 0;
	default:
		return -ENOTTY;
	}
}

static void cancel_staging(void)
{
	kvfree(staging);
	staging = NULL;
	stage_size = 0;
	stage_written = 0;
	if (cps_state == CPS_STAGING)
		WRITE_ONCE(cps_state, CPS_EMPTY);
}

static int control_open(struct inode *inode, struct file *file)
{
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (atomic_cmpxchg(&control_opened, 0, 1))
		return -EBUSY;
	return nonseekable_open(inode, file);
}

static int control_close(struct inode *inode, struct file *file)
{
	mutex_lock(&cps_control_lock);
	cancel_staging();
	mutex_unlock(&cps_control_lock);
	atomic_set(&control_opened, 0);
	return 0;
}

static long control_command(unsigned int cmd, void __user *user)
{
	struct cps_cmd_begin begin;
	u32 write_args[2];
	int err;

	switch (cmd) {
	case CPS_BEGIN:
		if (cps_state != CPS_EMPTY)
			return -EBUSY;
		if (copy_from_user(&begin, user, sizeof(begin)))
			return -EFAULT;
		if (begin.reserved || begin.total_len < CPS_CONFIG_HEADER_SIZE || begin.total_len > CPS_CONFIG_MAX)
			return -EINVAL;
		staging = kvmalloc(begin.total_len, GFP_KERNEL);
		if (!staging)
			return -ENOMEM;
		stage_size = begin.total_len;
		stage_written = 0;
		WRITE_ONCE(cps_state, CPS_STAGING);
		return 0;
	case CPS_WRITE:
		if (cps_state != CPS_STAGING)
			return -EINVAL;
		if (copy_from_user(write_args, user, sizeof(write_args)))
			return -EFAULT;
		if (write_args[0] != stage_written || !write_args[1] ||
		    write_args[1] > CPS_WRITE_CHUNK || write_args[1] > stage_size - stage_written)
			return -EINVAL;
		if (copy_from_user(staging + stage_written, (u8 __user *)user + sizeof(write_args), write_args[1]))
			return -EFAULT;
		stage_written += write_args[1];
		return 0;
	case CPS_COMMIT:
		if (cps_state != CPS_STAGING)
			return -EINVAL;
		err = (stage_written == stage_size) ? cps_commit_profile(staging, stage_size) : -EMSGSIZE;
		cancel_staging();
		return err;
	case CPS_START:
		return cps_start_profile();
	case CPS_STOP:
		cps_stop_profile();
		return 0;
	case CPS_RESET:
		if (cps_state == CPS_RUNNING)
			return -EBUSY;
		cancel_staging();
		cps_reset_profile();
		return 0;
	default:
		return read_status(cmd, user);
	}
}

static long control_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	long result;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	mutex_lock(&cps_control_lock);
	result = control_command(cmd, (void __user *)arg);
	mutex_unlock(&cps_control_lock);
	return result;
}

static int data_open(struct inode *inode, struct file *file)
{
	if (file->f_mode & FMODE_WRITE)
		return -EACCES;
	file->private_data = NULL;
	return nonseekable_open(inode, file);
}

static int data_close(struct inode *inode, struct file *file)
{
	if (file->private_data)
		atomic_set(&reader_claimed, 0);
	return 0;
}

static long data_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	long result = 0;

	if (cmd == CPS_CLAIM) {
		mutex_lock(&claim_lock);
		if (!file->private_data && atomic_cmpxchg(&reader_claimed, 0, 1))
			result = -EBUSY;
		else
			WRITE_ONCE(file->private_data, file);
		mutex_unlock(&claim_lock);
		return result;
	}
	mutex_lock(&cps_control_lock);
	result = read_status(cmd, (void __user *)arg);
	mutex_unlock(&cps_control_lock);
	return result;
}

static ssize_t data_read(struct file *file, char __user *buffer, size_t size, loff_t *offset)
{
	if (!READ_ONCE(file->private_data))
		return -EPERM;
	return cps_queue_read(file, buffer, size);
}

static __poll_t data_poll(struct file *file, poll_table *wait)
{
	if (!READ_ONCE(file->private_data))
		return EPOLLERR;
	return cps_queue_poll(file, wait);
}

static const struct file_operations control_ops = {
	.owner = THIS_MODULE,
	.open = control_open,
	.release = control_close,
	.unlocked_ioctl = control_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
};

static const struct file_operations data_ops = {
	.owner = THIS_MODULE,
	.open = data_open,
	.release = data_close,
	.read = data_read,
	.poll = data_poll,
	.unlocked_ioctl = data_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
};

static struct miscdevice control = {
	.minor = MISC_DYNAMIC_MINOR, .name = "cps_control", .mode = 0600, .fops = &control_ops,
};
static struct miscdevice data = {
	.minor = MISC_DYNAMIC_MINOR, .name = "cps_monitor", .mode = 0640, .fops = &data_ops,
};

static int __init cps_init(void)
{
	int err;

	BUILD_BUG_ON(sizeof(struct cps_event_v1) != CPS_RECORD_SIZE);
	BUILD_BUG_ON(offsetof(struct cps_event_v1, payload) != CPS_EVENT_HEADER_SIZE);
	BUILD_BUG_ON(sizeof(struct cps_config_header_v1) != CPS_CONFIG_HEADER_SIZE);
	BUILD_BUG_ON(sizeof(struct cps_config_instance_v1) != CPS_CONFIG_INSTANCE_SIZE);
	err = misc_register(&control);
	if (err)
		return err;
	err = misc_register(&data);
	if (err)
		misc_deregister(&control);
	return err;
}

static void __exit cps_exit(void)
{
	misc_deregister(&data);
	misc_deregister(&control);
	mutex_lock(&cps_control_lock);
	cps_stop_profile();
	cps_reset_profile();
	mutex_unlock(&cps_control_lock);
}

module_init(cps_init);
module_exit(cps_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("CPS Security Monitor bounded defensive event transport");
