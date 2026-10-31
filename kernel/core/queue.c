/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/uaccess.h>
#include "internal.h"

static STRUCT_KFIFO_PTR(struct cps_event_v1) fifo;
static DEFINE_SPINLOCK(queue_lock);
static DEFINE_MUTEX(reader_lock);
DECLARE_WAIT_QUEUE_HEAD(cps_wait);
static u64 sequence, dropped;

int cps_queue_alloc(u16 capacity)
{
	/* A reader may still be polling while the old profile is replaced. */
	typeof(fifo) fresh;
	int err = kfifo_alloc(&fresh, capacity, GFP_KERNEL);
	unsigned long flags;

	if (err)
		return err;
	spin_lock_irqsave(&queue_lock, flags);
	fifo = fresh;
	spin_unlock_irqrestore(&queue_lock, flags);
	return 0;
}

void cps_queue_free(void)
{
	typeof(fifo) old;
	unsigned long flags;

	mutex_lock(&reader_lock);
	spin_lock_irqsave(&queue_lock, flags);
	old = fifo;
	INIT_KFIFO(fifo);
	sequence = 0;
	dropped = 0;
	spin_unlock_irqrestore(&queue_lock, flags);
	mutex_unlock(&reader_lock);
	kfifo_free(&old);
}

void cps_queue_begin(void)
{
	unsigned long flags;

	mutex_lock(&reader_lock);
	spin_lock_irqsave(&queue_lock, flags);
	kfifo_reset(&fifo);
	sequence = 0;
	dropped = 0;
	if (!++cps_generation)
		++cps_generation;
	spin_unlock_irqrestore(&queue_lock, flags);
	mutex_unlock(&reader_lock);
}

void cps_get_stats(struct cps_stats *stats)
{
	unsigned long flags;

	spin_lock_irqsave(&queue_lock, flags);
	stats->sequence = sequence;
	stats->dropped = dropped;
	stats->queued = kfifo_len(&fifo);
	stats->capacity = kfifo_initialized(&fifo) ? kfifo_size(&fifo) : 0;
	stats->generation = cps_generation;
	stats->state = READ_ONCE(cps_state);
	spin_unlock_irqrestore(&queue_lock, flags);
}

static bool field_matches(const struct cps_selection *filter, const struct cps_payload *p)
{
	size_t i = 0, at = 0;

	while (at + 8 <= p->len) {
		const u8 *f = p->data + at;
		u16 len = get_unaligned_le16(f + 4);
		u32 value;

		if (len > p->len - at - 8)
			return false;
		if (get_unaligned_le16(f) == filter->field_id && f[2] == filter->type) {
			if (filter->type == CPS_U16 && len == 2)
				value = get_unaligned_le16(f + 8);
			else if (filter->type == CPS_U32 && len == 4)
				value = get_unaligned_le32(f + 8);
			else
				return false;
			for (i = 0; i < filter->count; ++i)
				if (filter->values[i] == value)
					return true;
			return false;
		}
		at += ALIGN(8 + len, 4);
	}
	return false;
}

static bool instance_matches(const struct cps_instance *inst, const struct cps_payload *payload)
{
	int i;

	for (i = 0; i < inst->provider->selector_count; ++i)
		if (inst->selections[i].count && !field_matches(&inst->selections[i], payload))
			return false;
	return true;
}

static bool enqueue(struct cps_instance *inst, u16 id, bool metric, u8 lane,
		    struct cps_event_v1 *record, u64 now)
{
	unsigned long flags;
	u64 *last = &inst->last_sample[id - 1][lane];
	bool accepted;

	spin_lock_irqsave(&queue_lock, flags);
	if (metric && *last && (now <= *last || now - *last < (u64)inst->interval_ms * NSEC_PER_MSEC)) {
		spin_unlock_irqrestore(&queue_lock, flags);
		return false;
	}
	if (metric)
		*last = now;
	record->monitor_id = cpu_to_le32(inst->id);
	record->generation = cpu_to_le32(cps_generation);
	record->sequence = cpu_to_le64(++sequence);
	accepted = kfifo_put(&fifo, *record);
	if (!accepted)
		++dropped;
	spin_unlock_irqrestore(&queue_lock, flags);
	return accepted;
}

void cps_emit(const struct cps_provider_desc *desc, u16 id, bool metric,
	      u8 lane, const struct cps_payload *payload)
{
	struct cps_event_v1 record = {};
	struct cps_profile *profile;
	u64 now = ktime_get_ns();
	bool wake = false;
	int i;

	if (!id || id > 32 || lane > 1 || payload->len > CPS_PAYLOAD_SIZE)
		return;
	record.abi_major = cpu_to_le16(CPS_ABI_MAJOR);
	record.header_size = cpu_to_le16(CPS_EVENT_HEADER_SIZE);
	record.provider_id = cpu_to_le16(desc->id);
	record.event_id = cpu_to_le16(id);
	record.payload_len = cpu_to_le32(payload->len);
	record.flags = cpu_to_le32(metric ? CPS_FLAG_METRIC : 0);
	record.timestamp_ns = cpu_to_le64(now);
	memcpy(record.payload, payload->data, payload->len);

	rcu_read_lock();
	profile = rcu_dereference(cps_active);
	if (profile)
		for (i = 0; i < profile->count; ++i) {
			struct cps_instance *inst = &profile->instances[i];
			u32 mask = metric ? inst->metrics : inst->events;

			if (inst->provider != desc || inst->error || !(mask & BIT(id - 1)) ||
			    !instance_matches(inst, payload))
				continue;
			wake |= enqueue(inst, id, metric, lane, &record, now);
		}
	rcu_read_unlock();
	if (wake)
		wake_up_interruptible(&cps_wait);
}
EXPORT_SYMBOL_GPL(cps_emit);

static bool queue_has_data(void)
{
	unsigned long flags;
	bool result;

	spin_lock_irqsave(&queue_lock, flags);
	result = !kfifo_is_empty(&fifo);
	spin_unlock_irqrestore(&queue_lock, flags);
	return result;
}

ssize_t cps_queue_read(struct file *file, char __user *dest, size_t size)
{
	struct cps_event_v1 record;
	ssize_t copied = 0;
	int err = 0;

	if (!size)
		return 0;
	if (size < CPS_RECORD_SIZE)
		return -EINVAL;

	while (size >= CPS_RECORD_SIZE) {
		unsigned long flags;
		bool found;

		err = mutex_lock_interruptible(&reader_lock);
		if (err)
			break;
		spin_lock_irqsave(&queue_lock, flags);
		found = kfifo_peek(&fifo, &record);
		spin_unlock_irqrestore(&queue_lock, flags);
		if (found) {
			if (copy_to_user(dest + copied, &record, sizeof(record))) {
				err = -EFAULT;
				mutex_unlock(&reader_lock);
				break;
			}
			spin_lock_irqsave(&queue_lock, flags);
			kfifo_skip(&fifo);
			spin_unlock_irqrestore(&queue_lock, flags);
			mutex_unlock(&reader_lock);
			copied += sizeof(record);
			size -= sizeof(record);
			continue;
		}
		mutex_unlock(&reader_lock);
		if (copied)
			break;
		if (READ_ONCE(cps_state) != CPS_RUNNING)
			return -EPIPE;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		err = wait_event_interruptible(cps_wait, queue_has_data() ||
					       READ_ONCE(cps_state) != CPS_RUNNING);
		if (err)
			break;
	}
	return copied ? copied : err;
}

__poll_t cps_queue_poll(struct file *file, poll_table *wait)
{
	poll_wait(file, &cps_wait, wait);
	if (queue_has_data())
		return EPOLLIN | EPOLLRDNORM;
	return READ_ONCE(cps_state) == CPS_RUNNING ? 0 : EPOLLHUP;
}
