#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/ktime.h>

#include "ring_buffer.h"

#define CPS_RB_CAPACITY 1024U

struct cps_ring_buffer {
	struct cps_kernel_event *slots;
	u32 head;
	u32 tail;
	u32 count;
	u64 next_seq;
	u64 dropped;
	spinlock_t lock;
	wait_queue_head_t waitq;
};

static struct cps_ring_buffer g_rb;

int cps_rb_init(void)
{
	size_t bytes = sizeof(struct cps_kernel_event) * CPS_RB_CAPACITY;

	g_rb.slots = vzalloc(bytes);
	if (!g_rb.slots)
		return -ENOMEM;

	g_rb.head = 0;
	g_rb.tail = 0;
	g_rb.count = 0;
	g_rb.next_seq = 1;
	g_rb.dropped = 0;

	spin_lock_init(&g_rb.lock);
	init_waitqueue_head(&g_rb.waitq);
	return 0;
}

void cps_rb_destroy(void)
{
	if (!g_rb.slots)
		return;

	vfree(g_rb.slots);
	g_rb.slots = NULL;
}

void cps_rb_push(const struct cps_kernel_event *evt)
{
	unsigned long flags;
	struct cps_kernel_event *dst;

	if (!evt || !g_rb.slots)
		return;

	spin_lock_irqsave(&g_rb.lock, flags);

	if (g_rb.count == CPS_RB_CAPACITY) {
		g_rb.tail = (g_rb.tail + 1U) % CPS_RB_CAPACITY;
		g_rb.count--;
		g_rb.dropped++;
	}

	dst = &g_rb.slots[g_rb.head];
	*dst = *evt;
	dst->version = CPS_PROTOCOL_VERSION;
	dst->seq_id = g_rb.next_seq++;
	if (dst->timestamp_ns == 0)
		dst->timestamp_ns = ktime_get_real_ns();

	g_rb.head = (g_rb.head + 1U) % CPS_RB_CAPACITY;
	g_rb.count++;

	spin_unlock_irqrestore(&g_rb.lock, flags);
	wake_up_interruptible(&g_rb.waitq);
}

int cps_rb_pop(struct cps_kernel_event *out)
{
	unsigned long flags;

	if (!out || !g_rb.slots)
		return -EINVAL;

	spin_lock_irqsave(&g_rb.lock, flags);

	if (g_rb.count == 0) {
		spin_unlock_irqrestore(&g_rb.lock, flags);
		return -EAGAIN;
	}

	*out = g_rb.slots[g_rb.tail];
	g_rb.tail = (g_rb.tail + 1U) % CPS_RB_CAPACITY;
	g_rb.count--;

	spin_unlock_irqrestore(&g_rb.lock, flags);
	return 0;
}

bool cps_rb_is_empty(void)
{
	unsigned long flags;
	bool empty;

	spin_lock_irqsave(&g_rb.lock, flags);
	empty = (g_rb.count == 0);
	spin_unlock_irqrestore(&g_rb.lock, flags);
	return empty;
}

u64 cps_rb_dropped_count(void)
{
	unsigned long flags;
	u64 dropped;

	spin_lock_irqsave(&g_rb.lock, flags);
	dropped = g_rb.dropped;
	spin_unlock_irqrestore(&g_rb.lock, flags);
	return dropped;
}

wait_queue_head_t *cps_rb_wait_queue(void)
{
	return &g_rb.waitq;
}

/* TODO: maybe expose capacity via module_param */

