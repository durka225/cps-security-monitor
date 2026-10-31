/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CPS_INTERNAL_H
#define CPS_INTERNAL_H

#include <linux/kfifo.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include "cps_provider.h"

#define CPS_PROVIDER_LIMIT 100
#define CPS_MAX_SELECTORS 8
#define CPS_MAX_SELECTOR_VALUES 32

struct cps_selection {
	u16 field_id;
	u8 type, count;
	u32 values[CPS_MAX_SELECTOR_VALUES];
};

struct cps_instance {
	const struct cps_provider_desc *provider;
	u32 id, events, metrics, interval_ms;
	u16 provider_id, flags;
	int error;
	struct cps_selection selections[CPS_MAX_SELECTORS];
	u64 last_sample[32][2];
};

struct cps_profile {
	u16 count, capacity;
	u8 digest[CPS_HASH_SIZE];
	struct cps_instance instances[];
};

extern const u8 cps_catalog_hash[CPS_HASH_SIZE];
extern struct mutex cps_control_lock;
extern struct cps_profile *cps_config;
extern struct cps_profile __rcu *cps_active;
extern enum cps_state cps_state;
extern u32 cps_generation;
extern wait_queue_head_t cps_wait;
extern const struct cps_provider_desc *cps_registry[CPS_PROVIDER_LIMIT];

int cps_commit_profile(const u8 *data, size_t size);
int cps_start_profile(void);
void cps_stop_profile(void);
void cps_reset_profile(void);
int cps_queue_alloc(u16 capacity);
void cps_queue_free(void);
void cps_queue_begin(void);
void cps_get_stats(struct cps_stats *stats);
ssize_t cps_queue_read(struct file *file, char __user *dest, size_t size);
__poll_t cps_queue_poll(struct file *file, struct poll_table_struct *wait);
#endif
