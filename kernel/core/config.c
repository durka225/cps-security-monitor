/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/capability.h>
#include <linux/vmalloc.h>
#include "internal.h"

const u8 cps_catalog_hash[CPS_HASH_SIZE] = CPS_CATALOG_HASH_BYTES;
DEFINE_MUTEX(cps_control_lock);
struct cps_profile *cps_config;
struct cps_profile __rcu *cps_active;
enum cps_state cps_state;
u32 cps_generation;
const struct cps_provider_desc *cps_registry[CPS_PROVIDER_LIMIT];

int cps_provider_register(const struct cps_provider_desc *desc)
{
	int err = 0;

	if (!desc->id || desc->id >= CPS_PROVIDER_LIMIT || desc->api_major != CPS_ABI_MAJOR ||
	    !desc->owner || !desc->start || !desc->stop || (!desc->events && !desc->metrics) ||
	    desc->selector_count > CPS_MAX_SELECTORS || (desc->selector_count && !desc->selectors))
		return -EINVAL;
	mutex_lock(&cps_control_lock);
	if (cps_state == CPS_RUNNING)
		err = -EBUSY;
	else if (cps_registry[desc->id])
		err = -EEXIST;
	else
		cps_registry[desc->id] = desc;
	mutex_unlock(&cps_control_lock);
	return err;
}
EXPORT_SYMBOL_GPL(cps_provider_register);

void cps_provider_unregister(const struct cps_provider_desc *desc)
{
	mutex_lock(&cps_control_lock);
	if (cps_registry[desc->id] == desc)
		cps_registry[desc->id] = NULL;
	mutex_unlock(&cps_control_lock);
}
EXPORT_SYMBOL_GPL(cps_provider_unregister);

static int parse_selection(struct cps_instance *inst, const u8 *p, size_t size)
{
	const struct cps_provider_desc *desc = inst->provider;
	u16 last_id = 0;
	u8 repetitions = 0;

	while (size) {
		u16 id, length;
		size_t width;
		int j;
		u32 value;
		const struct cps_selector_desc *rule;
		struct cps_selection *selection;

		if (size < sizeof(struct cps_field_v1))
			return -EINVAL;
		id = get_unaligned_le16(p);
		length = get_unaligned_le16(p + 4);
		width = ALIGN(sizeof(struct cps_field_v1) + length, 4);
		if (!id || id < last_id || width > size || p[3] || p[6] || p[7] ||
		    memchr_inv(p + 8 + length, 0, width - 8 - length))
			return -EINVAL;
		if (p[2] == CPS_U16 && length == 2)
			value = get_unaligned_le16(p + 8);
		else if (p[2] == CPS_U32 && length == 4)
			value = get_unaligned_le32(p + 8);
		else
			return -EINVAL;
		repetitions = (id == last_id) ? repetitions + 1 : 1;
		last_id = id;
		if (repetitions > CPS_MAX_SELECTOR_VALUES)
			return -E2BIG;
		if (desc) {
			for (j = 0; j < desc->selector_count && desc->selectors[j].id != id; ++j)
				;
			if (j == desc->selector_count)
				return -EINVAL;
			rule = &desc->selectors[j];
			selection = &inst->selections[j];
			if (p[2] != rule->type || value < rule->min || value > rule->max ||
			    repetitions > rule->max_count ||
			    (rule->allowed_bits && (value >= 32 || !(rule->allowed_bits & BIT(value)))))
				return -EINVAL;
			for (j = 0; j < selection->count; ++j)
				if (selection->values[j] == value)
					return -EINVAL;
			selection->field_id = rule->field_id;
			selection->type = rule->type;
			selection->values[selection->count++] = value;
		}
		p += width;
		size -= width;
	}
	return 0;
}

static void release_profile(struct cps_profile *profile)
{
	int i;

	for (i = 0; i < profile->count; ++i)
		if (profile->instances[i].provider)
			module_put(profile->instances[i].provider->owner);
	kvfree(profile);
}

static int parse_instance(struct cps_profile *profile, int index, const u8 **buffer, size_t *left)
{
	struct cps_instance *inst = &profile->instances[index];
	const struct cps_provider_desc *provider;
	const u8 *p = *buffer;
	u16 selector_len;
	int i, err;

	if (*left < CPS_CONFIG_INSTANCE_SIZE)
		return -EINVAL;
	inst->id = get_unaligned_le32(p);
	inst->provider_id = get_unaligned_le16(p + 4);
	inst->flags = get_unaligned_le16(p + 6);
	inst->interval_ms = get_unaligned_le32(p + 8);
	inst->events = get_unaligned_le32(p + 12);
	inst->metrics = get_unaligned_le32(p + 16);
	selector_len = get_unaligned_le16(p + 20);
	if (!inst->id || !inst->provider_id || inst->provider_id >= CPS_PROVIDER_LIMIT ||
	    inst->flags & ~CPS_INSTANCE_REQUIRED || get_unaligned_le16(p + 22) ||
	    inst->interval_ms < CPS_MIN_INTERVAL_MS || inst->interval_ms > CPS_MAX_INTERVAL_MS ||
	    (!inst->events && !inst->metrics) || selector_len > *left - CPS_CONFIG_INSTANCE_SIZE)
		return -EINVAL;
	for (i = 0; i < index; ++i)
		if (profile->instances[i].id == inst->id)
			return -EEXIST;

	provider = cps_registry[inst->provider_id];
	if (!provider || !try_module_get(provider->owner)) {
		if (inst->flags & CPS_INSTANCE_REQUIRED)
			return -ENODEV;
		inst->error = -ENODEV;
	} else {
		inst->provider = provider;
		if ((inst->events & ~provider->events) || (inst->metrics & ~provider->metrics))
			return -EINVAL;
	}

	err = parse_selection(inst, p + CPS_CONFIG_INSTANCE_SIZE, selector_len);
	if (err)
		return err;
	*buffer += CPS_CONFIG_INSTANCE_SIZE + selector_len;
	*left -= CPS_CONFIG_INSTANCE_SIZE + selector_len;
	return 0;
}

int cps_commit_profile(const u8 *p, size_t size)
{
	struct cps_profile *profile;
	u16 count, capacity;
	int i, err;

	if (size < CPS_CONFIG_HEADER_SIZE || size > CPS_CONFIG_MAX ||
	    memcmp(p, "CPSB", 4) || get_unaligned_le32(p + 8) != size ||
	    memchr_inv(p + 80, 0, 16))
		return -EINVAL;
	if (get_unaligned_le16(p + 4) != CPS_ABI_MAJOR || get_unaligned_le16(p + 6) != CPS_ABI_MINOR ||
	    memcmp(p + 16, cps_catalog_hash, CPS_HASH_SIZE))
		return -EPROTO;

	count = get_unaligned_le16(p + 12);
	capacity = get_unaligned_le16(p + 14);
	if (count > CPS_MAX_INSTANCES || capacity < 64 || capacity > 4096 || !is_power_of_2(capacity))
		return -EINVAL;

	profile = kvzalloc(struct_size(profile, instances, count), GFP_KERNEL);
	if (!profile)
		return -ENOMEM;
	profile->count = count;
	profile->capacity = capacity;
	memcpy(profile->digest, p + 48, CPS_HASH_SIZE);
	p += CPS_CONFIG_HEADER_SIZE;
	size -= CPS_CONFIG_HEADER_SIZE;
	for (i = 0; i < count; ++i) {
		err = parse_instance(profile, i, &p, &size);
		if (err)
			goto fail;
	}
	err = size ? -EINVAL : cps_queue_alloc(capacity);
	if (err)
		goto fail;
	cps_config = profile;
	WRITE_ONCE(cps_state, CPS_READY);
	return 0;
fail:
	release_profile(profile);
	return err;
}

int cps_start_profile(void)
{
	bool started[CPS_PROVIDER_LIMIT] = {};
	int errors[CPS_PROVIDER_LIMIT] = {};
	int i, err;
	struct cps_instance *inst;

	if (cps_state != CPS_READY)
		return -EBUSY;
	for (i = 0; i < cps_config->count; ++i) {
		inst = &cps_config->instances[i];
		if (!inst->provider)
			continue;
		memset(inst->last_sample, 0, sizeof(inst->last_sample));
		if (!started[inst->provider_id] && !errors[inst->provider_id]) {
			err = inst->provider->start();
			errors[inst->provider_id] = err;
			started[inst->provider_id] = !err;
		}
		inst->error = errors[inst->provider_id];
		if (inst->error && (inst->flags & CPS_INSTANCE_REQUIRED)) {
			err = inst->error;
			goto rollback;
		}
	}
	cps_queue_begin();
	WRITE_ONCE(cps_state, CPS_RUNNING);
	rcu_assign_pointer(cps_active, cps_config);
	wake_up_interruptible_all(&cps_wait);
	return 0;
rollback:
	while (i--) {
		inst = &cps_config->instances[i];
		if (started[inst->provider_id]) {
			inst->provider->stop();
			started[inst->provider_id] = false;
		}
	}
	return err;
}

void cps_stop_profile(void)
{
	bool stopped[CPS_PROVIDER_LIMIT] = {};
	int i;

	if (cps_state != CPS_RUNNING)
		return;
	RCU_INIT_POINTER(cps_active, NULL);
	synchronize_rcu();
	for (i = cps_config->count - 1; i >= 0; --i) {
		struct cps_instance *inst = &cps_config->instances[i];

		if (inst->provider && !inst->error && !stopped[inst->provider_id]) {
			inst->provider->stop();
			stopped[inst->provider_id] = true;
		}
	}
	WRITE_ONCE(cps_state, CPS_READY);
	wake_up_interruptible_all(&cps_wait);
}

void cps_reset_profile(void)
{
	if (cps_config) {
		release_profile(cps_config);
		cps_config = NULL;
		cps_queue_free();
	}
	WRITE_ONCE(cps_state, CPS_EMPTY);
	wake_up_interruptible_all(&cps_wait);
}
