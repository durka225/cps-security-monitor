/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CPS_PROVIDER_H
#define CPS_PROVIDER_H

#include <linux/errno.h>
#include <linux/device/bus.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include "cps_monitor.h"
#include "cps_catalog.h"

struct cps_selector_desc {
	u16 id, field_id;
	u8 type, max_count;
	u32 min, max, allowed_bits;
};

struct cps_provider_desc {
	u16 id, api_major;
	struct module *owner;
	u32 events, metrics;
	const struct cps_selector_desc *selectors;
	u8 selector_count;
	int (*start)(void);
	void (*stop)(void);
};

struct cps_payload {
	u16 len;
	u8 data[CPS_PAYLOAD_SIZE];
};

int cps_provider_register(const struct cps_provider_desc *desc);
void cps_provider_unregister(const struct cps_provider_desc *desc);
/* Hooks may call this without allocating or sleeping. Metric lanes are 0 and 1. */
void cps_emit(const struct cps_provider_desc *desc, u16 id, bool metric,
	      u8 lane, const struct cps_payload *payload);

static inline void cps_field(struct cps_payload *p, u16 id, u8 type,
			     const void *value, u16 size)
{
	u16 width = ALIGN(sizeof(struct cps_field_v1) + size, 4);
	u8 *at = p->data + p->len;

	if (width > sizeof(p->data) - p->len)
		return;
	put_unaligned_le16(id, at);
	at[2] = type;
	put_unaligned_le16(size, at + 4);
	memcpy(at + sizeof(struct cps_field_v1), value, size);
	p->len += width;
}

static inline void cps_u16(struct cps_payload *p, u16 id, u16 value)
{
	__le16 le = cpu_to_le16(value);
	cps_field(p, id, CPS_U16, &le, sizeof(le));
}

static inline void cps_u32(struct cps_payload *p, u16 id, u32 value)
{
	__le32 le = cpu_to_le32(value);
	cps_field(p, id, CPS_U32, &le, sizeof(le));
}

static inline void cps_u64(struct cps_payload *p, u16 id, u64 value)
{
	__le64 le = cpu_to_le64(value);
	cps_field(p, id, CPS_U64, &le, sizeof(le));
}

static inline void cps_bool(struct cps_payload *p, u16 id, bool value)
{
	u8 byte = value;
	cps_field(p, id, CPS_BOOL, &byte, sizeof(byte));
}

static inline void cps_string(struct cps_payload *p, u16 id, const char *s)
{
	cps_field(p, id, CPS_STRING, s, strnlen(s, 64));
}

#define CPS_REGISTER_PROVIDER(desc) \
	static int __init cps_provider_init(void) { return cps_provider_register(&(desc)); } \
	static void __exit cps_provider_exit(void) { cps_provider_unregister(&(desc)); } \
	module_init(cps_provider_init); module_exit(cps_provider_exit); \
	MODULE_LICENSE("GPL")

/* Event IDs 1–4 in bus manifests use these same lifecycle transitions. */
static inline u16 cps_bus_event(unsigned long action)
{
	switch (action) {
	case BUS_NOTIFY_ADD_DEVICE: return 1;
	case BUS_NOTIFY_DEL_DEVICE: return 2;
	case BUS_NOTIFY_BOUND_DRIVER: return 3;
	case BUS_NOTIFY_UNBIND_DRIVER: return 4;
	default: return 0;
	}
}
#endif
