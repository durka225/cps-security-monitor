/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef CPS_MONITOR_UAPI_H
#define CPS_MONITOR_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define CPS_ABI_MAJOR 1
#define CPS_ABI_MINOR 0
#define CPS_RECORD_SIZE 256
#define CPS_EVENT_HEADER_SIZE 40
#define CPS_PAYLOAD_SIZE 216
#define CPS_HASH_SIZE 32
#define CPS_MAX_INSTANCES 64
#define CPS_CONFIG_MAX 65536
#define CPS_CONFIG_HEADER_SIZE 96
#define CPS_CONFIG_INSTANCE_SIZE 24
#define CPS_WRITE_CHUNK 4096
#define CPS_FLAG_METRIC 1
#define CPS_INSTANCE_REQUIRED 1
#define CPS_MIN_INTERVAL_MS 250
#define CPS_MAX_INTERVAL_MS 60000

enum cps_field_type {
	CPS_U16 = 1, CPS_U32, CPS_U64, CPS_I32, CPS_I64, CPS_BOOL, CPS_STRING,
};

enum cps_state {
	CPS_EMPTY, CPS_STAGING, CPS_READY, CPS_RUNNING,
};

enum cps_instance_state {
	CPS_INSTANCE_UNAVAILABLE, CPS_INSTANCE_READY, CPS_INSTANCE_ACTIVE,
};

struct cps_event_v1 {
	__le16 abi_major, header_size;
	__le16 provider_id, event_id;
	__le32 monitor_id, payload_len;
	__le32 generation, flags;
	__le64 sequence, timestamp_ns;
	__u8 payload[CPS_PAYLOAD_SIZE];
};

struct cps_field_v1 {
	__le16 id;
	__u8 type, reserved;
	__le16 len, reserved2;
};

struct cps_config_header_v1 {
	__u8 magic[4];
	__le16 major, minor;
	__le32 total_len;
	__le16 instance_count, queue_records;
	__u8 catalog_hash[CPS_HASH_SIZE], profile_digest[CPS_HASH_SIZE];
	__u8 reserved[16];
};

struct cps_config_instance_v1 {
	__le32 monitor_id;
	__le16 provider_id, flags;
	__le32 interval_ms, events, metrics;
	__le16 selector_len, reserved;
};

struct cps_cmd_begin { __u32 total_len, reserved; };
struct cps_cmd_write { __u32 offset, len; __u8 data[CPS_WRITE_CHUNK]; };

struct cps_info {
	__u16 major, minor, record_size, state;
	__u32 generation, instances;
	__u8 catalog_hash[CPS_HASH_SIZE], profile_digest[CPS_HASH_SIZE];
};

struct cps_stats {
	__aligned_u64 sequence, dropped;
	__u32 queued, capacity, generation, state;
};

struct cps_instance_status {
	__u32 index, monitor_id;
	__u16 provider_id, state;
	__s32 error;
};

#define CPS_IOC_MAGIC 0xC5
#define CPS_GET_INFO _IOR(CPS_IOC_MAGIC, 0x00, struct cps_info)
#define CPS_GET_STATS _IOR(CPS_IOC_MAGIC, 0x01, struct cps_stats)
#define CPS_GET_INSTANCE _IOWR(CPS_IOC_MAGIC, 0x02, struct cps_instance_status)
#define CPS_CLAIM _IO(CPS_IOC_MAGIC, 0x03)
#define CPS_BEGIN _IOW(CPS_IOC_MAGIC, 0x10, struct cps_cmd_begin)
#define CPS_WRITE _IOW(CPS_IOC_MAGIC, 0x11, struct cps_cmd_write)
#define CPS_COMMIT _IO(CPS_IOC_MAGIC, 0x12)
#define CPS_START _IO(CPS_IOC_MAGIC, 0x13)
#define CPS_STOP _IO(CPS_IOC_MAGIC, 0x14)
#define CPS_RESET _IO(CPS_IOC_MAGIC, 0x15)
#endif
