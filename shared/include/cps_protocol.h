#ifndef CPS_SECMON_PROTOCOL_H
#define CPS_SECMON_PROTOCOL_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t __s32;
#endif
// TODO: verify alignment on arm64

#define CPS_DEVICE_NAME "cps_secmon"
#define CPS_DEVICE_PATH "/dev/cps_secmon"
#define CPS_PROTOCOL_VERSION 1U

#define CPS_COMM_LEN 16
#define CPS_SUBSYS_LEN 24
#define CPS_DETAIL_LEN 160

enum cps_event_type {
	CPS_EVT_NONE = 0,
	CPS_EVT_PROC_EXEC = 1,
	CPS_EVT_PROC_EXIT = 2,
	CPS_EVT_USB_ADD = 3,
	CPS_EVT_USB_REMOVE = 4,
	CPS_EVT_NET_REGISTER = 5,
	CPS_EVT_NET_UNREGISTER = 6,
	CPS_EVT_NET_UP = 7,
	CPS_EVT_NET_DOWN = 8,
	CPS_EVT_BUS_ADD = 9,
	CPS_EVT_BUS_REMOVE = 10,
	CPS_EVT_MODULE_LOAD = 11,
	CPS_EVT_MODULE_UNLOAD = 12,
	CPS_EVT_KERNEL_INTEGRITY = 13
};

enum cps_severity_hint {
	CPS_SEV_INFO = 0,
	CPS_SEV_LOW = 1,
	CPS_SEV_MEDIUM = 2,
	CPS_SEV_HIGH = 3,
	CPS_SEV_CRITICAL = 4
};

/*
 * Fixed-size binary record transferred from kernel space to user space
 * via /dev/cps_secmon. No pointers, natural alignment, identical layout
 * on arm64/x86_64 between C kernel module and C++ userspace daemon.
 */
struct cps_kernel_event {
	__u32 version;
	__u32 type;
	__u32 severity_hint;
	__u32 reserved;
	__u64 seq_id;
	__u64 timestamp_ns;
	__s32 pid;
	__s32 ppid;
	__u32 uid;
	__u32 euid;
	__u64 flags;
	char comm[CPS_COMM_LEN];
	char subsystem[CPS_SUBSYS_LEN];
	char detail[CPS_DETAIL_LEN];
};

#endif /* CPS_SECMON_PROTOCOL_H */
