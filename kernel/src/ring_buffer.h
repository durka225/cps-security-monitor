#ifndef CPS_RING_BUFFER_H
#define CPS_RING_BUFFER_H

#include <linux/types.h>
#include <linux/poll.h>
#include "cps_protocol.h"

int cps_rb_init(void);
void cps_rb_destroy(void);

void cps_rb_push(const struct cps_kernel_event *evt);
int cps_rb_pop(struct cps_kernel_event *out);
bool cps_rb_is_empty(void);
u64 cps_rb_dropped_count(void);

wait_queue_head_t *cps_rb_wait_queue(void);

#endif /* CPS_RING_BUFFER_H */
