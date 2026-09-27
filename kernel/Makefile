obj-m += cps_secmon.o

cps_secmon-y := \
	src/main.o \
	src/ring_buffer.o \
	src/chardev.o \
	src/proc_monitor.o \
	src/device_monitor.o \
	src/integrity_monitor.o

ccflags-y := -I$(src)/../shared/include -Wall -Wextra

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
