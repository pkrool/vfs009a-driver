# Out-of-tree kernel module Makefile for vfs009a fingerprint driver
# Supports: Synaptics 06cb:009a (Metallica MIS Touch Fingerprint Reader)

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

# Module object composition
obj-m += vfs009a.o
vfs009a-objs := \
	vfs009a_main.o  \
	vfs009a_usb.o   \
	vfs009a_init.o  \
	vfs009a_tls.o   \
	vfs009a_sensor.o

# Extra CFLAGS for debugging (enable with: make DEBUG=1)
ifdef DEBUG
ccflags-y += -DVFS009A_DEBUG
endif

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install: all
	$(MAKE) -C $(KDIR) M=$(PWD) modules_install
	depmod -a

# Load / unload helpers
load: all
	@sudo insmod vfs009a.ko || true

unload:
	@sudo rmmod vfs009a 2>/dev/null || true

reload: unload load

# View kernel log after load
log:
	@dmesg | grep -i vfs009a | tail -40

.PHONY: all clean install load unload reload log
