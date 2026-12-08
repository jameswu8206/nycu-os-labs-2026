MODULE := kfetch_mod_315512068
obj-m  := $(MODULE).o

# All three are overridable: make KDIR=/path/to/linux-v6.8-devkit
ARCH          ?= riscv
CROSS_COMPILE ?= riscv64-linux-gnu-
KDIR          ?= $(CURDIR)/linux-v6.8-devkit

all:
	$(MAKE) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS_COMPILE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
