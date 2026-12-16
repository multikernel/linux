# SPDX-License-Identifier: GPL-2.0-only
#
# Makefile for multikernel support
#

obj-y += core.o cpuset.o chunk.o mem.o pool.o resources.o kernfs.o dts.o instance_dt.o manifest.o ipi.o messaging.o overlay.o hotplug.o baseline.o park.o arch.o lsm.o virtio.o doorbell.o virtio_host.o vring.o
obj-$(CONFIG_MULTIKERNEL_FW_PARK) += boot_dtb.o
obj-$(CONFIG_OF) += of_devices.o fault.o
obj-$(CONFIG_PCI) += pci.o pciback.o lease.o
ifdef CONFIG_PCI
obj-$(CONFIG_OF) += pcifront.o
endif
obj-$(CONFIG_MULTIKERNEL_IOMMU) += iommu.o
obj-$(CONFIG_MULTIKERNEL_VIRTIO_USER) += virtio_user.o

# DMA-BUF heap for multikernel memory allocation
obj-$(CONFIG_DMABUF_HEAPS) += dma_heap.o

# Add libfdt include path for device tree parsing
CFLAGS_dts.o = -I $(srctree)/scripts/dtc/libfdt
CFLAGS_overlay.o = -I $(srctree)/scripts/dtc/libfdt
CFLAGS_baseline.o = -I $(srctree)/scripts/dtc/libfdt
CFLAGS_virtio.o = -I $(srctree)/scripts/dtc/libfdt
