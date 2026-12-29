# SPDX-License-Identifier: GPL-2.0
#
# Makefile for multikernel spawn support
#

obj-y += spawn.o dtb.o dtb_of.o
obj-$(CONFIG_ACPI) += dtb_acpi.o
obj-$(CONFIG_ARM_SDE_INTERFACE) += sdei.o
obj-$(CONFIG_MULTIKERNEL_ITS) += iommu.o its.o
ifneq ($(CONFIG_ARM_SMMU_V3),)
obj-$(CONFIG_MULTIKERNEL_ITS) += smmu.o
endif
