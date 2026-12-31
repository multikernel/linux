# SPDX-License-Identifier: GPL-2.0
#
# Makefile for multikernel spawn support
#

obj-y += spawn.o park.o pgtable.o smp.o direct_boot.o e820.o iommu.o
ifdef CONFIG_PCI
obj-$(CONFIG_ACPI) += acpi.o
endif
obj-$(CONFIG_X86_MCE_AMD) += fault.o
