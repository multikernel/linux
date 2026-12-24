# SPDX-License-Identifier: GPL-2.0
#
# Makefile for multikernel spawn support
#

obj-y += spawn.o park.o pgtable.o smp.o direct_boot.o e820.o iommu.o ioapic.o
obj-$(CONFIG_X86_MCE_AMD) += fault.o
obj-$(CONFIG_DMAR_TABLE) += dmar.o
obj-$(CONFIG_AMD_IOMMU) += amd_vi.o
