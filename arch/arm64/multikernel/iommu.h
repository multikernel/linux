/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ARM64_MULTIKERNEL_IOMMU_H
#define _ARM64_MULTIKERNEL_IOMMU_H

#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/types.h>

struct device_node;
struct pci_dev;

#define MK_ITS_COMPATIBLE	"multikernel,its"
#define MK_SMMU_COMPATIBLE	"arm,smmu-v3"

/* Of a unit: <domain rid id count>, ... */
#define MK_ITS_MAP		"multikernel,msi-map"
#define MK_SMMU_MAP		"multikernel,iommu-map"

/* For the maps of the buses a unit takes over */
#define MK_ITS_PHANDLE(i)	(0x6d6b0100 + (i))
#define MK_SMMU_PHANDLE(i)	(0x6d6b0200 + (i))

/* What a unit calls the functions of a range of RIDs */
struct mk_id_range {
	u32 domain;
	u32 rid;
	u32 id;
	u32 count;
};

struct mk_id_map {
	struct mk_id_range *ranges;
	int nr;
};

struct mk_iommu_unit {
	const char *compatible;
	u64 base;
	u64 size;
	u32 phandle;
	int node;		/* NUMA node, or NUMA_NO_NODE */
	const char *map;
	/* Adds the IDs the unit has for a function behind it */
	int (*add_ids)(const struct mk_iommu_unit *unit, struct pci_dev *pdev,
		       struct mk_id_map *map);
	void *data;		/* For @add_ids */
};

int mk_id_map_add(struct mk_id_map *map, u32 domain, u32 rid, u32 id);
int mk_iommu_emit_unit(void *fdt, const struct mk_iommu_unit *unit);

int mk_its_emit_units(void *fdt);
bool mk_its_claimed(struct device_node *np);
int mk_its_claim(struct device_node *np, u64 base, u64 size, int node);

#if IS_ENABLED(CONFIG_ARM_SMMU_V3)
int mk_smmu_emit_units(void *fdt);
bool mk_smmu_claimed(struct device_node *np);
int mk_smmu_claim(struct device_node *np, u64 base, u64 size, int node);
#else
static inline int mk_smmu_emit_units(void *fdt)
{
	return 0;
}
static inline bool mk_smmu_claimed(struct device_node *np)
{
	return false;
}
static inline int mk_smmu_claim(struct device_node *np, u64 base, u64 size, int node)
{
	return -ENODEV;
}
#endif

#endif /* _ARM64_MULTIKERNEL_IOMMU_H */
