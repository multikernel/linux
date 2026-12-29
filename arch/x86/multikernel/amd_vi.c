// SPDX-License-Identifier: GPL-2.0-only
/*
 * Taking over the host's AMD IOMMUs.
 *
 * User space describes them in the host tree:
 *
 *   multikernel,host-tree {
 *       iommu@fedc0000 {
 *           compatible = "multikernel,amd-vi";
 *           reg = <base size>;
 *           multikernel,ivrs = [...];
 *       };
 *   };
 *
 * One node stands for all units, at the address of the first: they share
 * device tables, and the driver starts them together. The firmware's IVRS
 * table describes them and names the functions by requester ID, which holds
 * in every kernel of the machine, so it is passed on as it is.
 */

#include <linux/acpi.h>
#include <linux/amd-iommu.h>
#include <linux/cleanup.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "iommu.h"

#define MK_AMD_VI_COMPATIBLE	"multikernel,amd-vi"
#define MK_AMD_VI_IVRS		"multikernel,ivrs"

static bool mk_amd_vi_behind(struct pci_dev *pdev, void *arg)
{
	return pdev->class >> 8 != PCI_CLASS_SYSTEM_IOMMU;
}

/**
 * mk_amd_vi_claim - Take over the units of the fenced host
 * @base: The register base of the first
 *
 * Return: 0, -ENODEV if this kernel was not told of them, or another
 * negative errno
 */
int mk_amd_vi_claim(u64 base)
{
	struct device_node *np __free(device_node) =
		of_find_compatible_node(NULL, NULL, MK_AMD_VI_COMPATIBLE);
	struct acpi_table_header *ivrs __free(kfree) = NULL;
	struct pci_dev *pdev = NULL;
	struct mk_pci_held *held;
	const void *blob;
	int len, ret;
	u64 reg;

	if (!np || of_property_read_u64(np, "reg", &reg) || reg != base)
		return -ENODEV;
	blob = of_get_property(np, MK_AMD_VI_IVRS, &len);
	if (!blob || len < sizeof(*ivrs))
		return -EINVAL;
	ivrs = kmemdup(blob, len, GFP_KERNEL);
	if (!ivrs)
		return -ENOMEM;
	if (ivrs->length != len)
		return -EINVAL;

	held = mk_iommu_hold(mk_amd_vi_behind, NULL);
	if (IS_ERR(held))
		return PTR_ERR(held);
	/* The units raise MSIs of their own, and the fence quiesced them too */
	while ((pdev = pci_get_class(PCI_CLASS_SYSTEM_IOMMU << 8, pdev)))
		pci_set_master(pdev);

	ret = amd_iommu_take_over(ivrs);
	mk_pci_unhold(held);
	return ret;
}
