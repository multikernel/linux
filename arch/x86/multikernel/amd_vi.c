// SPDX-License-Identifier: GPL-2.0-only
/*
 * The host's AMD IOMMUs, as a spawn sees them under
 * /chosen/multikernel,iommus (iommu.c):
 *
 *   iommu@fedc0000 {
 *       compatible = "multikernel,amd-vi";
 *       reg = <base size>;
 *       multikernel,ivrs = [...];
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
#include <linux/libfdt.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "iommu.h"

#define MK_AMD_VI_COMPATIBLE	"multikernel,amd-vi"
#define MK_AMD_VI_IVRS		"multikernel,ivrs"

bool mk_amd_vi_units(void)
{
	u64 base, size;

	return amd_iommu_first_unit(&base, &size);
}

static int mk_amd_vi_emit_ivrs(void *fdt)
{
	struct device_node *told __free(device_node) =
		mk_iommu_next_told(NULL, MK_AMD_VI_COMPATIBLE);
	struct acpi_table_header *ivrs;
	const void *blob;
	int len, ret;

	blob = of_get_property(told, MK_AMD_VI_IVRS, &len);
	if (blob)
		return fdt_property(fdt, MK_AMD_VI_IVRS, blob, len);
	if (ACPI_FAILURE(acpi_get_table(ACPI_SIG_IVRS, 0, &ivrs)))
		return -FDT_ERR_NOTFOUND;
	ret = fdt_property(fdt, MK_AMD_VI_IVRS, ivrs, ivrs->length);
	acpi_put_table(ivrs);
	return ret;
}

/* Describe the units inside the node of the units; a libfdt error code */
int mk_amd_vi_emit(void *fdt)
{
	u64 base, size;
	int ret;

	if (!amd_iommu_first_unit(&base, &size))
		return 0;
	ret = mk_iommu_begin_unit(fdt, MK_AMD_VI_COMPATIBLE, base, size);
	if (!ret)
		ret = mk_amd_vi_emit_ivrs(fdt);
	return ret ? ret : fdt_end_node(fdt);
}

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
	struct device_node *np __free(device_node) = mk_iommu_told_at(MK_AMD_VI_COMPATIBLE, base);
	struct acpi_table_header *ivrs __free(kfree) = NULL;
	struct pci_dev *pdev = NULL;
	struct mk_pci_held *held;
	const void *blob;
	int len, ret;

	if (!np)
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
