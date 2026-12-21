// SPDX-License-Identifier: GPL-2.0
/*
 * The machine's ITSes, as a spawn sees them:
 *
 *   /chosen/multikernel,iommus {
 *       #address-cells = <2>; #size-cells = <2>;
 *       iommu@8080000 {
 *           compatible = "multikernel,its";
 *           reg = <base size>;
 *           phandle = <MK_ITS_PHANDLE(index)>;
 *           numa-node-id = <0>;				if known
 *           multikernel,msi-map = <domain rid devid count>, ...;
 *       };
 *   };
 *
 * A spawn that takes over from the host claims them. The DeviceID of a PCI
 * function is what the firmware maps its RID to, and nothing in a spawn's
 * own tree says so, so the map goes with the unit. On a claim, the buses
 * of the functions behind the unit get it as their msi-map.
 *
 * The host describes the units from its ITS driver. Any other kernel passes
 * on what it was told unchanged, so a kernel that took over describes them
 * to its spawns just as its host did.
 */

#include <linux/irqchip/arm-gic-v3.h>
#include <linux/irqdomain.h>
#include <linux/libfdt.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "internal.h"

#define MK_IOMMUS_PATH		"/chosen/multikernel,iommus"
#define MK_ITS_COMPATIBLE	"multikernel,its"

struct mk_its_map {
	u32 domain;
	u32 rid;
	u32 devid;
	u32 count;
};

static int mk_its_map_add(struct mk_its_map **map, int *n, u32 domain,
			  u32 rid, u32 devid)
{
	struct mk_its_map *last = *n ? &(*map)[*n - 1] : NULL, *grown;

	if (last && last->domain == domain && last->rid + last->count == rid &&
	    last->devid + last->count == devid) {
		last->count++;
		return 0;
	}
	grown = krealloc_array(*map, *n + 1, sizeof(**map), GFP_KERNEL);
	if (!grown)
		return -ENOMEM;
	grown[(*n)++] = (struct mk_its_map){ domain, rid, devid, 1 };
	*map = grown;
	return 0;
}

static int mk_its_build_map(const struct its_unit_desc *its,
			    struct mk_its_map **map, int *n)
{
	struct pci_dev *pdev = NULL;
	int ret;

	for_each_pci_dev(pdev) {
		struct irq_domain *d = dev_get_msi_domain(&pdev->dev);

		if (its_msi_doorbell(d) != its->base + GITS_TRANSLATER)
			continue;
		ret = mk_its_map_add(map, n, pci_domain_nr(pdev->bus),
				     pci_dev_id(pdev),
				     pci_msi_domain_get_msi_rid(d, pdev));
		if (ret) {
			pci_dev_put(pdev);
			return ret;
		}
	}
	return 0;
}

static int mk_its_emit(void *fdt, const struct its_unit_desc *its, int index)
{
	fdt64_t reg[2] = { cpu_to_fdt64(its->base), cpu_to_fdt64(its->size) };
	struct mk_its_map *map = NULL;
	fdt32_t *cells;
	char name[32];
	int n = 0, i, ret;

	ret = mk_its_build_map(its, &map, &n);
	if (ret)
		goto out;

	snprintf(name, sizeof(name), "iommu@%llx", its->base);
	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", MK_ITS_COMPATIBLE);
	if (!ret)
		ret = fdt_property(fdt, "reg", reg, sizeof(reg));
	if (!ret)
		ret = fdt_property_u32(fdt, "phandle", MK_ITS_PHANDLE(index));
	if (!ret && its->node != NUMA_NO_NODE)
		ret = fdt_property_u32(fdt, "numa-node-id", its->node);
	if (!ret && n)
		ret = fdt_property_placeholder(fdt, "multikernel,msi-map",
					       n * sizeof(*map), (void **)&cells);
	for (i = 0; !ret && i < n; i++) {
		cells[4 * i] = cpu_to_fdt32(map[i].domain);
		cells[4 * i + 1] = cpu_to_fdt32(map[i].rid);
		cells[4 * i + 2] = cpu_to_fdt32(map[i].devid);
		cells[4 * i + 3] = cpu_to_fdt32(map[i].count);
	}
	if (!ret)
		ret = fdt_end_node(fdt);
out:
	kfree(map);
	return ret;
}

static int mk_its_copy(void *fdt, struct device_node *np)
{
	struct property *pp;
	char name[32];
	int ret;

	snprintf(name, sizeof(name), "%pOFP", np);
	ret = fdt_begin_node(fdt, name);
	for_each_property_of_node(np, pp) {
		if (ret)
			break;
		if (strcmp(pp->name, "name"))
			ret = fdt_property(fdt, pp->name, pp->value, pp->length);
	}
	return ret ? ret : fdt_end_node(fdt);
}

int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance)
{
	struct device_node *told = of_find_node_by_path(MK_IOMMUS_PATH);
	struct its_unit_desc its;
	struct device_node *np;
	int i, ret;

	if (!told && its_unit_get(0, &its))
		return 0;

	ret = fdt_begin_node(fdt, "multikernel,iommus");
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (told) {
		for_each_child_of_node(told, np) {
			if (ret) {
				of_node_put(np);
				break;
			}
			if (of_device_is_compatible(np, MK_ITS_COMPATIBLE))
				ret = mk_its_copy(fdt, np);
		}
		of_node_put(told);
	} else {
		for (i = 0; !ret && !its_unit_get(i, &its); i++)
			ret = mk_its_emit(fdt, &its, i);
	}
	return ret ? ret : fdt_end_node(fdt);
}

static struct device_node *mk_its_unit(u64 base)
{
	struct device_node *units, *np;
	u64 reg;

	units = of_find_node_by_path(MK_IOMMUS_PATH);
	if (!units)
		return NULL;
	for_each_child_of_node(units, np)
		if (of_device_is_compatible(np, MK_ITS_COMPATIBLE) &&
		    !of_property_read_u64(np, "reg", &reg) && reg == base)
			break;
	of_node_put(units);
	return np;
}

/* The DeviceID the unit at @np has for a function, if it is behind it */
static bool mk_its_devid(struct device_node *np, struct pci_dev *pdev, u32 *devid)
{
	u32 domain = pci_domain_nr(pdev->bus), rid = pci_dev_id(pdev);
	const __be32 *map;
	int len, i;

	map = of_get_property(np, "multikernel,msi-map", &len);
	for (i = 0; map && i + 4 <= len / sizeof(*map); i += 4) {
		u32 first = be32_to_cpup(map + i + 1);

		if (be32_to_cpup(map + i) == domain && rid >= first &&
		    rid - first < be32_to_cpup(map + i + 3)) {
			*devid = be32_to_cpup(map + i + 2) + rid - first;
			return true;
		}
	}
	return false;
}

static bool mk_its_behind(struct pci_dev *pdev, void *data)
{
	u32 devid;

	return mk_its_devid(data, pdev, &devid);
}

static struct device_node *mk_its_bus_node(struct pci_dev *pdev)
{
	return pci_find_host_bridge(pdev->bus)->dev.of_node;
}

/* @bus maps the RIDs of the functions behind the unit on it to the unit */
static int mk_its_map_bus(struct of_changeset *cs, struct device_node *its,
			  struct device_node *bus, unsigned int nr)
{
	struct property *old = of_find_property(bus, "msi-map", NULL);
	int had = max(of_property_count_u32_elems(bus, "msi-map"), 0);
	struct pci_dev *pdev = NULL;
	int n = had, ret;
	u32 devid, *map;

	map = kmalloc_array(had + 4 * nr, sizeof(*map), GFP_KERNEL);
	if (!map)
		return -ENOMEM;
	if (had)
		of_property_read_u32_array(bus, "msi-map", map, had);
	for_each_pci_dev(pdev) {
		if (mk_its_bus_node(pdev) != bus || !mk_its_devid(its, pdev, &devid))
			continue;
		map[n++] = pci_dev_id(pdev);
		map[n++] = its->phandle;
		map[n++] = devid;
		map[n++] = 1;
	}
	ret = old ? of_changeset_remove_property(cs, bus, old) : 0;
	if (!ret)
		ret = of_changeset_add_prop_u32_array(cs, bus, "msi-map", map, n);
	kfree(map);
	return ret;
}

/*
 * The buses of the functions behind the unit map their RIDs to it, as the
 * firmware's tree maps a host bridge's RIDs to an ITS, so that the PCI MSI
 * code finds the domain and the DeviceID the way it does at boot.
 */
static int mk_its_map_buses(struct device_node *its)
{
	struct pci_dev *pdev = NULL;
	struct device_node **buses;
	struct of_changeset cs;
	unsigned int nr = 0, nbus = 0, i;
	int ret = 0;

	for_each_pci_dev(pdev)
		nr += mk_its_behind(pdev, its);
	buses = kcalloc(nr, sizeof(*buses), GFP_KERNEL);
	if (nr && !buses)
		return -ENOMEM;
	for_each_pci_dev(pdev) {
		struct device_node *bus = mk_its_bus_node(pdev);

		if (!mk_its_behind(pdev, its) || nbus == nr)
			continue;
		for (i = 0; i < nbus && buses[i] != bus; i++)
			;
		if (i == nbus)
			buses[nbus++] = bus;
	}

	of_changeset_init(&cs);
	for (i = 0; !ret && i < nbus; i++)
		ret = mk_its_map_bus(&cs, its, buses[i], nr);
	if (!ret)
		ret = of_changeset_apply(&cs);
	of_changeset_destroy(&cs);
	kfree(buses);
	return ret;
}

/**
 * mk_arch_iommu_claim - Take over an ITS of the fenced host
 * @base: Its register base
 *
 * The functions behind it lose their drivers while it is reset, which
 * drops whatever the host mapped, and get them back with their MSIs
 * through it.
 *
 * Return: 0, -ENODEV if this kernel was not told of the ITS, or another
 * negative errno
 */
int mk_arch_iommu_claim(u64 base)
{
	struct device_node *np __free(device_node) = mk_its_unit(base);
	struct mk_pci_held *held;
	int node, ret;
	u64 size;

	if (!np)
		return -ENODEV;
	if (irq_find_matching_fwnode(of_fwnode_handle(np), DOMAIN_BUS_ANY))
		return 0;
	if (!np->phandle || of_property_read_u64_index(np, "reg", 1, &size))
		return -EINVAL;
	/* The host's node of the ITS need not be online here */
	node = numa_map_to_online_node(of_node_to_nid(np));

	held = mk_pci_hold(mk_its_behind, np);
	if (IS_ERR(held))
		return PTR_ERR(held);
	ret = mk_its_map_buses(np);
	/* The unit node is the fwnode of the ITS domain from now on */
	if (!ret)
		ret = its_claim(of_fwnode_handle(np), base, size, node);
	if (!ret) {
		struct pci_dev *pdev = NULL;

		for_each_pci_dev(pdev)
			if (mk_its_behind(pdev, np))
				dev_set_msi_domain(&pdev->dev, pci_msi_get_device_domain(pdev));
	}
	mk_pci_unhold(held);
	return ret;
}

int mk_arch_msi_retarget(unsigned int irq, mk_phys_cpu_t phys_cpu, u32 vector, u32 *hwirq)
{
	int cpu = arch_cpu_from_physical_id(phys_cpu);
	int lpi;

	if (cpu < 0)
		return -EINVAL;
	lpi = its_irq_retarget(irq, cpu);
	if (lpi < 0)
		return lpi;
	*hwirq = lpi;
	return 0;
}
