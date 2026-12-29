// SPDX-License-Identifier: GPL-2.0
/*
 * The machine's ITSes and SMMUs, as a spawn sees them:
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
 *       iommu@9050000 {
 *           compatible = "arm,smmu-v3";
 *           reg, phandle, numa-node-id			as above
 *           multikernel,iommu-map = <domain rid sid count>, ...;
 *           #iommu-cells = <1>;
 *           dma-coherent;					if it is
 *       };
 *   };
 *
 * A spawn that takes over from the host claims them. The DeviceID or
 * StreamID of a PCI function is what the firmware maps its RID to, and
 * nothing in a spawn's own tree says so, so the map goes with the unit. On
 * a claim, the buses of the functions behind the units get the maps as
 * their msi-map and iommu-map.
 *
 * The host describes the units from its drivers. Any other kernel passes
 * on what it was told unchanged, so a kernel that took over describes them
 * to its spawns just as its host did.
 */

#define pr_fmt(fmt) "mk_iommu: " fmt

#include <linux/cleanup.h>
#include <linux/libfdt.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/numa.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "iommu.h"

#define MK_IOMMUS_PATH		"/chosen/multikernel,iommus"
#define MK_ID_MAP_CELLS		4

struct mk_iommu_type {
	const char *compatible;
	const char *map;
	const char *bus_map;
	bool (*claimed)(struct device_node *np);
	int (*claim)(struct device_node *np, u64 base, u64 size, int node);
};

/* In the order to claim them: an SMMU maps the doorbells of the ITSes */
static const struct mk_iommu_type mk_iommu_types[] = {
	{ MK_ITS_COMPATIBLE, MK_ITS_MAP, "msi-map", mk_its_claimed, mk_its_claim },
	{ MK_SMMU_COMPATIBLE, MK_SMMU_MAP, "iommu-map", mk_smmu_claimed, mk_smmu_claim },
};

int mk_id_map_add(struct mk_id_map *map, u32 domain, u32 rid, u32 id)
{
	struct mk_id_range *last = map->nr ? &map->ranges[map->nr - 1] : NULL;
	struct mk_id_range *grown;

	if (last && last->domain == domain && last->rid + last->count == rid &&
	    last->id + last->count == id) {
		last->count++;
		return 0;
	}
	grown = krealloc_array(map->ranges, map->nr + 1, sizeof(*grown), GFP_KERNEL);
	if (!grown)
		return -ENOMEM;
	grown[map->nr++] = (struct mk_id_range){ domain, rid, id, 1 };
	map->ranges = grown;
	return 0;
}

static int mk_iommu_build_map(const struct mk_iommu_unit *unit, struct mk_id_map *map)
{
	struct pci_dev *pdev = NULL;
	int ret;

	for_each_pci_dev(pdev) {
		ret = unit->add_ids(unit, pdev, map);
		if (ret) {
			pci_dev_put(pdev);
			return ret;
		}
	}
	return 0;
}

static int mk_iommu_emit_map(void *fdt, const struct mk_iommu_unit *unit)
{
	struct mk_id_map map = {};
	fdt32_t *cells;
	int i, ret;

	ret = mk_iommu_build_map(unit, &map);
	if (!ret && map.nr)
		ret = fdt_property_placeholder(fdt, unit->map,
					       map.nr * MK_ID_MAP_CELLS * sizeof(*cells),
					       (void **)&cells);
	for (i = 0; !ret && i < map.nr; i++) {
		*cells++ = cpu_to_fdt32(map.ranges[i].domain);
		*cells++ = cpu_to_fdt32(map.ranges[i].rid);
		*cells++ = cpu_to_fdt32(map.ranges[i].id);
		*cells++ = cpu_to_fdt32(map.ranges[i].count);
	}
	kfree(map.ranges);
	return ret;
}

/* Begins the node of @unit, for the caller to complete and end */
int mk_iommu_emit_unit(void *fdt, const struct mk_iommu_unit *unit)
{
	fdt64_t reg[2] = { cpu_to_fdt64(unit->base), cpu_to_fdt64(unit->size) };
	char name[32];
	int ret;

	snprintf(name, sizeof(name), "iommu@%llx", unit->base);
	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", unit->compatible);
	if (!ret)
		ret = fdt_property(fdt, "reg", reg, sizeof(reg));
	if (!ret)
		ret = fdt_property_u32(fdt, "phandle", unit->phandle);
	if (!ret && unit->node != NUMA_NO_NODE)
		ret = fdt_property_u32(fdt, "numa-node-id", unit->node);
	return ret ? ret : mk_iommu_emit_map(fdt, unit);
}

static const struct mk_iommu_type *mk_iommu_type_of(struct device_node *np)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(mk_iommu_types); i++)
		if (of_device_is_compatible(np, mk_iommu_types[i].compatible))
			return &mk_iommu_types[i];
	return NULL;
}

static int mk_iommu_copy_unit(void *fdt, struct device_node *np)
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

static int mk_iommu_copy_units(void *fdt, struct device_node *told)
{
	int ret;

	for_each_child_of_node_scoped(told, np) {
		if (!mk_iommu_type_of(np))
			continue;
		ret = mk_iommu_copy_unit(fdt, np);
		if (ret)
			return ret;
	}
	return 0;
}

int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance)
{
	struct device_node *told __free(device_node) =
		of_find_node_by_path(MK_IOMMUS_PATH);
	int ret;

	ret = fdt_begin_node(fdt, "multikernel,iommus");
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (!ret && told)
		ret = mk_iommu_copy_units(fdt, told);
	if (!ret && !told)
		ret = mk_its_emit_units(fdt);
	if (!ret && !told)
		ret = mk_smmu_emit_units(fdt);
	return ret ? ret : fdt_end_node(fdt);
}

/* Entry @i of the map of the unit at @np, if it has as many */
static bool mk_iommu_read_range(struct device_node *np, const struct mk_iommu_type *type,
				int i, struct mk_id_range *range)
{
	const __be32 *map;
	int len;

	map = of_get_property(np, type->map, &len);
	if (!map || (i + 1) * MK_ID_MAP_CELLS > len / sizeof(*map))
		return false;
	map += i * MK_ID_MAP_CELLS;
	range->domain = be32_to_cpup(map);
	range->rid = be32_to_cpup(map + 1);
	range->id = be32_to_cpup(map + 2);
	range->count = be32_to_cpup(map + 3);
	return true;
}

/* Whether the unit at @np has an ID for a function */
static bool mk_iommu_unit_behind(struct device_node *np,
				 const struct mk_iommu_type *type,
				 struct pci_dev *pdev)
{
	u32 domain = pci_domain_nr(pdev->bus), rid = pci_dev_id(pdev);
	struct mk_id_range range;
	int i;

	for (i = 0; mk_iommu_read_range(np, type, i, &range); i++)
		if (range.domain == domain && rid >= range.rid &&
		    rid - range.rid < range.count)
			return true;
	return false;
}

static bool mk_iommu_behind(struct pci_dev *pdev, void *units)
{
	const struct mk_iommu_type *type;

	for_each_child_of_node_scoped(units, np) {
		type = mk_iommu_type_of(np);
		if (type && mk_iommu_unit_behind(np, type, pdev))
			return true;
	}
	return false;
}

/* What the units of @type have for PCI domain @domain, in a bus's terms */
static int mk_iommu_bus_map(struct device_node *units,
			    const struct mk_iommu_type *type, u32 domain, u32 **out)
{
	struct mk_id_range range;
	u32 *cells = NULL, *grown;
	int n = 0, i;

	for_each_child_of_node_scoped(units, np) {
		if (mk_iommu_type_of(np) != type)
			continue;
		for (i = 0; mk_iommu_read_range(np, type, i, &range); i++) {
			if (range.domain != domain)
				continue;
			grown = krealloc_array(cells, n + MK_ID_MAP_CELLS,
					       sizeof(*cells), GFP_KERNEL);
			if (!grown) {
				kfree(cells);
				return -ENOMEM;
			}
			cells = grown;
			cells[n++] = range.rid;
			cells[n++] = np->phandle;
			cells[n++] = range.id;
			cells[n++] = range.count;
		}
	}
	*out = cells;
	return n;
}

static int mk_iommu_map_bus(struct of_changeset *cs, struct device_node *units,
			    struct pci_host_bridge *bridge)
{
	struct device_node *bus = bridge->dev.of_node;
	int i, n, ret = 0;

	for (i = 0; !ret && i < ARRAY_SIZE(mk_iommu_types); i++) {
		const struct mk_iommu_type *type = &mk_iommu_types[i];
		u32 *map = NULL;

		/* Left by an earlier claim */
		if (of_property_present(bus, type->bus_map))
			continue;
		n = mk_iommu_bus_map(units, type, pci_domain_nr(bridge->bus), &map);
		if (n < 0)
			return n;
		if (n)
			ret = of_changeset_add_prop_u32_array(cs, bus, type->bus_map, map, n);
		kfree(map);
	}
	return ret;
}

/*
 * The buses map their RIDs to the units, as the firmware's tree maps a
 * host bridge's RIDs to an ITS and an SMMU, so that the PCI code finds the
 * units and a function's IDs the way it does at boot.
 */
static int mk_iommu_map_buses(struct device_node *units)
{
	struct pci_bus *bus = NULL;
	struct of_changeset cs;
	int ret = 0;

	of_changeset_init(&cs);
	while (!ret && (bus = pci_find_next_bus(bus))) {
		struct pci_host_bridge *bridge = pci_find_host_bridge(bus);

		if (bridge->dev.of_node)
			ret = mk_iommu_map_bus(&cs, units, bridge);
	}
	if (!ret)
		ret = of_changeset_apply(&cs);
	of_changeset_destroy(&cs);
	return ret;
}

static int mk_iommu_claim_unit(struct device_node *np, const struct mk_iommu_type *type)
{
	u64 reg[2];

	if (type->claimed(np))
		return 0;
	if (!np->phandle || of_property_read_u64_array(np, "reg", reg, ARRAY_SIZE(reg)))
		return -EINVAL;
	/* The host's node of the unit need not be online here */
	return type->claim(np, reg[0], reg[1], numa_map_to_online_node(of_node_to_nid(np)));
}

static int mk_iommu_claim_units(struct device_node *units)
{
	int i, ret;

	for (i = 0; i < ARRAY_SIZE(mk_iommu_types); i++) {
		for_each_child_of_node_scoped(units, np) {
			if (mk_iommu_type_of(np) != &mk_iommu_types[i])
				continue;
			ret = mk_iommu_claim_unit(np, &mk_iommu_types[i]);
			if (ret) {
				pr_err("%pOFP not taken over: %d\n", np, ret);
				return ret;
			}
		}
	}
	return 0;
}

/* Whether this kernel was told of a unit at @base, and drives it already */
static int mk_iommu_unit_state(struct device_node *units, u64 base)
{
	const struct mk_iommu_type *type;
	u64 reg;

	for_each_child_of_node_scoped(units, np) {
		type = mk_iommu_type_of(np);
		if (type && !of_property_read_u64(np, "reg", &reg) && reg == base)
			return type->claimed(np);
	}
	return -ENODEV;
}

/**
 * mk_arch_iommu_claim - Take over the ITSes and SMMUs of the fenced host
 * @base: The register base of one of them
 *
 * All at once: a function's MSIs pass its SMMU on the way to its ITS, so
 * its driver works only when both have changed hands. The functions behind
 * them lose their drivers meanwhile, with whatever the host mapped, and
 * get them back with DMA and MSIs of this kernel's.
 *
 * Return: 0, -ENODEV if this kernel was not told of the unit, or another
 * negative errno
 */
int mk_arch_iommu_claim(u64 base)
{
	struct device_node *units __free(device_node) =
		of_find_node_by_path(MK_IOMMUS_PATH);
	struct pci_dev *pdev = NULL;
	struct mk_pci_held *held;
	int ret;

	ret = mk_iommu_unit_state(units, base);
	if (ret)
		return ret < 0 ? ret : 0;

	held = mk_pci_hold(mk_iommu_behind, units);
	if (IS_ERR(held))
		return PTR_ERR(held);
	ret = mk_iommu_map_buses(units);
	if (!ret)
		ret = mk_iommu_claim_units(units);
	if (!ret) {
		for_each_pci_dev(pdev)
			if (mk_iommu_behind(pdev, units))
				dev_set_msi_domain(&pdev->dev, pci_msi_get_device_domain(pdev));
	}
	mk_pci_unhold(held);
	return ret;
}
